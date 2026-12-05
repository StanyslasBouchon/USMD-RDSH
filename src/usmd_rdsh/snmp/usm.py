"""SNMPv3: the message format (RFC 3412) and the User-based Security Model (RFC 3414).

What the agent needs of USM, and nothing more:

* keys: password to key and localisation (RFC 3414 A.2), for HMAC-MD5-96 and
  HMAC-SHA-96 (RFC 3414) and the HMAC-SHA-2 family (RFC 7860);
* privacy: CBC-DES (RFC 3414 8), CFB128-AES-128 (RFC 3826) and AES-192/256
  with the key extension of draft-blumenthal-aes-usm-04, the one net-snmp
  (and so LibreNMS) uses for ``-x AES-192`` / ``AES-256``;
* the engine: an snmpEngineID under DEVLING's PEN (RFC 3411 5), snmpEngineBoots
  kept across restarts, snmpEngineTime, and the 150 s time window.

:class:`Message` is one parsed SNMPv3 message; the agent decides, the helpers
here only parse, check, decrypt, encrypt and sign.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import time
from dataclasses import dataclass, field
from enum import StrEnum

from cryptography.hazmat.primitives.ciphers import Cipher, modes
from cryptography.hazmat.primitives.ciphers.algorithms import AES

try:  # CFB lives with the other legacy modes from cryptography 47 on
    from cryptography.hazmat.decrepit.ciphers.modes import CFB
except ImportError:  # pragma: no cover - older cryptography
    CFB = modes.CFB  # type: ignore[assignment,misc]

from usmd_rdsh.snmp import ber
from usmd_rdsh.snmp.ber import Value

V3 = 3
USM = 3
FLAG_AUTH, FLAG_PRIV, FLAG_REPORTABLE = 0x01, 0x02, 0x04
TIME_WINDOW = 150
MAX_BOOTS = 2**31 - 1
#: DEVLING's private enterprise number: the engine id is 80:01:02:98:...
PEN = 66200

# usmStats (SNMP-USER-BASED-SM-MIB) and the MPD counters (SNMP-MPD-MIB).
USM_STATS = (1, 3, 6, 1, 6, 3, 15, 1, 1)
UNSUPPORTED_SEC_LEVELS = USM_STATS + (1, 0)
NOT_IN_TIME_WINDOWS = USM_STATS + (2, 0)
UNKNOWN_USER_NAMES = USM_STATS + (3, 0)
UNKNOWN_ENGINE_IDS = USM_STATS + (4, 0)
WRONG_DIGESTS = USM_STATS + (5, 0)
DECRYPTION_ERRORS = USM_STATS + (6, 0)
MPD_STATS = (1, 3, 6, 1, 6, 3, 11, 2, 1)
UNKNOWN_SECURITY_MODELS = MPD_STATS + (1, 0)
INVALID_MSGS = MPD_STATS + (2, 0)
UNKNOWN_PDU_HANDLERS = MPD_STATS + (3, 0)
UNKNOWN_CONTEXTS = (1, 3, 6, 1, 6, 3, 12, 1, 5, 0)  # SNMP-TARGET-MIB snmpUnknownContexts
UNAVAILABLE_CONTEXTS = (1, 3, 6, 1, 6, 3, 12, 1, 4, 0)
#: snmpEngine group of SNMP-FRAMEWORK-MIB.
SNMP_ENGINE = (1, 3, 6, 1, 6, 3, 10, 2, 1)


class AuthProtocol(StrEnum):
    """usmUserAuthProtocol, as ``config system usm-user`` names it."""

    NONE = "none"
    MD5 = "md5"
    SHA = "sha"
    SHA224 = "sha224"
    SHA256 = "sha256"
    SHA384 = "sha384"
    SHA512 = "sha512"


class PrivProtocol(StrEnum):
    """usmUserPrivProtocol."""

    NONE = "none"
    DES = "des"
    AES = "aes"
    AES192 = "aes192"
    AES256 = "aes256"


#: hash and length of msgAuthenticationParameters (RFC 3414 6, 7; RFC 7860 4.2).
_AUTH = {
    AuthProtocol.MD5: ("md5", 12),
    AuthProtocol.SHA: ("sha1", 12),
    AuthProtocol.SHA224: ("sha224", 16),
    AuthProtocol.SHA256: ("sha256", 24),
    AuthProtocol.SHA384: ("sha384", 32),
    AuthProtocol.SHA512: ("sha512", 48),
}
_PRIV_KEY = {PrivProtocol.DES: 16, PrivProtocol.AES: 16, PrivProtocol.AES192: 24,
             PrivProtocol.AES256: 32}


class UsmError(Exception):
    """A message USM refuses; ``counter`` is the usmStats/MPD object to report."""

    def __init__(self, counter: tuple[int, ...], message: str) -> None:
        super().__init__(message)
        self.counter = counter


# -- keys --------------------------------------------------------------------


def password_to_key(password: bytes, protocol: AuthProtocol) -> bytes:
    """Ku: the hash of 1 MiB of the password repeated (RFC 3414 A.2.1, 2.2)."""
    name = _AUTH[protocol][0]
    digest = hashlib.new(name)
    chunk = (password * (64 // len(password) + 2))
    block = bytearray()
    while len(block) < 1048576:
        block += chunk
    digest.update(bytes(block[:1048576]))
    return digest.digest()


def localize(key: bytes, engine_id: bytes, protocol: AuthProtocol) -> bytes:
    """Kul = H(Ku | snmpEngineID | Ku)."""
    return hashlib.new(_AUTH[protocol][0], key + engine_id + key).digest()


def priv_key(localized: bytes, auth: AuthProtocol, priv: PrivProtocol) -> bytes:
    """The privacy key, extended Blumenthal-style when the hash is too short:
    Kul || H(Kul) || H(Kul || H(Kul)) ... (draft-blumenthal-aes-usm-04 3.1.2.1)."""
    size = _PRIV_KEY[priv]
    key = localized
    while len(key) < size:
        key += hashlib.new(_AUTH[auth][0], key).digest()
    return key[:size]


@dataclass
class User:
    """One usmUserEntry, its keys localised to this engine."""

    name: bytes
    auth: AuthProtocol = AuthProtocol.NONE
    priv: PrivProtocol = PrivProtocol.NONE
    auth_key: bytes = b""
    priv_key: bytes = b""

    @classmethod
    def build(cls, name: str, engine_id: bytes, auth: AuthProtocol, auth_password: str,
              priv: PrivProtocol, priv_password: str) -> User:
        user = cls(name.encode(), auth, priv)
        if auth is not AuthProtocol.NONE:
            user.auth_key = localize(password_to_key(auth_password.encode(), auth),
                                     engine_id, auth)
        if priv is not PrivProtocol.NONE:
            localized = localize(password_to_key(priv_password.encode(), auth), engine_id, auth)
            user.priv_key = priv_key(localized, auth, priv)
        return user

    @property
    def flags(self) -> int:
        """The security level the user requires, as msgFlags bits."""
        return (FLAG_AUTH if self.auth is not AuthProtocol.NONE else 0) | \
            (FLAG_PRIV if self.priv is not PrivProtocol.NONE else 0)

    @property
    def level(self) -> str:
        return {0: "noAuthNoPriv", FLAG_AUTH: "authNoPriv",
                FLAG_AUTH | FLAG_PRIV: "authPriv"}[self.flags]

    @property
    def mac_length(self) -> int:
        return _AUTH[self.auth][1] if self.auth is not AuthProtocol.NONE else 0

    def sign(self, whole: bytes) -> bytes:
        return hmac.new(self.auth_key, whole, _AUTH[self.auth][0]).digest()[:self.mac_length]

    # -- privacy -------------------------------------------------------------

    def encrypt(self, plain: bytes, boots: int, engine_time: int, salt: int) -> tuple[bytes, bytes]:
        """(ciphertext, msgPrivacyParameters)."""
        if self.priv is PrivProtocol.DES:
            params = boots.to_bytes(4, "big") + (salt & 0xFFFFFFFF).to_bytes(4, "big")
            iv = bytes(a ^ b for a, b in zip(self.priv_key[8:16], params))
            padded = plain + b"\x00" * (-len(plain) % 8)
            enc = _des(self.priv_key[:8], iv).encryptor()
            return enc.update(padded) + enc.finalize(), params
        params = (salt & 0xFFFFFFFFFFFFFFFF).to_bytes(8, "big")
        iv = boots.to_bytes(4, "big") + engine_time.to_bytes(4, "big") + params
        enc = Cipher(AES(self.priv_key), CFB(iv)).encryptor()
        return enc.update(plain) + enc.finalize(), params

    def decrypt(self, data: bytes, params: bytes, boots: int, engine_time: int) -> bytes:
        if len(params) != 8:
            raise UsmError(DECRYPTION_ERRORS, "privacy parameters are not 8 octets")
        if self.priv is PrivProtocol.DES:
            if len(data) % 8:
                raise UsmError(DECRYPTION_ERRORS, "DES data is not a multiple of 8 octets")
            iv = bytes(a ^ b for a, b in zip(self.priv_key[8:16], params))
            dec = _des(self.priv_key[:8], iv).decryptor()
            return dec.update(data) + dec.finalize()
        iv = boots.to_bytes(4, "big") + engine_time.to_bytes(4, "big") + params
        dec = Cipher(AES(self.priv_key), CFB(iv)).decryptor()
        return dec.update(data) + dec.finalize()


def _des(key: bytes, iv: bytes) -> Cipher:
    # Single DES is triple DES with one key three times; the algorithm lives in
    # cryptography's "decrepit" module now, which says what DES is worth.
    from cryptography.hazmat.decrepit.ciphers.algorithms import (  # pylint: disable=import-outside-toplevel
        TripleDES,
    )

    return Cipher(TripleDES(key * 3), modes.CBC(iv))


# -- the engine --------------------------------------------------------------


def engine_id_for(seed: bytes) -> bytes:
    """An RFC 3411 snmpEngineID: 0x80000000|PEN, format 5 (octets), 8 octets of *seed*."""
    return (0x80000000 | PEN).to_bytes(4, "big") + b"\x05" + seed[:27]


@dataclass
class Engine:
    """snmpEngineID, snmpEngineBoots and the clock snmpEngineTime counts from."""

    engine_id: bytes
    boots: int = 1
    started: float = field(default_factory=time.monotonic)
    _salt: int = field(default_factory=lambda: int.from_bytes(os.urandom(8), "big"))

    @property
    def time(self) -> int:
        return min(int(time.monotonic() - self.started), MAX_BOOTS)

    def salt(self) -> int:
        self._salt = (self._salt + 1) & 0xFFFFFFFFFFFFFFFF
        return self._salt


# -- messages ----------------------------------------------------------------


@dataclass
class Message:  # pylint: disable=too-many-instance-attributes
    """One SNMPv3 message, as received."""

    msg_id: int
    max_size: int
    flags: int
    security_model: int
    engine_id: bytes
    boots: int
    engine_time: int
    user_name: bytes
    auth_params: bytes
    priv_params: bytes
    #: The ScopedPDU, or the encrypted octets when the priv flag is set.
    scoped: bytes
    encrypted: bool
    raw: bytes
    #: Where msgAuthenticationParameters sits in ``raw``, to zero it for the MAC.
    auth_offset: int = 0

    @property
    def reportable(self) -> bool:
        return bool(self.flags & FLAG_REPORTABLE)

    @property
    def level(self) -> int:
        return self.flags & (FLAG_AUTH | FLAG_PRIV)


def parse(data: bytes) -> Message:
    """Parse an SNMPv3 message (msgVersion already known to be 3)."""
    tag, body, _ = ber.read_tlv(data)
    if tag != ber.SEQUENCE:
        raise ber.BerError("not a SEQUENCE")
    parts = ber.children(body)
    if len(parts) != 4:
        raise ber.BerError("not an SNMPv3 message")
    header = ber.children(parts[1][1])
    if parts[1][0] != ber.SEQUENCE or len(header) != 4 or header[2][0] != ber.OCTET_STRING \
            or len(header[2][1]) != 1:
        raise ber.BerError("bad msgGlobalData")
    msg_id, max_size = ber.decode_int(header[0][1]), ber.decode_int(header[1][1])
    flags, model = header[2][1][0], ber.decode_int(header[3][1])
    if parts[2][0] != ber.OCTET_STRING:
        raise ber.BerError("bad msgSecurityParameters")
    sec_body = parts[2][1]
    stag, sbody, _ = ber.read_tlv(sec_body)
    sec = ber.children(sbody)
    if stag != ber.SEQUENCE or len(sec) != 6 or any(sec[i][0] != ber.OCTET_STRING
                                                     for i in (0, 3, 4, 5)):
        raise ber.BerError("bad UsmSecurityParameters")
    encrypted = parts[3][0] == ber.OCTET_STRING
    if not encrypted and parts[3][0] != ber.SEQUENCE:
        raise ber.BerError("bad msgData")
    if flags & FLAG_PRIV and not flags & FLAG_AUTH:
        raise UsmError(INVALID_MSGS, "privacy without authentication")
    auth_params = sec[4][1]
    auth_offset = auth_offset_of(data)
    scoped = parts[3][1] if encrypted else ber.tlv(ber.SEQUENCE, parts[3][1])
    return Message(msg_id, max_size, flags, model, sec[0][1], ber.decode_int(sec[1][1]),
                   ber.decode_int(sec[2][1]), sec[3][1], auth_params, sec[5][1], scoped,
                   encrypted, data, auth_offset)


def auth_offset_of(data: bytes) -> int:
    """Where msgAuthenticationParameters' octets start in an SNMPv3 message:
    the MAC covers the whole message with them zeroed."""

    def start(offset: int) -> tuple[bytes, int, int]:
        _tag, body, end = ber.read_tlv(data, offset)
        return body, end - len(body), end

    _body, pos, _end = start(0)
    for _ in range(2):  # msgVersion, msgGlobalData
        pos = start(pos)[2]
    _sec, sec_start, _ = start(pos)       # msgSecurityParameters, an OCTET STRING
    _usm, pos, _ = start(sec_start)       # its UsmSecurityParameters SEQUENCE
    for _ in range(4):  # engine id, boots, time, user name
        pos = start(pos)[2]
    return start(pos)[1]


def check_digest(message: Message, user: User) -> None:
    if len(message.auth_params) != user.mac_length:
        raise UsmError(WRONG_DIGESTS, "authentication parameters of the wrong length")
    zeroed = bytearray(message.raw)
    zeroed[message.auth_offset:message.auth_offset + user.mac_length] = b"\x00" * user.mac_length
    if not hmac.compare_digest(user.sign(bytes(zeroed)), message.auth_params):
        raise UsmError(WRONG_DIGESTS, "wrong digest")


def in_time_window(message: Message, engine: Engine) -> bool:
    """RFC 3414 3.2.7 a), for the authoritative engine."""
    return (engine.boots != MAX_BOOTS and message.boots == engine.boots
            and abs(message.engine_time - engine.time) <= TIME_WINDOW)


def parse_scoped(scoped: bytes) -> tuple[bytes, bytes, int, bytes]:
    """(contextEngineID, contextName, pdu tag, pdu body) of a ScopedPDU.

    A decrypted ScopedPDU may carry padding after it (DES): read one TLV."""
    tag, body, _ = ber.read_tlv(scoped)
    if tag != ber.SEQUENCE:
        raise UsmError(DECRYPTION_ERRORS, "the ScopedPDU does not decode")
    parts = ber.children(body)
    if len(parts) != 3 or parts[0][0] != ber.OCTET_STRING or parts[1][0] != ber.OCTET_STRING:
        raise ber.BerError("bad ScopedPDU")
    return parts[0][1], parts[1][1], parts[2][0], parts[2][1]


def build(*, msg_id: int, max_size: int, flags: int, engine: Engine, user: User | None,
          user_name: bytes, context_engine_id: bytes, pdu: bytes) -> bytes:
    """An SNMPv3 message from this (authoritative) engine, signed and encrypted
    as *flags* says with *user*'s keys."""
    scoped = ber.sequence(ber.encode(Value.string(context_engine_id)),
                          ber.encode(Value.string(b"")), pdu)
    boots, engine_time = engine.boots, engine.time
    priv_params = b""
    if flags & FLAG_PRIV and user is not None:
        cipher, priv_params = user.encrypt(scoped, boots, engine_time, engine.salt())
        data = ber.encode(Value.string(cipher))
    else:
        data = scoped
    mac_length = user.mac_length if flags & FLAG_AUTH and user is not None else 0
    placeholder = b"\x00" * mac_length
    security = ber.sequence(
        ber.encode(Value.string(engine.engine_id)), ber.encode(Value.integer(boots)),
        ber.encode(Value.integer(engine_time)), ber.encode(Value.string(user_name)),
        ber.encode(Value.string(placeholder)), ber.encode(Value.string(priv_params)))
    header = ber.sequence(ber.encode(Value.integer(msg_id)), ber.encode(Value.integer(max_size)),
                          ber.encode(Value.string(bytes([flags]))),
                          ber.encode(Value.integer(USM)))
    whole = ber.sequence(ber.encode(Value.integer(V3)), header,
                         ber.encode(Value.string(security)), data)
    if mac_length and user is not None:
        at = auth_offset_of(whole)
        whole = whole[:at] + user.sign(whole) + whole[at + mac_length:]
    return whole
