"""``config system``: hostname, logging, capture, the management web interface and SNMP."""

import ipaddress
from enum import StrEnum
from typing import Annotated

from nan_actions.views import ConfigNode, Secret, view
from pydantic import BaseModel, Field, field_validator

from usmd_rdsh.cli.logbuffer import SEVERITY_KEYWORDS
from usmd_rdsh.cli.runtime import RUNTIME
from usmd_rdsh.cli.views.common import NODE_ACCESS, IPv4, LogLevel, Port
from usmd_rdsh.node.capture import CAPTURE
from usmd_rdsh.node.services import DEFAULT_INSTALL, DEFAULT_REFRESH
from usmd_rdsh.snmp.usm import AuthProtocol, PrivProtocol


class GlobalConfig(BaseModel):
    """Node-wide settings."""

    hostname: str = Field("", description="Name shown in the prompt (default: usmd-<id>)")
    banner: str = Field("", description="Text printed when the console starts")
    address: str = Field("auto", description="IPv4 of this node, or auto (outbound interface)")

    @field_validator("address")
    @classmethod
    def _address(cls, value: str) -> str:
        if value != "auto":
            ipaddress.IPv4Address(value)  # IPv4 only [ARCH 3.5]
        return value


@view("system global", model=GlobalConfig, **NODE_ACCESS)
class GlobalView(ConfigNode):
    """Hostname, login banner and the node's address."""

    async def apply(self, config: GlobalConfig) -> None:
        node = RUNTIME.node
        if node is not None and config.address != "auto":
            node.settings.address = config.address


class LoggingConfig(BaseModel):
    """Where syslog messages go, Cisco style."""

    status: bool = Field(True, description="Log at all")
    buffered_size: int = Field(4096, ge=16, le=100000, description="Messages kept")
    buffered_level: LogLevel = Field(LogLevel.DEBUGGING, description="Lowest level buffered")
    console: bool = Field(True, description="Copy messages to the console")
    console_level: LogLevel = Field(LogLevel.WARNINGS, description="Lowest level on console")
    timestamp_msec: bool = Field(True, description="Milliseconds in timestamps")
    sequence_numbers: bool = Field(False, description="Number every message")


@view("system logging", model=LoggingConfig, **NODE_ACCESS)
class LoggingView(ConfigNode):
    """Logging buffer, console logging and timestamps."""

    async def apply(self, config: LoggingConfig) -> None:
        buffer = RUNTIME.logbuffer
        buffer.enabled = config.status
        buffer.resize(config.buffered_size)
        buffer.buffered_level = SEVERITY_KEYWORDS[str(config.buffered_level)]
        buffer.console_level = SEVERITY_KEYWORDS[str(config.console_level)]
        buffer.console_enabled = config.console
        buffer.timestamp_msec = config.timestamp_msec
        buffer.sequence_numbers = config.sequence_numbers


class CaptureConfig(BaseModel):
    """The live capture of protocol frames (``show capture``, web Capture tab)."""

    status: bool = Field(True, description="Record the frames this node sends and receives")
    buffer_size: int = Field(5000, ge=100, le=200000, description="Frames kept")
    snaplen: int = Field(4096, ge=64, le=65535, description="Bytes kept of each frame")
    nndp: bool = Field(True, description="Capture NNDP Here I am datagrams")
    ncp: bool = Field(True, description="Capture NCP messages (decrypted)")
    sp: bool = Field(True, description="Capture SP handshakes and data frames")


@view("system capture", model=CaptureConfig, **NODE_ACCESS)
class CaptureView(ConfigNode):
    """Live capture of NNDP, NCP and SP frames, Wireshark style."""

    async def apply(self, config: CaptureConfig) -> None:
        CAPTURE.enabled = config.status
        CAPTURE.resize(config.buffer_size)
        CAPTURE.snaplen = config.snaplen
        CAPTURE.protocols = {name for name, on in
                             (("NNDP", config.nndp), ("NCP", config.ncp), ("SP", config.sp)) if on}


class TlsMode(StrEnum):
    """HTTPS of the web interface."""

    OFF = "off"
    SELF_SIGNED = "self-signed"
    FILES = "files"


class WebInterfaceConfig(BaseModel):
    """The management web interface and the token API behind it."""

    status: bool = Field(False, description="Serve the web interface")
    listen_address: IPv4 = Field("127.0.0.1", description="Address to bind")
    port: Port = Field(8080, description="TCP port")
    tls_mode: TlsMode = Field(TlsMode.OFF, description="off, self-signed, or files")
    tls_certificate: Annotated[str, Field(description="PEM certificate file (tls-mode files)")] = ""
    tls_private_key: Annotated[str, Field(description="PEM private key file")] = ""
    username: str = Field("", description="Login of the web form (empty: tokens only)")
    password: Annotated[str, Secret] = Field("", description="Its password")
    refresh_interval: int = Field(5, ge=1, le=3600, description="Dashboard refresh, seconds")


class ServiceHostConfig(BaseModel):
    """How this node runs the commands of service files."""

    run_as: str = Field("", description="Unprivileged user running service commands (POSIX)")
    data_paths: list[str] = Field(
        [], description="service=path pairs: data of dynamic services (V of Tm)")
    volumes: list[str] = Field([], description="Volumes the services use (disk rate)")
    balance_interface: str = Field(
        "", description="Physical interface of the balance VIPs (default: the node address's)")
    balance_advert_interval: int = Field(
        200, ge=50, le=5000,
        description="Balance VIP advertisements to the standby, ms (takeover after 3 missed)")
    package_install: str = Field(
        DEFAULT_INSTALL, description="Command installing the 'packages' of a service or an "
                                     "ephemeral mutation, the names appended (empty: none)")
    package_refresh: str = Field(
        DEFAULT_REFRESH, description="Command refreshing the package index when an install "
                                     "failed, before trying again (empty: none)")

    @field_validator("balance_interface")
    @classmethod
    def _interface(cls, value: str) -> str:
        if value and (len(value) > 15 or not all(c.isalnum() or c in "._-" for c in value)):
            raise ValueError(f"'{value}' is not an interface name")
        return value


@view("system service-host", model=ServiceHostConfig, **NODE_ACCESS)
class ServiceHostView(ConfigNode):
    """Privileges, data paths, volumes and balance interface of hosted services
    [ARCH 6.1, 7.1, 14]."""

    async def apply(self, config: ServiceHostConfig) -> None:
        node = RUNTIME.node
        pairs = {}
        for item in config.data_paths:
            name, sep, path = item.partition("=")
            if not sep or not name or not path:
                raise ValueError(f"'{item}' is not service=path")
            pairs[name] = path
        if node is not None:
            node.settings.service_data = pairs
            node.runner.run_as = config.run_as or None
            node.load.volumes = list(config.volumes) or ["/"]
            node.settings.balance_interface = config.balance_interface
            node.settings.balance_advert_ms = config.balance_advert_interval
            node.runner.install_command = config.package_install
            node.runner.refresh_command = config.package_refresh


@view("system web-interface", model=WebInterfaceConfig, **NODE_ACCESS)
class WebInterfaceView(ConfigNode):
    """Web management and monitoring interface; disable with 'set status disable'."""

    async def apply(self, config: WebInterfaceConfig) -> None:
        if bool(config.tls_certificate) != bool(config.tls_private_key):
            raise ValueError("set both tls-certificate and tls-private-key, or neither")
        if config.tls_certificate and config.tls_mode == TlsMode.OFF:
            config = config.model_copy(update={"tls_mode": TlsMode.FILES})
        if config.tls_mode == TlsMode.FILES and not config.tls_certificate:
            raise ValueError("tls-mode files needs tls-certificate and tls-private-key")
        if bool(config.username) != bool(config.password):
            raise ValueError("set both username and password, or neither")
        if RUNTIME.web is not None:
            await RUNTIME.web.reconfigure(config)


class TrapVersion(StrEnum):
    """How the traps are sent."""

    V2C = "v2c"
    V3 = "v3"


class SnmpConfig(BaseModel):
    """The SNMP agent: v2c (and v1) with a community, v3 with 'system usm-user'.

    It serves the host's MIBs (IF-MIB, IP-MIB, HOST-RESOURCES-MIB,
    UCD-SNMP-MIB) and USMD-MIB (mibs/USMD-MIB), read-only."""

    status: bool = Field(False, description="Answer SNMP requests")
    listen_address: IPv4 = Field("0.0.0.0", description="Address to bind")
    port: Port = Field(161, description="UDP port")
    community: Annotated[str, Secret] = Field(
        "", description="Read-only community of v1/v2c (empty: v3 only)")
    allowed_managers: list[str] = Field(
        [], description="IPv4 addresses or prefixes allowed to poll (empty: any)")
    contact: str = Field("", description="sysContact")
    location: str = Field("", description="sysLocation")
    engine_id: str = Field(
        "", description="snmpEngineID in hex (empty: generated once, kept in the state)")
    trap_receivers: list[str] = Field(
        [], description="Where traps go: IPv4 or IPv4:port (162 by default)")
    trap_version: TrapVersion = Field(TrapVersion.V2C, description="v2c or v3 traps")
    trap_community: Annotated[str, Secret] = Field(
        "", description="Community of v2c traps (empty: the read community)")
    trap_user: str = Field("", description="usm-user the v3 traps are sent as")


class UsmUserConfig(BaseModel):
    """An SNMPv3 user (USM, RFC 3414): its protocols give its security level."""

    name: str = Field(description="securityName, 1 to 32 characters")
    auth: AuthProtocol = Field(AuthProtocol.SHA,
                               description="none md5 sha sha224 sha256 sha384 sha512")
    auth_password: Annotated[str, Secret] = Field(
        "", description="Authentication passphrase, 8 characters or more")
    priv: PrivProtocol = Field(PrivProtocol.AES, description="none des aes aes192 aes256")
    priv_password: Annotated[str, Secret] = Field(
        "", description="Privacy passphrase, 8 characters or more")


def check_usm_user(user: UsmUserConfig) -> None:
    """Rules of one user that need several fields (RFC 3414 11.2)."""
    if not 1 <= len(user.name.encode()) <= 32:
        raise ValueError(f"usm-user '{user.name}': a name is 1 to 32 octets")
    if user.priv is not PrivProtocol.NONE and user.auth is AuthProtocol.NONE:
        raise ValueError(f"usm-user '{user.name}': privacy needs authentication")
    if user.auth is not AuthProtocol.NONE and len(user.auth_password) < 8:
        raise ValueError(f"usm-user '{user.name}': set auth-password, 8 characters or more")
    if user.priv is not PrivProtocol.NONE and len(user.priv_password) < 8:
        raise ValueError(f"usm-user '{user.name}': set priv-password, 8 characters or more")


class _SnmpPending:
    """One commit's SNMP nodes: the agent is reconfigured once both are known."""

    def __init__(self) -> None:
        self.pending: dict[str, object] = {}

    def record(self, path: str, config: object) -> None:
        self.pending[path] = config

    def current(self, path: str):
        return self.pending[path] if path in self.pending else RUNTIME.config(path)

    async def settle(self) -> None:
        from usmd_rdsh.snmp.agent import (  # pylint: disable=import-outside-toplevel
            parse_engine_id,
            parse_managers,
            parse_receivers,
        )

        if not self.pending:
            return
        try:
            config: SnmpConfig = self.current("system snmp")
            users: dict[str, UsmUserConfig] = self.current("system usm-user")
        finally:
            self.pending = {}
        for user in users.values():
            check_usm_user(user)
        if config.status and not config.community and not users:
            raise ValueError("set community (v2c) or add a usm-user (v3) before enabling "
                             "the SNMP agent")
        if config.community and len(config.community) > 255:
            raise ValueError("a community is at most 255 characters")
        parse_managers(config.allowed_managers)
        parse_receivers(config.trap_receivers)
        if config.engine_id:
            parse_engine_id(config.engine_id)
        if config.trap_version == TrapVersion.V3 and config.trap_receivers                 and config.trap_user not in users:
            raise ValueError("v3 traps: set trap-user to one of the usm-user names")
        if RUNTIME.snmp is not None:
            await RUNTIME.snmp.reconfigure(config, users)


SNMP = _SnmpPending()


@view("system snmp", model=SnmpConfig, **NODE_ACCESS)
class SnmpView(ConfigNode):
    """SNMP agent (sysObjectID 1.3.6.1.4.1.66200.3.1.1) and its traps; disable with
    'set status disable'."""

    async def apply(self, config: SnmpConfig) -> None:
        SNMP.record("system snmp", config)

    async def settle(self) -> None:
        await SNMP.settle()


@view("system usm-user", model=UsmUserConfig, table=True, key="name", **NODE_ACCESS)
class UsmUserView(ConfigNode):
    """SNMPv3 users of the agent: authentication and privacy of each."""

    async def apply(self, config: dict[str, UsmUserConfig]) -> None:
        for user in config.values():
            check_usm_user(user)
        SNMP.record("system usm-user", config)

    async def settle(self) -> None:
        await SNMP.settle()
