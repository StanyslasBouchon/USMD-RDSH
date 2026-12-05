# Paquets des services et mutations éphémères

Deux extensions (hors draft) pour changer le système des nœuds sans écrire les étapes à la main :

- **les paquets d'un service** : le nœud installe ce dont le service a besoin, à sa création comme à sa mise à jour ;
- **les mutations éphémères** : un travail ponctuel, signé par l'autorité, que des nœuds exécutent une seule fois (mise à jour d'un paquet sur tout le cluster, installation et configuration d'un logiciel…) ;
- **les préparations d'une mutation** : des mutations éphémères reliées à une mutation, que chaque nœud exécute une fois avant d'en construire les services.

Tout passe par le relais root installé par `scripts/install.sh` (`sudo usmd-root <commande>`) : seules les commandes listées dans `/etc/usmd-root/commands` tournent en root. `apt-get` y figure par défaut.

---

## 1. Paquets d'un service

### Les déclarer

Deux façons, cumulables.

**Dans le fichier de service** (clé `packages`) :

```yaml
name: web
packages: [nginx, "openssl=3.0.*"]
build:
  - command: sudo usmd-root install -m 644 "$USMD_FILES_DIR/site.conf" /etc/nginx/conf.d/
  - command: sudo usmd-root systemctl restart nginx
unbuild:
  - command: sudo usmd-root systemctl stop nginx
```

**Dans la configuration de l'autorité** (sans toucher au fichier) :

```
config service
edit web
set packages nginx curl
next
end
```

Les deux listes sont fusionnées (dans cet ordre, sans doublon) dans le fichier de service signé avec la mutation. Un nom de paquet suit ce que prend le gestionnaire : `nom`, `nom=version`, `nom/suite`, `nom:arch` ; ni espace ni caractère du shell (le nœud refuse le fichier sinon).

### Ce que fait le nœud

Avant **`build`** (transmutation, redémarrage, reprise) et avant **`update`** (nouvelle version de la mutation), le nœud :

1. lance `sudo usmd-root apt-get install -y --no-install-recommends <paquets>` ;
2. si l'installation échoue, rafraîchit l'index (`sudo usmd-root apt-get update`) et réessaie une fois ;
3. si elle échoue encore, la séquence échoue avant sa première étape (le build échoue, ou l'update revient en arrière comme d'habitude).

Un service sans séquence `update` n'est pas sauté pour autant : si la nouvelle version de la mutation lui ajoute des paquets (ou change sa liste), le nœud les installe, puis lance son `check_health` comme après un `update`. Si la liste n'a pas changé, rien n'est relancé. L'installation est idempotente : un paquet déjà là ne coûte presque rien. Délai : 30 minutes pour chaque commande d'installation. `unbuild`, `emergency`, `check_health` n'installent rien, et rien n'est désinstallé à l'`unbuild` (un autre service peut s'en servir) : ajouter un `apt-get remove` dans `unbuild` si besoin.

Le résultat apparaît dans `show mutation status` (dernières exécutions) et dans les journaux, comme les autres étapes.

### Autre distribution que Debian/Ubuntu

Les commandes se règlent par nœud :

```
config system service-host
set package-install "sudo usmd-root dnf install -y"
set package-refresh "sudo usmd-root dnf makecache"
end
```

Les noms de paquets sont ajoutés à la fin de `package-install`, chacun entre guillemets. `package-install` vide : rien n'est installé (le nœud le signale dans le journal de la séquence). `dnf` doit alors être ajouté à `/etc/usmd-root/commands`.

---

## 2. Mutations éphémères

Une mutation est un rôle qu'un nœud garde ; une **mutation éphémère** est un changement qu'un nœud fait **une fois** puis oublie. Elle ne change ni la mutation du nœud, ni son état, ni le catalogue.

### Le fichier

Un document YAML, au format du fichier de service réduit à ce qu'il faut pour un travail ponctuel :

| Clé | Rôle |
|---|---|
| `name` | Obligatoire : le nom qu'affichent journaux et historique (64 caractères au plus) |
| `packages` | Paquets installés d'abord, comme pour un service (même commande, même nouvel essai) |
| `files` | Fichiers (nom → base64), écrits dans `$USMD_FILES_DIR` puis effacés à la fin. Plus simple : `files=` à la signature (voir plus bas) |
| `run` | Les étapes : `command` (et `timeout`, 300 s par défaut) ; la première qui échoue arrête tout |
| `check` | Facultatif : étapes lancées après `run` ; leur échec fait échouer le travail |

Il faut au moins `packages` ou `run`. Pas d'`action:` ici.

Variables reçues par chaque commande : `USMD_EPHEMERAL` (nom), `USMD_EPHEMERAL_ID`, `USMD_NODE_ID`, `USMD_NODE_ADDRESS`, `USMD_USDN`, `USMD_MUTATION` (celle que le nœud héberge, ou vide), `USMD_SEQUENCE` (`run` ou `check`), `USMD_FILES_DIR`.

### Sécurité

- **Rien ne s'exécute sans la signature de l'autorité USC**, la clé qui signe déjà les mutations. L'operator élu ne fait que transporter le travail ; chaque nœud vérifie la signature lui-même.
- La signature couvre un **identifiant aléatoire** et une **fenêtre de validité** (60 minutes par défaut, 7 jours au plus). Un nœud exécute un identifiant une seule fois, s'en souvient après un redémarrage (`ephemeral.json` dans son répertoire d'état), et refuse un travail expiré : un fichier signé ne peut pas être rejoué. Pour relancer, on signe à nouveau.
- Les commandes tournent avec le compte du nœud, dans son bac à sable ; ce qui touche le système passe par `sudo usmd-root`, donc par la liste de root.
- Les horloges doivent être à l'heure (5 minutes de tolérance sur la date d'émission).

### 1. Signer (sur le nœud qui détient la clé USC)

```
usmd# execute ephemeral sign file=/root/snmpd.yaml files=/root/snmpd.conf validity_minutes=120
Ephemeral mutation  snmpd
Identifier          3f0c9a…
Accepted until      2026-12-05 18:42:10
Signed file         /root/snmpd.yaml.signed
```

`files=` accepte plusieurs chemins séparés par des virgules ; leur nom de base devient le nom dans `$USMD_FILES_DIR`. `out=` choisit le fichier signé (par défaut `<fichier>.signed`). La commande demande `api:manage`, comme `execute authority token create`.

Le fichier signé est une ligne de texte : on le copie (scp) vers l'operator.

### 2. Déployer (depuis un usc-operator ou un usd-operator élu)

```
usmd# execute ephemeral deploy file=/root/snmpd.yaml.signed targets="mutation web" batch=1
Run this ephemeral mutation on 'mutation web', 1 node(s) at a time? [y/N] y
Batch 1/3: 01JE…N1
  01JE…N1: succeeded
Batch 2/3: 01JE…N2
  01JE…N2: succeeded
Batch 3/3: 01JE…N3
  01JE…N3: succeeded
Node      Address        Result     Seconds
01JE…N1   192.168.1.11   succeeded  14.2
…
snmpd (3f0c9a1b): 3/3 node(s) succeeded
```

| Argument | Rôle |
|---|---|
| `file` | Le fichier signé. Si l'operator est aussi l'autorité, un fichier YAML est accepté et signé à la volée (60 min) |
| `targets` | Les nœuds, comme après `on` : `all`, `mutation <nom>`, `usd <USDN>`, `area <nom>`, `node <id\|adresse>`, `state <état>`, `role <rôle>`, combinables (`"mutation web area front"`) |
| `batch` | Nœuds à la fois (1 par défaut : déploiement progressif). Le lot suivant ne part que si le lot courant a entièrement réussi. `0` : tous en même temps |
| `keep_going` | `true` : continuer les lots suivants malgré un échec |
| `timeout` | Secondes laissées à chaque nœud (1800 par défaut) |

Au premier échec (sans `keep_going`), les nœuds restants sont marqués `not run` et la sortie montre le journal des nœuds en échec. Un nœud injoignable compte comme un échec (`error`).

Le déploiement est asynchrone pour les nœuds : l'operator lance le travail, puis demande son état toutes les 2 s (une installation de paquets dépasse largement le délai d'une requête NCP). Si la console de l'operator est fermée en cours de route, les nœuds terminent quand même ; relancer le même fichier signé ne les fait pas recommencer : il rapporte le résultat qu'ils ont déjà.

Un usc-operator atteint aussi les nœuds des autres USD (`targets="usd <USDN>"`), par l'usc-operator de ces USD, comme `on`.

### 3. Sur un seul nœud, sans operator

```
usmd# execute ephemeral run file=/root/snmpd.yaml.signed
```

Exécute le travail ici et attend sa fin (droits `usmd:write`). Utile pour essayer un travail sur un nœud avant de le déployer.

### 4. Consulter

```
usmd# show ephemeral
Id        Name    Started              Result     Seconds  From
3f0c9a1b  snmpd   2026-12-05 16:43:01  succeeded  14.2     01JE…OP via 192.168.1.10
usmd# show ephemeral id=3f0c
```

`id=` (le début suffit) affiche le journal complet du travail (les 20 dernières lignes de chaque commande). Les 50 derniers travaux sont gardés, plus tous ceux encore valides. `show node events` signale aussi le début et la fin de chaque travail. Un travail coupé par l'arrêt du nœud apparaît `interrupted` et n'est pas relancé.

### 5. Depuis l'interface web

La page **Mutations éphémères** (menu Administration, `#/ephemeral`) fait la même chose sans fichier sur le nœud :

- **Travail** : on écrit le YAML (bouton « Modèle » pour partir d'un exemple), on ouvre un fichier `.yaml` ou `.signed`, ou on colle un travail déjà signé. « Joindre des fichiers… » ajoute des fichiers à un travail YAML (512 Kio en tout). Un travail signé porte déjà les siens.
- **Ce qu'il fera** : le nœud vérifie le travail à chaque modification et affiche son nom, ses paquets, ses fichiers et ses étapes `run` et `check`. Pour un travail signé, il affiche aussi l'identifiant, la date limite et, s'il le refuse, la raison (signature d'une autre autorité, expiré…).
- **Exécuter** : les cibles (comme après `on`, avec des suggestions tirées des nœuds connus), le nombre de nœuds par lot, la poursuite après un échec, le délai par nœud, et la validité de la signature pour un travail YAML. Les boutons :
  - « Signer et télécharger » (sur l'autorité) remplace le YAML par le travail signé et le télécharge (`<nom>.signed`), pour le déployer depuis un autre nœud ;
  - « Exécuter sur ce nœud » équivaut à `execute ephemeral run` ;
  - « Déployer » équivaut à `execute ephemeral deploy`, avec le même code.
- **Déploiements** : chaque déploiement lancé depuis la page continue sur le nœud même si on ferme la page. On le suit nœud par nœud (en attente, en cours, réussi, échec, non exécuté), avec une barre de progression. Cliquer un nœud affiche sa sortie. Les 20 derniers déploiements restent affichés jusqu'au redémarrage du nœud.
- **Exécutées sur ce nœud** : c'est `show ephemeral`, préparations comprises. Cliquer une ligne affiche le journal.

Sur un nœud qui n'est pas l'autorité, on colle un travail signé : un YAML ne peut pas y être exécuté. Droits : la lecture suffit pour consulter. Signer, exécuter et déployer demandent `usmd:write`, car un jeton web n'a jamais `api:manage`. Sur l'autorité, `run` et `deploy` signaient déjà un YAML avec ce même droit.

---

## 3. Exemples

### Mise à jour progressive d'un paquet sur tout un rôle

`openssl-upgrade.yaml` :

```yaml
name: openssl-upgrade
run:
  - command: sudo usmd-root apt-get update
    timeout: 600
  - command: sudo usmd-root apt-get install -y --only-upgrade openssl libssl3
    timeout: 1800
  - command: sudo usmd-root systemctl restart nginx
check:
  - command: sudo usmd-root systemctl is-active nginx
  - command: curl -fsS -o /dev/null "http://127.0.0.1/"
```

```
usmd# execute ephemeral sign file=openssl-upgrade.yaml
usmd# execute ephemeral deploy file=openssl-upgrade.yaml.signed targets="mutation web" batch=1
```

Un nœud à la fois ; le premier `check` raté arrête le déploiement avant de toucher aux autres. Pour un service derrière une VIP de répartition, `batch=1` garde toujours les autres instances en service.

### Installer et configurer snmpd

Le nœud sert déjà la MIB de l'hôte et USMD-MIB par son propre agent (`config system snmp`, recette annexe D) : se servir de net-snmp seulement si un outil l'exige. Les deux ne peuvent pas écouter le même port : donner à snmpd un autre port (ici 1161), ou couper l'agent du nœud.

`snmpd.conf` (sur l'autorité) :

```
agentAddress udp:1161
rocommunity  supervision 192.168.1.0/24
sysLocation  Salle serveurs
sysContact   admin@example.org
```

`snmpd.yaml` :

```yaml
name: snmpd
packages: [snmpd]
run:
  - command: sudo usmd-root install -m 600 -o root -g root "$USMD_FILES_DIR/snmpd.conf" /etc/snmp/snmpd.conf
  - command: sudo usmd-root systemctl enable snmpd
  - command: sudo usmd-root systemctl restart snmpd
check:
  - command: sudo usmd-root systemctl is-active snmpd
```

```
usmd# execute ephemeral sign file=snmpd.yaml files=snmpd.conf
usmd# execute ephemeral deploy file=snmpd.yaml.signed targets=all batch=0
```

`install` doit figurer dans `/etc/usmd-root/commands` (`/usr/bin/install`) ; l'ajouter sinon. `batch=0` : tous les nœuds en même temps, rien ne dépend de l'ordre ici.

### Pour qu'un nouveau nœud l'ait aussi

Une mutation éphémère ne touche que les nœuds présents au déploiement. Ce que **chaque** nœud d'un rôle doit avoir, y compris ceux qui le prendront plus tard, appartient à ce rôle : soit au fichier de service (`packages`, `build`), soit à une **préparation** de la mutation (section 4). La mutation éphémère sert à appliquer le changement tout de suite.

---

## 4. Préparations d'une mutation

Une préparation est une mutation éphémère **reliée à une mutation** : chaque nœud qui prend la mutation l'exécute une fois, avant de construire les services, pour préparer leur installation (dépôt de paquets, agent de supervision, réglages du noyau, utilisateur système…). Une mutation peut en avoir plusieurs, exécutées dans l'ordre déclaré, et une préparation peut servir à plusieurs mutations.

### Les déclarer (sur l'autorité)

Le fichier de travail a le format d'une mutation éphémère (`packages`, `files`, `run`, `check` ; `name` est facultatif, c'est le nom de la préparation qui compte) :

```
config preparation
edit depot
set job-file /etc/usmd/prepare/depot.yaml
set files /etc/usmd/prepare/depot.list /etc/usmd/prepare/depot.gpg
next
edit snmpd
set job-file /etc/usmd/prepare/snmpd.yaml
set files /etc/usmd/prepare/snmpd.conf
next
end
config mutation
edit web
set prepare depot snmpd
next
end
```

Au commit, l'autorité lit les fichiers et place chaque préparation, avec ses fichiers joints, en tête du fichier de service signé de la mutation, sous forme de documents `prepare: <nom>`. Les préparations sont donc **signées avec la mutation** : ni date d'expiration, ni signature à refaire. Un commit est refusé si une préparation est inconnue, sans fichier de travail, ou invalide (ni `packages` ni `run`, `action:`…). Les autres nœuds ne voient que les noms (`config preparation` et `prepare` de `config mutation` y sont réécrits depuis ce qui est en vigueur, comme le reste de la configuration de l'autorité).

### Ce que fait le nœud

- **Transmutation** (manuelle, délégation, reprise d'un nœud muet) : après l'obtention des identifiants de gestion, il exécute les préparations qu'il n'a pas encore réussies, dans l'ordre, puis construit les services. Si une préparation échoue, rien n'est construit et le nœud passe en urgence, comme pour un build raté.
- **Une fois par nœud** : chaque préparation est retenue par l'empreinte de son nom de mutation et de son contenu (`ephemeral.json`). Un redémarrage, une reconstruction ou un aller-retour de transmutation ne la relancent pas. Une préparation **en échec** est retentée la fois suivante.
- **Nouvelle version de la mutation** : une préparation modifiée (ou ajoutée) a une nouvelle empreinte ; les nœuds qui hébergent la mutation l'exécutent avant l'`update` des services. Si elle échoue, la nouvelle version est refusée et l'ancienne gardée, comme pour un `update` raté. Les préparations retirées de la mutation sont oubliées.
- **Reprise au démarrage** : un nœud qui reprend sa mutation au redémarrage repasse par les préparations (sans rien relancer de ce qui a réussi).

Les variables et le répertoire de fichiers sont ceux d'une mutation éphémère (`USMD_EPHEMERAL` vaut le nom de la préparation, `USMD_MUTATION` la mutation hébergée).

### Consulter

- `show mutation status` : ligne « Preparations », état de chaque préparation de la mutation hébergée ;
- `show ephemeral` : les préparations y figurent avec l'origine `mutation <nom>` ; `show ephemeral id=<début>` donne leur journal ;
- `show node events` : début et fin de chaque préparation.

### Exemple : dépôt de paquets avant le service

`depot.yaml` :

```yaml
run:
  - command: sudo usmd-root install -m 644 "$USMD_FILES_DIR/depot.gpg" /usr/share/keyrings/depot.gpg
  - command: sudo usmd-root install -m 644 "$USMD_FILES_DIR/depot.list" /etc/apt/sources.list.d/depot.list
  - command: sudo usmd-root apt-get update
    timeout: 600
```

Le service `web` peut alors déclarer `packages: [monappli]`, un paquet de ce dépôt : la préparation passe avant l'installation des paquets du build.

### Compatibilité

Un nœud d'une version antérieure refuse un fichier de service qui contient des documents `prepare:` (« 'name' is required ») et ne peut plus construire la mutation : mettre tous les nœuds à jour avant de relier une préparation à une mutation.

---

## 5. Référence des commandes

| Commande | Droit | Rôle |
|---|---|---|
| `config service` → `edit <nom>` → `set packages a b` | autorité | Paquets ajoutés au fichier de service signé |
| `config system service-host` → `package-install`, `package-refresh` | `usmd:write` | Commandes d'installation de ce nœud |
| `execute ephemeral sign file= [files=] [validity_minutes=] [out=]` | `api:manage`, clé USC ici | Signe un travail |
| `execute ephemeral deploy file= targets= [batch=] [keep_going=] [timeout=]` | `usmd:write`, operator élu | Déploie par lots |
| `execute ephemeral run file=` | `usmd:write` | Exécute ici |
| `show ephemeral [id=]` | `usmd:read` | Historique, ou un travail avec son journal |
| Page web **Mutations éphémères** (`/web/ephemeral`) | `usmd:read`, `usmd:write` pour agir | Vérifier, signer (autorité), exécuter, déployer et suivre |
| `config preparation` → `edit <nom>` → `set job-file`, `set files` | autorité | Une préparation |
| `config mutation` → `edit <nom>` → `set prepare a b` | autorité | Préparations de la mutation, dans l'ordre |
| `show mutation status` | `usmd:read` | Dont l'état des préparations de la mutation hébergée |

Côté protocole, le transport est Operate (NCP 0x0016) : requête JSON `{"ephemeral": {"start": <signé>}}` puis `{"ephemeral": {"status": <id>}}`, réponse `{"job": {id, name, origin, started, status, duration, log}}` ou `{"error": …}`. Forme signée : `"USMD-EPHEMERAL-1"` ‖ string nom ‖ identifiant (16 o) ‖ u64 émission (ms) ‖ u64 expiration (ms) ‖ u32 longueur ‖ YAML, puis la signature Ed25519 (64 o), le tout en base64url. Le préfixe empêche qu'une signature de l'autorité passe pour un autre objet signé de la même clé. Une préparation est un document `prepare: <nom>` du fichier de service signé, identifiée sur le nœud par les 16 premiers octets de SHA-256(`"USMD-PREPARE-1|" ‖ mutation ‖ "|" ‖ document en YAML trié`). Code : `node/ephemeral.py` (`preparations`, `EphemeralHost.prepare`), `cli/actions/ephemeral.py` (`deploy`, partagé avec la page web), `web/ephemeral.py` et `web/static/ephemeral.js` (la page), `node/services.py` (`packages`), `cli/bridge.py` (`_preparation`), `Node.prepare_mutation` ; tests `tests/test_ephemeral.py`.
