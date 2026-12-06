# Cluster PostgreSQL pour les services internes

Un cluster PostgreSQL sur trois nœuds USMD, prévu pour accueillir les bases de tous les services internes. On y gère les utilisateurs, les bases, les rôles, les permissions et les tables depuis un réseau d'administration dédié.

Cette procédure s'appuie sur le code : `node/services.py` (fichier de service, `packages`, `management`), `node/balance.py` (VIP, filtre de sources), `cli/bridge.py` (signature) et `readme/demo-pg/pg.sh` (le cluster). La démonstration pas à pas, avec les pannes, est dans [demo-pg/README.md](demo-pg/README.md).

## Ce qu'on obtient

| Élément | Rôle |
|---|---|
| Une instance par nœud | Un primaire et deux réplicas en streaming asynchrone. Un réplica se promeut si le primaire disparaît. |
| **VIP applicative** (`balance`) | L'adresse unique des services internes. Elle envoie les connexions au primaire seul (`probe`). |
| **VIP de gestion** (`management`) | L'adresse d'administration, dans son propre VLAN. Seules les sources de `allow` la joignent, et sur le port 5432 seulement. |
| Rôle `dba` | L'administrateur : il crée les rôles et les bases, sans être superutilisateur. Il est refusé sur la VIP applicative. |
| `postgres` | Le superutilisateur, joignable seulement par le socket local du nœud primaire. |

Les deux VIP sont portées par le même nœud, élu par le maître Raft. Elles basculent ensemble sur un autre nœud si celui-ci tombe.

## 0. Plan d'adressage

Valeurs d'exemple utilisées dans toute la procédure. Remplacez-les par les vôtres.

| Quoi | Exemple |
|---|---|
| node1, node2, node3 (réseau physique `eth0`) | `172.27.191.11`, `.12`, `.13` /20 |
| VIP applicative, sans VLAN | `172.27.191.240/20` : libre, hors de la plage DHCP |
| VLAN de gestion | `99`, préfixe `10.99.0.0/24` |
| VIP de gestion | `10.99.0.40/24` |
| Postes d'administration | dans `10.99.0.0/24` |
| Service | `pg`, id `0e1` (port exposé 60225), aire `front` (`10.80.0.0/16`), VIP SP `10.80.0.40` |
| Mutation | `pgcluster`, de 2 à 3 instances |

## 1. Prérequis

1. **Les trois nœuds installés** avec `scripts/install.sh` : même USD, admis, Actifs (voir le README principal). Sur l'autorité, `show topology` doit lister les trois nœuds.
2. **Le VLAN 99 tagué** sur le port du switch de **chacun** des trois nœuds : la VIP de gestion peut passer sur n'importe lequel. Le nœud porteur crée lui-même `eth0.99` ; rien à configurer sur les machines.
3. **Les postes d'administration dans le VLAN 99**, dans `10.99.0.0/24`. Le porteur n'a pas de passerelle dans ce VLAN : il répond aux sources du préfixe, pas à un autre réseau.
4. **`apt-get` et `systemctl`** dans `/etc/usmd-root/commands` sur chaque nœud. C'est le cas par défaut avec `install.sh`.

Rien à installer à la main : le service déclare `packages: [postgresql]`, que chaque nœud installe avant `build`.

## 2. Les fichiers, sur l'autorité

Les trois fichiers de `readme/demo-pg/` :

| Fichier | Contenu |
|---|---|
| `pg.yaml` | Fichier de service : paquets, `expose`, les deux VIP, séquences |
| `pg.sh` | Démarrage, copie du primaire, suivi, promotion, sonde, `pg_hba`, rôles |
| `pg.env` | Mots de passe, sources autorisées, VIP applicative, seuil de promotion |

Copiez-les là où l'autorité les lit :

```bash
sudo install -d -o usmd -g usmd -m 755 /etc/usmd/services
```
```bash
sudo install -o usmd -g usmd -m 640 ~/USMD-RDSH/readme/demo-pg/{pg.yaml,pg.sh,pg.env} /etc/usmd/services/
```

### `pg.yaml`

Décommentez `management:` et vérifiez les adresses :

```yaml
name: pg
type: dynamic
expose: {port: 5432, protocol: tcp}
balance: {vip: 172.27.191.240/20, port: 5432, vlan: 0, mode: snat}
management: {vip: 10.99.0.40/24, port: 5432, vlan: 99, allow: [10.99.0.0/24]}
packages: [postgresql]
```

Le reste du fichier (séquences `build`, `check_health`, `probe`, `peers_changed`, `unbuild`, `update`, `emergency`) ne change pas. La première étape de `build` arrête le PostgreSQL du système (`systemctl disable --now postgresql`), que le paquet démarre sur le port 5432.

Règles vérifiées au commit :
- `management` exige `expose` ;
- la VIP de gestion doit différer de toute autre VIP ;
- `allow` est une liste de préfixes IPv4 ; vide, toute source passe ;
- une VIP dans un VLAN a son propre réseau : son préfixe ne contient l'adresse d'aucun nœud. Sinon, le porteur enverrait le réseau des nœuds dans le VLAN et se couperait des autres.

### `pg.env`

```sh
PG_REPL_PASSWORD=<long, aléatoire>
PG_DBA_PASSWORD=<long, aléatoire>
PG_APP_PASSWORD=
PG_ALLOW="172.27.191.11/32 172.27.191.12/32 172.27.191.13/32 172.27.191.240/32"
PG_APP_VIP=172.27.191.240/20
PG_ADMIN_ROLES="dba"
PG_PROMOTE_AFTER=3
```

- **Pas d'apostrophe** dans les mots de passe : `pg.sh` les place dans du SQL entre apostrophes.
- **`PG_APP_PASSWORD` vide** : pas de base de démonstration `app`.
- **`PG_ALLOW`** : les adresses que PostgreSQL voit, et seulement celles-là :
  - les trois nœuds (la réplication ; et les connexions de la VIP de gestion, qui arrivent avec l'adresse du nœud porteur quand elle est dans un VLAN) ;
  - la VIP applicative (en `snat` sur l'interface physique, les connexions des services arrivent avec cette adresse) ;
  - la VIP de gestion elle-même si elle n'est pas dans un VLAN (`vlan: 0`) : ses connexions arrivent alors avec son adresse.

  C'est vrai quelle que soit l'instance qui reçoit, celle du porteur comprise (chaîne `nat input` de `ip usmd_balance`).

  Toute autre machine du réseau qui viserait directement le port 5432 d'un nœud est refusée par `pg_hba`.
- **`PG_APP_VIP`** : `pg.sh` écrit `host all dba 172.27.191.240/32 reject` en tête de `pg_hba.conf`. `dba` ne passe donc que par la VIP de gestion, ou depuis un nœud.

`pg.sh` réécrit `pg_hba.conf` à chaque démarrage, sur chaque instance, à partir de `pg.env`, puis recharge la configuration. Ne modifiez pas `pg_hba.conf` à la main : la prochaine mise à jour l'écraserait.

Chaque nœud de l'USD reçoit `pg.env` : utilisez des mots de passe propres à ce cluster.

## 3. Le service et la mutation, sur l'autorité (`sudo usmd`)

Si `show service-area summary` ne liste pas `front` :

```
config service-area
edit front
set id 1
set prefix 10.80.0.0
set prefix-length 16
next
end
```

Puis :

```
config service
edit pg
set id 0e1
set area front
set type dynamic
set vip 10.80.0.40
set service-file /etc/usmd/services/pg.yaml
set files /etc/usmd/services/pg.sh /etc/usmd/services/pg.env
next
end
config mutation
edit pgcluster
set services pg
set min-instances 2
set max-instances 3
next
end
```

Chaque `end` doit répondre `Committed`. Au commit, l'autorité lit `pg.yaml` et ses pièces jointes, refuse ce qu'un nœud refuserait, puis signe la mutation.

Contrôles :
- `show service catalog` : `pg` en `ok` ;
- `show service balance` : deux lignes `pg`, la VIP applicative (`5432/tcp snat`) et la VIP de gestion (`5432/tcp management, from 10.99.0.0/24`), porteur `none`.

## 4. Démarrer le cluster

Un nœud à la fois, **node1 d'abord** : la première instance fait `initdb` et devient le primaire. Les suivantes copient le primaire.

1. Sur node1 : `execute node transmute mutation=pgcluster`
2. `show mutation status` : `pg build` puis `pg check_health` à `ok`. La première fois, l'installation de `postgresql` allonge le `build`.
3. `show service balance` : porteur node1 `(self)` sur les deux lignes, interface `eth0` pour l'une et `eth0.99` pour l'autre.
4. Sur la machine node1, les deux VIP sont posées :
   ```bash
   ip -4 addr show eth0; ip -4 addr show eth0.99
   ```
5. Sur node2, puis node3 : `execute node transmute mutation=pgcluster`. `show service exposure` doit afficher Clients `no (probe)` (réplica), et le journal du cluster `copied from the primary` puis `replica of the primary` :
   ```bash
   sudo tail /var/lib/usmd/.usmd/services/pg/cluster.log
   ```
6. Sur le nœud primaire, les deux réplicas en streaming :
   ```bash
   sudo -u usmd psql -h /var/lib/usmd/.usmd/services/pg/run -U postgres -c "SELECT application_name, client_addr, state FROM pg_stat_replication"
   ```

## 5. Vérifier les accès

Depuis un poste d'administration du VLAN 99 :

| Test | Résultat attendu |
|---|---|
| `psql "host=10.99.0.40 user=dba dbname=postgres"` | Connecté. |
| `psql "host=172.27.191.240 user=dba dbname=postgres"` | `pg_hba.conf rejects connection … user "dba"` |
| `ssh 10.99.0.40` | Pas de réponse : la chaîne `guard` ne laisse passer que le port 5432. |
| Le même `psql` sur la VIP de gestion depuis une adresse hors de `10.99.0.0/24` | Pas de réponse. |

Sur le nœud porteur, les règles posées :
```bash
sudo nft list table ip usmd_balance
```
La chaîne `guard` (prerouting, priorité -150) accepte `ip saddr { 10.99.0.0/24 } ip daddr 10.99.0.40 tcp dport 5432`, puis jette (`drop`) tout le reste à destination de `10.99.0.40`.

## 6. Administrer : utilisateurs, bases, rôles, permissions, tables

Toutes les commandes passent par la VIP de gestion, en `dba` :

```bash
psql "host=10.99.0.40 user=dba dbname=postgres"
```

La VIP mène toujours au primaire, et les réplicas reçoivent tout par la réplication. Il n'y a rien à refaire nœud par nœud.

### Le modèle : un service interne, une base

Pour chaque service migré (ici `gitea`) :

| Objet | Rôle |
|---|---|
| Rôle `gitea` (LOGIN) | Le compte du service. Il possède sa base et son schéma, et peut donc lancer ses propres migrations. |
| Base `gitea`, schéma `gitea` | Ses données. |
| Rôle `gitea_ro` (NOLOGIN) | La lecture seule, à donner à des personnes ou à des outils. |

```sql
-- Le compte du service. dba en devient membre : il peut ensuite agir pour lui.
CREATE ROLE gitea LOGIN;
\password gitea
GRANT gitea TO dba;

-- Sa base : personne d'autre ne s'y connecte.
CREATE DATABASE gitea OWNER gitea;
REVOKE ALL ON DATABASE gitea FROM PUBLIC;

\c gitea
-- Son schéma, et rien dans public.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA gitea AUTHORIZATION gitea;
ALTER ROLE gitea IN DATABASE gitea SET search_path = gitea;

-- La lecture seule, y compris sur les tables créées plus tard par gitea.
CREATE ROLE gitea_ro NOLOGIN;
GRANT CONNECT ON DATABASE gitea TO gitea_ro;
GRANT USAGE ON SCHEMA gitea TO gitea_ro;
GRANT SELECT ON ALL TABLES IN SCHEMA gitea TO gitea_ro;
ALTER DEFAULT PRIVILEGES FOR ROLE gitea IN SCHEMA gitea GRANT SELECT ON TABLES TO gitea_ro;
```

`\password` demande le mot de passe sans l'écrire dans l'historique. Il l'envoie déjà chiffré (SCRAM).

### Utilisateurs

```sql
CREATE ROLE alice LOGIN;           -- une personne
\password alice
GRANT gitea_ro TO alice;           -- lecture seule sur gitea
REVOKE gitea_ro FROM alice;
ALTER ROLE alice NOLOGIN;          -- suspendre sans supprimer
ALTER ROLE alice VALID UNTIL '2027-06-30';
DROP ROLE alice;
```

### Tables

Une table créée par `dba` appartiendrait à `dba`. Pour qu'elle appartienne au service, endossez son rôle :

```sql
\c gitea
SET ROLE gitea;
CREATE TABLE gitea.audit (id bigserial PRIMARY KEY, at timestamptz NOT NULL DEFAULT now(), what text NOT NULL);
RESET ROLE;
```

Droits plus fins, par exemple un rôle d'écriture sans DDL :

```sql
CREATE ROLE gitea_rw NOLOGIN;
GRANT CONNECT ON DATABASE gitea TO gitea_rw;
GRANT USAGE ON SCHEMA gitea TO gitea_rw;
GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA gitea TO gitea_rw;
GRANT USAGE ON ALL SEQUENCES IN SCHEMA gitea TO gitea_rw;
ALTER DEFAULT PRIVILEGES FOR ROLE gitea IN SCHEMA gitea GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO gitea_rw;
ALTER DEFAULT PRIVILEGES FOR ROLE gitea IN SCHEMA gitea GRANT USAGE ON SEQUENCES TO gitea_rw;
```

### Consulter

| Commande psql | Montre |
|---|---|
| `\du` | Rôles, attributs, appartenances |
| `\l` | Bases, propriétaires, droits de connexion |
| `\dn+` | Schémas et leurs droits |
| `\dt gitea.*` | Tables d'un schéma |
| `\dp gitea.*` | Droits sur les tables |
| `\ddp` | Droits par défaut |
| `SELECT datname, usename, client_addr, state FROM pg_stat_activity;` | Connexions en cours |

### Retirer un service

```sql
DROP DATABASE gitea WITH (FORCE);  -- coupe ses connexions
DROP ROLE gitea_ro;
DROP ROLE gitea;
```

### Ce que dba ne peut pas faire

`dba` a `CREATEROLE CREATEDB`, sans `SUPERUSER`. Sur PostgreSQL 16 et suivants, il ne gère que les rôles qu'il a créés. Les extensions de confiance (`pgcrypto`, `citext`, `uuid-ossp`, `hstore`, `pg_trgm`…) se créent avec le rôle propriétaire de la base (`SET ROLE gitea; CREATE EXTENSION citext;`).

Pour le reste (extension non approuvée, paramètre serveur, rôle superutilisateur), passez par `postgres`, sur le nœud primaire, par le socket local :

```bash
sudo -u usmd psql -h /var/lib/usmd/.usmd/services/pg/run -U postgres
```

Le primaire est le nœud dont `show service exposure` affiche Clients `yes`.

## 7. Migrer un service interne

1. Créez son rôle et sa base (§ 6).
2. Videz l'ancienne base, depuis un poste qui la joint :
   ```bash
   pg_dump -Fc -h <ancien serveur> -U <ancien compte> -d <ancienne base> -f gitea.dump
   ```
3. Restaurez-la par la VIP de gestion, en `dba`, en attribuant tous les objets au service :
   ```bash
   pg_restore -h 10.99.0.40 -U dba -d gitea --role=gitea --no-owner --no-privileges gitea.dump
   ```
   `--role=gitea` fonctionne parce que `dba` est membre de `gitea`.
4. Reprenez les droits de lecture (`GRANT SELECT ON ALL TABLES IN SCHEMA …`). Si le dump crée ses objets dans `public` et non dans `gitea`, adaptez le schéma du § 6.
5. Pointez le service vers la VIP applicative :
   ```
   host=172.27.191.240 port=5432 dbname=gitea user=gitea
   ```
   L'application doit savoir se reconnecter : une bascule coupe les connexions pendant 30 à 40 s.
6. Comparez le nombre de lignes des grosses tables entre l'ancienne et la nouvelle base, puis arrêtez l'ancienne.

## 8. Exploitation

### Changer un mot de passe de `pg.env`, les sources, la VIP applicative

1. Modifiez `/etc/usmd/services/pg.env` sur l'autorité.
2. Faites signer à nouveau, avec n'importe quel commit qui touche la configuration, par exemple :
   ```
   config service
   edit pg
   set files /etc/usmd/services/pg.sh /etc/usmd/services/pg.env
   next
   end
   ```
   À chaque commit, l'autorité relit les fichiers de service et leurs pièces jointes. Une mutation dont le contenu a changé est signée à nouveau.
3. Chaque nœud lance `update` (`pg.sh start`) : `pg_hba.conf` est réécrit et rechargé partout, et les rôles `repl` et `dba` reprennent leurs mots de passe sur le primaire.

Les mots de passe des rôles créés à la main (`gitea`, `alice`…) se changent en SQL (`\password`), pas dans `pg.env`.

### Changer la VIP de gestion, le VLAN ou les sources autorisées

Modifiez `management:` dans `pg.yaml`, puis faites un commit comme ci-dessus. Le porteur retire l'ancienne adresse et ses règles, puis pose les nouvelles.

### Surveiller

| Commande | Montre |
|---|---|
| `show service balance` | Porteur des deux VIP, secours, connexions |
| `show service exposure` | Le primaire (Clients `yes`), les réplicas (`no (probe)`) |
| `show mutation status` | État des séquences sur le nœud |
| `cluster.log` | Copies, suivis, promotions, doubles primaires |
| `pg_stat_replication` (sur le primaire) | Réplicas et retard |

### Pannes

Comportement détaillé et testé : [demo-pg/README.md](demo-pg/README.md), § 7 à 9.

- **Primaire perdu** : le réplica le plus avancé se promeut après `PG_PROMOTE_AFTER` contrôles. Les VIP envoient alors les connexions vers lui.
- **Ancien primaire de retour** : il met ses données de côté (`pg.before-<date>`), copie le nouveau primaire et devient réplica. Supprimez `pg.before-*` une fois inutile.
- **Porteur des VIP perdu** : un autre nœud reprend les deux VIP ensemble (ARP gratuit sur `eth0` et sur `eth0.99`).

## Limites

- **Réplication asynchrone** : les dernières transactions d'un primaire qui tombe peuvent manquer au nouveau primaire. Elles restent dans `pg.before-<date>`.
- **Partition réseau** : un primaire isolé reste primaire de son côté, jusqu'au retour du réseau.
- **Filtrage des services internes** : PostgreSQL voit toutes les connexions de la VIP applicative avec la même adresse. Il ne peut donc pas distinguer un service d'un autre par son adresse. Chaque service a son propre compte et son mot de passe, et sa base est fermée aux autres (`REVOKE ALL … FROM PUBLIC`). Un filtrage par source se fait en amont de la VIP.
- **Postes d'administration** : seulement dans le préfixe du VLAN de gestion (voir les prérequis).
- **Pas de sauvegarde** : la réplication protège d'une panne de nœud, pas d'un `DROP` ni d'une erreur applicative. Prévoyez des `pg_dump` réguliers par la VIP de gestion, ou un outil de sauvegarde continue.
- **Essayé sur VM sans VLAN seulement** : le Default Switch Hyper-V des VM de test ne transporte pas les VLAN. La VIP de gestion y a été essayée avec `vlan: 0` (recette EXPO-42, EXPO-46) ; le cas VLAN n'est vérifié que par les tests et par `nft -c`.
