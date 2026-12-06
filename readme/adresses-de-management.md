# Adresses de management de l'USC et de l'USD

Extension hors draft (recette ARCH-12.6) : l'USC et l'USD reçoivent chacun une adresse IP qui mène toujours au nœud autorisé à modifier le cluster et ses nœuds :

- l'adresse de l'**USD** est portée par l'**usd-operator** élu ;
- l'adresse de l'**USC** est portée par l'**usc-operator** élu.

Depuis ce nœud, `node <id>` et `on <cibles>` atteignent tous les autres nœuds [ARCH 12.5].

---

## 1. Fonctionnement

- **Signature.** L'autorité signe les deux adresses avec les propriétés de l'USD, comme paramètres d'extension : 0x0016 à 0x0018 pour l'adresse, la longueur de préfixe et le VLAN de l'USD, 0x0019 à 0x001B pour ceux de l'USC. Une version antérieure du nœud ignore ces codes. L'adresse de l'USC est portée par l'usc-operator de l'USD dont la configuration la déclare : ne la définis donc que dans **un seul** USD.
- **Choix du porteur.** Chaque nœud le calcule seul, à partir de la table des operators élus (répliquée par Raft, puis transmise aux autres nœuds par Send_operators). C'est l'operator élu, Actif, qui a le plus petit identifiant. Il n'y a pas de tour Raft propre à l'adresse.
- **Prise de l'adresse.** Le porteur pose l'adresse sur l'interface des VIP de balance (`config system service-host` → `balance-interface` ; par défaut, l'interface qui porte l'adresse du nœud) ou sur `<interface>.<vlan>`. Il l'annonce par ARP gratuit.
- **Libération.** Le porteur retire l'adresse quand il n'est plus élu, n'est plus Actif ou s'arrête. Après un arrêt brutal, il la retrouve grâce à `management-addresses.json` (répertoire d'état).
- **Sous-interface VLAN.** Elle est partagée avec les VIP de balance du même VLAN : créée pour la première adresse qui en a besoin, supprimée après la dernière, et jamais si elle existait avant que le nœud la crée.
- **Contrôles de l'autorité.** Elle refuse une adresse égale à celle d'un nœud, située dans une aire de service, ou commune à l'USC et à l'USD.

**Bascule.** Il n'y a pas de secours natif comme pour les VIP de balance. L'adresse change de nœud quand le maître élit un autre operator, une fois l'élu vu non Actif.

---

## 2. Mettre les nœuds à jour

Sur **chaque** nœud :

```bash
cd ~/USMD-RDSH && git pull
sudo bash scripts/uninstall.sh --keep-config --keep-data --yes
sudo bash scripts/install.sh
```

L'identité, les clés et la configuration sont conservées. Mets à jour tous les nœuds avant de définir une adresse : un nœud plus ancien élu operator ne la prendrait pas.

---

## 3. Configurer les adresses

Sur le nœud qui détient la clé de l'USC (le fondateur). Choisis des adresses libres dans le réseau des nœuds (`ip -4 addr` donne le préfixe ; souvent /20 sur le Default Switch de Hyper-V).

```bash
sudo usmd
```
```
show usd operators
config usd
set management-address 172.27.187.200/20
end
config usc
set management-address 172.27.187.201/20
end
show usd management
```

Pour retirer une adresse : `set management-address ""`.

Pour joindre l'interface web par l'adresse de management (elle écoute sur `127.0.0.1` par défaut) :

```
config system web-interface
set listen-address 0.0.0.0
end
```

---

## 4. Recette sur les VM

### 4.1 Prise de l'adresse

| Vérification | Où | Attendu |
|---|---|---|
| `show usd management` | n'importe quel nœud | les deux adresses, le même porteur partout ; « holds it » dans *This node* sur le porteur |
| `ip -4 addr show dev eth0` | le porteur | 172.27.187.200 et .201 présentes |
| `journalctl -u usmd -f` | le porteur | « This node holds the USD management address (…) » |
| `ping 172.27.187.200` | poste Windows | répond |
| `ssh <user>@172.27.187.200` puis `hostname` | poste Windows | session ouverte sur le porteur |
| `arp -a` | poste Windows | 172.27.187.200 associée à la MAC du porteur |

### 4.2 Bascule (3 nœuds au minimum)

La bascule passe par une élection du maître Raft. Avec 2 nœuds, arrêter le porteur fait perdre la majorité : il n'y a plus de maître, donc pas de nouvel operator. Il faut **au moins 3 nœuds**, dont **au moins 2 autorisés** `usd-operator` (et `usc-operator` pour tester l'adresse de l'USC).

Pour autoriser ces rôles sur un nœud qui ne les a pas :

1. Sur ce nœud, relève la clé : `sudo usmd -c "show node"` (ligne *Ed25519 public key*).
2. Sur le fondateur :
   ```
   execute authority token create node_key=<clé> roles=usc-operator,usd-operator,node-executor
   ```
3. Sur le nœud : `execute node token install token=<jeton>`.

Test :

1. Depuis Windows : `ping -t 172.27.187.200`.
2. Sur le porteur : `sudo systemctl stop usmd`.
3. Le ping s'interrompt, puis reprend quand le maître a élu un autre operator. Sur les VM de test (Default Switch Hyper-V, 3 nœuds), la coupure mesurée est d'environ 25 s (point ARCH-12.6-7 de la recette).
4. Sur un nœud restant : `show usd operators` montre le nouvel élu, `show usd management` le nouveau porteur.
5. Sur l'ancien porteur : `sudo systemctl start usmd`. Une fois Actif, s'il est toujours élu et a le plus petit identifiant, il reprend l'adresse. C'est le comportement prévu.

### 4.3 VLAN et sous-interface partagée (facultatif)

Le Default Switch de Hyper-V ne transporte pas les VLAN. Il faut un vSwitch externe, chaque VM en trunk (PowerShell administrateur sur l'hôte) :

```powershell
Set-VMNetworkAdapterVlan -VMName node1 -Trunk -AllowedVlanIdList 30 -NativeVlanId 0
```

et un client sur le VLAN 30. Puis :

```
config usd
set management-vlan 30
end
```

| Vérification | Attendu |
|---|---|
| `ip -d link show eth0.30` | sous-interface créée, en VLAN 30, avec l'adresse de management |
| Un service déclare `balance: {vip: …, port: …, vlan: 30}`, puis `set management-address ""` | `eth0.30` reste, la VIP de balance dessus |
| La VIP de balance quitte le nœud | `eth0.30` disparaît |

---

## 5. En cas de problème

`show usd management`, colonne *This node* : « elected, not held » suivi de la raison (nœud non Actif, `ip` indisponible, refus du noyau…). Les erreurs apparaissent aussi dans `journalctl -u usmd` avec le préfixe `[MANAGEMENT]` (`%MANAGEMENT-…`), en direct avec `journalctl -u usmd -f` : chaque message est écrit dans le journal dès qu'il est émis, comme dans `show logging`.

Une étape qui exige un contournement (droits, interface introuvable…) est un défaut du code ou de l'installeur, à corriger plutôt qu'à documenter.
