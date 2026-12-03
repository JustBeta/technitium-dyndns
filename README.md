# technitium-dyndns

Service DynDNS local (protocole **dyndns2**) qui met à jour une zone [Technitium DNS](https://technitium.com/dns/) via son API. Il comprend un portail web (admin et utilisateurs) et une API compatible avec la plupart des routeurs.

## Fonctionnalités

- API `/nic/update` (dyndns2, authentification Basic, IPv4 et IPv6)
- Plusieurs zones, chacune sur son propre serveur Technitium
- Titre configurable et CSS personnalisé (onglet Apparence)
- Portail web : gestion des comptes et des hôtes (admin), vue des DNS actifs (utilisateurs)
- Clés DynDNS par utilisateur (vérifiées par hachage, stockées chiffrées, visibles par l'admin via un bouton)
- Historique des mises à jour avec recherche dans toutes les colonnes, pagination, recherche d'hôtes
- Protection anti brute-force, session limitée à 12 h
- Aucune dépendance externe : tout est stocké dans un volume Docker (SQLite)

## Démarrage rapide

```yaml
services:
  technitium:
    image: technitium/dns-server:latest
    container_name: technitium
    hostname: technitium
    restart: unless-stopped
    ports:
      - "53:53/udp"
      - "53:53/tcp"
      - "5380:5380/tcp"
    environment:
      - DNS_SERVER_DOMAIN=technitium
    volumes:
      - technitium-config:/etc/dns

  dyndns:
    image: ghcr.io/justbeta/technitium-dyndns:latest
    container_name: dyndns
    restart: unless-stopped
    depends_on:
      - technitium
    ports:
      - "80:8080"
    environment:
      - URL_API=http://technitium:5380
      - Token_API=
      - Zone_Dynamique=dyn.lab.local
      - TTL=60
      - TRUST_PROXY=0
      - COOKIE_SECURE=0
      - LOG_RETENTION_DAYS=30
      - APP_TITLE=DynDNS
      - SECRET_KEY=
      - ADMIN_USER=
      - ADMIN_PASSWORD=
    volumes:
      - dyndns-data:/data

volumes:
  technitium-config:
  dyndns-data:
```

1. Démarrer Technitium : `docker compose up -d technitium`
2. Dans l'interface Technitium (port 5380) : **Administration → Sessions → Create API Token**, et copier le token.
3. Renseigner `Token_API`, `ADMIN_USER` et `ADMIN_PASSWORD`, puis : `docker compose up -d`
4. Ouvrir `http://<serveur>/` et se connecter avec le compte administrateur.

Si `ADMIN_USER` / `ADMIN_PASSWORD` sont vides, la première visite affiche une page de création du compte admin.

## Variables d'environnement

| Variable | Rôle | Défaut |
|---|---|---|
| `URL_API` | URL de l'API Technitium des zones initiales (ex. `http://technitium:5380`). Utilisée au premier démarrage uniquement | |
| `Token_API` | Token API Technitium des zones initiales. Premier démarrage uniquement | |
| `Zone_Dynamique` | Zone(s) initiale(s), séparées par des virgules (créées automatiquement). Premier démarrage uniquement | |
| `TTL` | TTL des zones initiales (secondes). Premier démarrage uniquement | `60` |
| `TRUST_PROXY` | `1` pour lire l'IP du client dans `X-Forwarded-For` (derrière un reverse proxy) | `0` |
| `COOKIE_SECURE` | `1` pour marquer le cookie de session « Secure » (à activer en HTTPS) | `0` |
| `LOG_RETENTION_DAYS` | Durée de conservation de l'historique | `30` |
| `APP_TITLE` | Titre affiché dans le menu et l'onglet du navigateur | `DynDNS` |
| `SECRET_KEY` | Clé de chiffrement des clés DynDNS (recommandé). Si vide, une clé interne stockée dans la base est utilisée | |
| `ADMIN_USER` / `ADMIN_PASSWORD` | Crée l'admin au premier démarrage (mot de passe de 8 caractères minimum). Ignorés si un compte existe déjà | |

`URL_API`, `Token_API`, `Zone_Dynamique` et `TTL` ne servent qu'au premier démarrage : elles créent les zones initiales, toutes sur le même serveur Technitium. Ensuite, les zones se gèrent dans le portail (onglet **DNS**), chacune avec son propre serveur. `TRUST_PROXY` reste prioritaire sur le réglage du portail.

Dans un fichier compose, un `$` dans une valeur doit être doublé (`$$`).

## Configuration dans le portail

**Administration** (admin uniquement), en trois onglets, **Utilisateurs**, **DNS (Technitium)** et **Apparence** :
- **DNS (Technitium)** : liste des zones, chacune avec son propre serveur Technitium (URL de l'API, token, TTL). Ajouter, modifier ou supprimer une zone (suppression refusée tant que des hôtes y existent). Les tokens sont stockés chiffrés. **Voir le token** l'affiche, **Copier le token** le place dans le presse-papiers (en HTTP simple, le navigateur peut refuser et le token s'affiche alors pour une copie manuelle), et **Dupliquer** préremplit le formulaire d'ajout avec l'URL, le TTL et le token d'une zone existante, pratique pour plusieurs zones sur le même serveur.
- **Apparence** : CSS personnalisé appliqué après le style par défaut, sur toutes les pages. Les couleurs, la police et la largeur sont des variables CSS (`--bg`, `--fg`, `--link`, `--font`, `--width`, …) : quelques lignes suffisent pour changer l'allure. **Charger le CSS par défaut** remplit la zone avec le style actuel, **Réinitialiser** supprime le CSS personnalisé. Il est stocké dans le volume, donc conservé lors des mises à jour.
- **Utilisateurs** : créer un compte, attribuer les zones autorisées (liste déroulante, une case par zone), activer ou non la création d'hôtes par l'utilisateur, régénérer une clé, changer un mot de passe. Les clés sont masquées ; l'admin peut afficher la clé d'un utilisateur (**Voir**, dans le champ réservé en haut de la page) ou la copier dans le presse-papiers (**Copier**). Les clés créées avant cette fonction ne sont pas récupérables : utiliser **Régénérer**.

**Hôtes** :
- L'admin crée un hôte et l'attribue à un utilisateur.
- Si l'option « Création d'hôtes » est activée pour un utilisateur, il peut créer ses hôtes depuis le portail, ou automatiquement à la première mise à jour envoyée par son routeur.
- Un hôte est identifié par son nom et sa zone : `barjo.dyn.jobar.fr` et `barjo.dyndns.jobar.fr` sont deux hôtes distincts.
- Chaque utilisateur voit en lecture seule les hôtes des zones qui lui sont attribuées, et ne peut mettre à jour que ceux-là. L'admin a accès à toutes les zones.

## Configuration d'un routeur ou d'un client

| Champ | Valeur |
|---|---|
| Service / protocole | DynDNS (dyndns2), ou « Custom » |
| Serveur | nom ou IP du service (port 80 par défaut) |
| Nom d'hôte | FQDN complet, ex. `routeur1.dyn.lab.local` |
| Utilisateur | identifiant du compte |
| Mot de passe | **clé DynDNS** de l'utilisateur (pas le mot de passe du portail) |

Test en ligne de commande :

```bash
curl -u utilisateur:CLE "http://serveur/nic/update?hostname=routeur1.dyn.lab.local&myip=1.2.3.4"
```

Paramètres acceptés : `hostname` (plusieurs séparés par des virgules, 20 maximum), `myip`, `myipv6`. Sans IP, l'adresse source de la requête est utilisée. La zone est déduite du FQDN passé dans `hostname` ; sans zone (`hostname=barjo`), la première zone attribuée à l'utilisateur est utilisée.

Codes de retour : `good <ip>` (mis à jour), `nochg <ip>` (inchangé), `badauth`, `nohost`, `notfqdn`, `numhost`, `abuse` (trop d'échecs), `dnserr` (erreur Technitium), `911`.

## Production

- Placer le service derrière un reverse proxy HTTPS (ex. BunkerWeb), avec `TRUST_PROXY=1` et `COOKIE_SECURE=1`.
- Après 5 échecs d'authentification en 15 minutes, l'IP est bloquée (compteur remis à zéro au redémarrage).
- **Sauvegarde** : le volume `dyndns-data` contient tout (comptes, hôtes, historique, réglages).
- **`SECRET_KEY`** : à définir en production et à conserver à part du volume. Sans elle, la clé de chiffrement est dans la même base que les clés chiffrées, donc une sauvegarde volée les révèle. Si elle change, les clés DynDNS et les tokens de zones déjà enregistrés deviennent illisibles (à régénérer ou à ressaisir).
- **Mise à jour** : `docker compose pull && docker compose up -d`

## Dépannage

**Réinitialiser le mot de passe d'un compte** (remplacer `admin` et le mot de passe) :

```bash
docker exec dyndns python -c "import sqlite3; from werkzeug.security import generate_password_hash as g; c=sqlite3.connect('/data/dyndns.db'); c.execute('UPDATE users SET pw=? WHERE username=?', (g('NouveauMdp123'), 'admin')); c.commit(); print(c.total_changes)"
```

Si le résultat est `0`, l'identifiant n'existe pas.

**Lister les comptes** :

```bash
docker exec dyndns python -c "import sqlite3; print(sqlite3.connect('/data/dyndns.db').execute('SELECT username, is_admin FROM users').fetchall())"
```

**Erreur « Technitium : … »** : vérifier l'URL de la zone (joignable depuis le conteneur `dyndns`) et son token dans l'onglet **DNS**, et que la zone peut être créée. Consulter l'**Historique** du portail et `docker logs dyndns`.
