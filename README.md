# OWASP Lab — attaquer, détecter, corriger

[![CI](https://github.com/timothee-dray-pro/owasp-lab/actions/workflows/ci.yml/badge.svg)](https://github.com/timothee-dray-pro/owasp-lab/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/Python-3.13-3776AB)
![TypeScript](https://img.shields.io/badge/TypeScript-strict-3178C6)
![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED)
[![Licence MIT](https://img.shields.io/badge/licence-MIT-green)](LICENSE)

> **⚠️ LAB VOLONTAIREMENT VULNÉRABLE — USAGE LOCAL UNIQUEMENT.**
> **Tous les ports sont liés à `127.0.0.1`. Ne jamais exposer ce lab sur un réseau, un serveur ou Internet.**

## En bref

- **Quoi :** un laboratoire de cybersécurité qui reproduit les **10 failles web les plus
  critiques** (OWASP Top 10 2021), chacune en version vulnérable **et** en version corrigée.
- **Comment :** on attaque avec des outils maison, un service de détection repère l'attaque,
  et l'alerte apparaît **en direct** sur un tableau de bord.
- **Pourquoi :** montrer, preuves automatisées à l'appui, les deux côtés du métier : l'attaque
  (pentest) et la défense (correctifs, journalisation, détection).

![Démonstration : une attaque par force brute déclenche une alerte en direct](docs/media/demo-bruteforce.gif)

## Sommaire

1. [Architecture](#architecture)
2. [Démarrage en une commande](#démarrage-en-une-commande)
3. [Parcours pédagogique](#parcours-pédagogique)
4. [Les 10 modules](#les-10-modules)
5. [Outils offensifs `redteam/`](#outils-offensifs-redteam)
6. [Détection et tableau de bord](#détection-et-tableau-de-bord)
7. [Développement sans Docker](#développement-sans-docker)
8. [Tests et qualité](#tests-et-qualité)
9. [Comptes de démonstration](#comptes-de-démonstration)
10. [Documentation](#documentation)
11. [Avertissement légal et éthique](#avertissement-légal-et-éthique)

## Architecture

```mermaid
flowchart LR
    att["Attaquant<br/>navigateur · redteam/"] --> lab["Lab Flask :5000<br/>10 modules vuln + fixed"]
    lab --> pg[("PostgreSQL")]
    lab -- "événements de sécurité" --> col["Collecteur Express :4000<br/>règles de détection"]
    col --> mg[("MongoDB")]
    col -- "WebSocket (Socket.IO)" --> dash["Tableau de bord React :8080"]
    ana["Analyste"] --> dash
```

| Service | Technologies | Rôle |
|---|---|---|
| **Lab** | Python, Flask, PostgreSQL, HTML/CSS | 20 applications (10 vulnérables, 10 corrigées) sur un seul serveur |
| **Middleware défensif** | Python | En-têtes de sécurité, CSRF, limitation de débit, journal JSON, envoi des événements |
| **Outils offensifs** | Python (CLI) | Scanner, force brute, sonde d'injection SQL, sonde SSRF |
| **Collecteur** | Node.js, Express, TypeScript, Mongoose, Socket.IO | API REST, règles de détection, alertes temps réel |
| **Tableau de bord** | React, TypeScript, Vite, Tailwind CSS, Recharts | Supervision en direct, détail des preuves |
| **Déploiement** | Docker, Docker Compose, GitHub Actions | Une commande pour tout lancer, CI à chaque push |

Détails : [`docs/architecture.md`](docs/architecture.md).

## Démarrage en une commande

**Prérequis :** Git et Docker (Docker Desktop, ou [Colima](https://github.com/abiosoft/colima)
sur Mac : `brew install colima docker docker-compose && colima start`).

```bash
git clone https://github.com/timothee-dray-pro/owasp-lab.git
cd owasp-lab
cp .env.example .env        # puis remplacer chaque valeur « change-me »
```

Pour générer des secrets aléatoires :

```bash
python3 -c "import secrets; print(secrets.token_urlsafe(32))"
```

Puis :

```bash
docker compose up --build --wait
```

| Adresse | Contenu |
|---|---|
| <http://127.0.0.1:5000> | Le lab : liste des 10 modules, versions vulnérable et corrigée |
| <http://127.0.0.1:8080> | Le tableau de bord (utilisateur `analyste`, mot de passe `DASHBOARD_PASSWORD` de `.env`) |
| <http://127.0.0.1:4000/health> | État du collecteur |

Arrêt : `docker compose down` (ajouter `-v` pour effacer aussi les bases).

Premier démarrage mesuré : environ **40 secondes** sur un Mac Apple Silicon (objectif du cahier
des charges : moins de 5 minutes), cinq services avec health checks verts.

> **Mac : port 5000.** Le récepteur AirPlay de macOS écoute aussi sur le port 5000. Le lab se lie à
> `127.0.0.1` et fonctionne malgré tout ; en cas de conflit, mettre `LAB_PORT=5050` dans `.env`
> (ou désactiver *Récepteur AirPlay* dans Réglages › Général › AirDrop et Handoff).

## Parcours pédagogique

Pour chaque module, le même cycle en quatre temps :

1. **Attaquer** — lancer l'exploit contre la version vulnérable :
   ```bash
   python -m a07_auth.exploit --target http://127.0.0.1:5000/a07/vuln
   ```
2. **Observer l'alerte** — sur le tableau de bord, l'alerte « Brute force » apparaît en direct
   avec ses preuves (IP, comptes visés, événements).
3. **Comprendre le correctif** — lire le README du module (diff vulnérable → corrigé) et son
   [write-up](docs/writeups/).
4. **Vérifier** — relancer le même exploit contre la version corrigée : il échoue.
   ```bash
   python -m a07_auth.exploit --target http://127.0.0.1:5000/a07/fixed   # ==> EXPLOIT BLOQUÉ
   ```

Codes de sortie des exploits : `0` = vulnérable, `2` = bloqué, `3` = cible refusée (hors liste blanche).

## Les 10 modules

| OWASP 2021 | Module | Faille démontrée | CWE | Write-up |
|---|---|---|---|---|
| A01 Contrôle d'accès | [`a01_access_control`](a01_access_control/) | `?role=admin`, IDOR | 284, 639 | [rapport](docs/writeups/a01.md) |
| A02 Cryptographie | [`a02_crypto`](a02_crypto/) | MD5 sans sel cassé hors ligne | 327, 916 | [rapport](docs/writeups/a02.md) |
| A03 Injection | [`a03_sqli`](a03_sqli/) | `admin'--`, `UNION SELECT`, XSS | 89, 79 | [rapport](docs/writeups/a03.md) |
| A04 Conception | [`a04_design`](a04_design/) | jeton de réinitialisation à 4 chiffres | 330, 640 | [rapport](docs/writeups/a04.md) |
| A05 Configuration | [`a05_misconfig`](a05_misconfig/) | débogueur et stack traces exposés | 16, 209 | [rapport](docs/writeups/a05.md) |
| A06 Composants | [`a06_vulnerable_components`](a06_vulnerable_components/) | PyYAML 5.3.1, CVE-2020-14343 | 1104, 502 | [rapport](docs/writeups/a06.md) |
| A07 Authentification | [`a07_auth`](a07_auth/) | force brute, JWT `alg=none` | 307, 347 | [rapport](docs/writeups/a07.md) |
| A08 Intégrité | [`a08_integrity`](a08_integrity/) | cookie `pickle` → exécution de code | 502, 345 | [rapport](docs/writeups/a08.md) |
| A09 Journalisation | [`a09_logging`](a09_logging/) | attaque invisible, mots de passe dans les logs | 778, 532 | [rapport](docs/writeups/a09.md) |
| A10 SSRF | [`a10_ssrf`](a10_ssrf/) | vol d'identifiants via un service interne | 918 | [rapport](docs/writeups/a10.md) |

Chaque dossier contient `vuln_app.py`, `fixed_app.py`, `exploit.py` et un README (principe,
scénario pas à pas, sortie réelle de l'exploit, correctif, limites en production).
Tableau complet avec tests et règles de détection : [`docs/owasp-mapping.md`](docs/owasp-mapping.md).

## Outils offensifs `redteam/`

```bash
python -m redteam targets                                                     # cibles autorisées
python -m redteam scanner     --target http://127.0.0.1:5000/a05/vuln/
python -m redteam bruteforce  --url http://127.0.0.1:5000/a07/vuln/login --username admin
python -m redteam sqli-probe  --url http://127.0.0.1:5000/a03/vuln/search --param q
python -m redteam ssrf-probe  --url http://127.0.0.1:5000/a10/vuln/fetch --param url
```

- **Liste blanche** : toute cible hors `127.0.0.1`, `localhost` et des services du lab est
  refusée (code `3`), y compris après une redirection.
- **Rapports** JSON et Markdown dans `reports/` (`--no-report` pour s'en passer).
- Depuis Docker : `docker compose run --rm redteam scanner --target http://lab-flask:5000/a05/vuln/`.

## Détection et tableau de bord

Le collecteur reçoit les événements du lab (`auth_failure`, `http_request`, `outbound_request`…)
et applique quatre règles ([`collector/rules.json`](collector/rules.json)) :

| Règle | Déclenchement | Gravité |
|---|---|---|
| `bruteforce` | 5 échecs d'authentification depuis une même IP en 60 s | élevée |
| `scan` | 10 chemins différents en 404 en 60 s | moyenne |
| `injection` | motif SQL, XSS ou YAML dans un paramètre | élevée |
| `ssrf` | requête sortante vers un hôte interne (tentative bloquée : moyenne) | critique |

Le tableau de bord affiche le flux d'alertes en direct (WebSocket), le détail des preuves, un
graphique des événements par minute et un bouton **« Lancer la démo brute force »**.
L'API de consultation reste sous **6 ms (p95)** sur 10 000 événements (objectif : 200 ms,
mesure dans [`collector/README.md`](collector/README.md)).

![Tableau de bord : détail d'une alerte brute force](docs/media/dashboard-alert-detail.png)

## Développement sans Docker

```bash
python3.13 -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
python -m a06_vulnerable_components.vuln_install      # PyYAML 5.3.1 isolé, pour A06 vulnérable

# 1. PostgreSQL local (base owasp_lab, utilisateur lab)
export DATABASE_URL=postgresql://lab:lab@127.0.0.1:5432/owasp_lab
python -m db.init

# 2. Collecteur avec MongoDB en mémoire (terminal 2)
cd collector && npm ci && COLLECTOR_API_KEY=dev-key DASHBOARD_PASSWORD=analyste-demo SESSION_SECRET=dev npm run dev:memory

# 3. Lab (terminal 1)
COLLECTOR_URL=http://127.0.0.1:4000 COLLECTOR_API_KEY=dev-key python -m lab

# 4. Tableau de bord (terminal 3) : http://127.0.0.1:5173
cd dashboard && npm ci && npm run dev
```

## Tests et qualité

| Vérification | Commande | Résultat |
|---|---|---|
| Exploits : réussite sur vulnérable, échec sur corrigé (20 cas) | `pytest tests/test_exploits.py` | ✅ |
| Toute la suite Python (lab, middleware, outils, structure) | `pytest` | ✅ couverture `redteam/` 93 % |
| Lint et types Python | `ruff check . && mypy` | ✅ (mypy strict) |
| Collecteur : règles, API, WebSocket | `cd collector && npm run coverage` | ✅ couverture 94 % |
| Tableau de bord : composants | `cd dashboard && npm test` | ✅ |
| Bout en bout : force brute → alerte affichée | `cd dashboard && npx playwright test` | ✅ |
| Audit des dépendances | `pip-audit -r requirements.txt`, `npm audit` | ✅ |

La CI GitHub Actions ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)) rejoue tout cela à
chaque push, ajoute un scan de secrets **gitleaks**, construit les images Docker, démarre la stack
et lance le test Playwright contre les conteneurs.

## Comptes de démonstration

Données **entièrement fictives**, mots de passe faibles **volontairement** (ils servent aux attaques) :

| Utilisateur | Mot de passe | Rôle | Où |
|---|---|---|---|
| `admin` | `supersecret` | admin | lab (A01, A02, A03, A04) |
| `alice` | `sunshine` | user | lab |
| `bob` | `dragon` | user | lab |
| `dave` | `sunshine` | user | lab (même mot de passe qu'alice, pour A02) |
| `admin` | `letmein` | admin | A07 (trouvé par force brute) |
| `admin` | `correct-horse-battery-staple` | admin | A09 (mot de passe fort : la démo porte sur la journalisation) |
| `analyste` | valeur de `DASHBOARD_PASSWORD` | analyste | tableau de bord |

## Documentation

| Document | Contenu |
|---|---|
| [`docs/architecture.md`](docs/architecture.md) | Schémas des services et du flux d'un événement |
| [`docs/owasp-mapping.md`](docs/owasp-mapping.md) | OWASP ↔ module ↔ CWE ↔ test ↔ détection |
| [`docs/writeups/`](docs/writeups/) | Un rapport de pentest simplifié par faille |
| [`docs/decisions/`](docs/decisions/) | 15 décisions d'architecture (ADR) |
| [`docs/audit.md`](docs/audit.md) | Audit du code initial et défauts corrigés |
| [`docs/checklist.md`](docs/checklist.md) | Checklist de conformité finale |
| [`docs/site/`](docs/site/) | Page de présentation statique pour un site personnel |
| [`CHANGELOG.md`](CHANGELOG.md) | Journal des versions |
| [`legacy/`](legacy/) | Code initial du projet, conservé |

## Avertissement légal et éthique

Ce projet est **strictement pédagogique**.

- Le code vulnérable est **volontaire** : il ne doit jamais être déployé, ni exposé sur un réseau.
  Chaque page vulnérable affiche la bannière « LAB VULNÉRABLE — NE PAS DÉPLOYER ».
- Les techniques présentées ne doivent être utilisées **que sur des systèmes dont vous êtes
  propriétaire ou pour lesquels vous avez une autorisation écrite**. Tester un système sans
  autorisation est illégal (en France : articles 323-1 et suivants du Code pénal).
- Les outils `redteam/` refusent toute cible hors de la machine locale et du lab.
- Les charges utiles sont inoffensives (elles calculent une chaîne de caractères) et ne visent
  que le lab. Toutes les données sont fictives.

## Licence

[MIT](LICENSE) © 2026 Timothée Dray.
