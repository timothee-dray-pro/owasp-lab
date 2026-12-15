# Journal des versions

Toutes les évolutions notables du projet sont consignées ici.
Format : [Keep a Changelog](https://keepachangelog.com/fr/1.1.0/) ;
versionnage : [Semantic Versioning](https://semver.org/lang/fr/).

## [1.0.0] — 2026-12-15

Première version complète « portfolio cybersécurité » : attaque, défense, détection et
supervision, conformément au cahier des charges.

### Ajouté

- **Lab** : les 10 catégories OWASP Top 10 2021, chacune avec version vulnérable
  (`/aXX/vuln`), version corrigée (`/aXX/fixed`), exploit reproductible (`exploit.py`) et
  README (principe, scénario, preuve réelle, correctif, limites).
- **Nouveaux modules** A06 (PyYAML 5.3.1, CVE-2020-14343) et A08 (désérialisation `pickle`).
- **Serveur unique** `python -m lab` : les 20 applications sous un seul port, page d'accueil,
  bannière « LAB VULNÉRABLE — NE PAS DÉPLOYER » sur chaque page.
- **Base PostgreSQL** reproductible (`db/schema.sql`, `db/seed.sql`, `python -m db.init`).
- **Middleware défensif** `shared/security_middleware.py` : en-têtes de sécurité, CSRF,
  limitation de débit, journal JSON avec masquage des secrets, envoi d'événements.
- **Outils offensifs** `redteam/` : `scanner`, `bruteforce`, `sqli-probe`, `ssrf-probe`,
  liste blanche de cibles, rapports JSON et Markdown.
- **Collecteur** Express + TypeScript + Mongoose : API REST, 4 règles de détection
  (`bruteforce`, `scan`, `injection`, `ssrf`), alertes temps réel Socket.IO, mesure de
  performance (`npm run bench`).
- **Tableau de bord** React + Vite + Tailwind + Recharts : connexion, flux d'alertes en direct,
  détail avec preuves, graphique, bouton de démonstration.
- **Tests** : 20 tests d'exploitation (réussite sur vulnérable, échec sur corrigé), tests du
  middleware, de la structure, des outils, des règles, de l'API, du temps réel, des composants
  React, test d'intégration lab → collecteur → MongoDB, test E2E Playwright.
- **Docker Compose** : 5 services avec health checks, ports liés à `127.0.0.1`, `.env.example`.
- **CI GitHub Actions** : ruff, mypy strict, pytest, pip-audit, eslint, tsc, vitest, npm audit,
  gitleaks, démarrage de la stack et test E2E ; Dependabot.
- **Documentation** : README, architecture, correspondance OWASP / CWE, 10 write-ups, 15 ADR,
  page de présentation, GIF de démonstration.
- Licence MIT.

### Modifié

- Vulnérable et corrigé séparés en deux fichiers (`vuln_app.py`, `fixed_app.py`) ; le code
  corrigé n'importe jamais le code vulnérable (vérifié par un test).
- SQLite remplacé par PostgreSQL pour A01, A02 et A03.
- Identifiants envoyés en `POST` avec CSRF dans les versions corrigées.
- Mode debug retiré partout, sauf dans A05 vulnérable où il est l'objet de la démonstration.

### Corrigé

- `requirements.txt` réencodé en UTF-8 (il était en UTF-16), versions épinglées.
- `init_db.py` de A03 qui échouait au second lancement.
- Clé de session codée en dur (conservée uniquement dans A01 vulnérable, à titre pédagogique).

### Supprimé

- Bases `.db` retirées du suivi Git (elles restent dans l'historique).
- Code initial déplacé dans `legacy/` (conservé, non exécuté).

## [0.1.0] — 2026-11-03

### Ajouté

- Premiers modules Flask : A01, A02, A03, A04, A05, A07, A09, A10 (vulnérable et corrigé dans
  le même fichier), scripts de brute force, README unique.

[1.0.0]: https://github.com/timothee-dray-pro/owasp-lab/compare/c6a2c88...v1.0.0
[0.1.0]: https://github.com/timothee-dray-pro/owasp-lab/tree/c6a2c88
