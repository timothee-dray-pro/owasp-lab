# Checklist de conformité finale (J13)

Revue du 15 décembre 2026, version `v1.0.0`. Chaque case cochée renvoie à sa preuve.

## Compétences CV

- [x] Python utilisé dans le lab, `redteam/` et `shared/` — `aXX_*/`, [`redteam/`](../redteam/), [`shared/`](../shared/)
- [x] TypeScript utilisé dans le collecteur et le dashboard — [`collector/src/`](../collector/src/), [`dashboard/src/`](../dashboard/src/), `strict: true`
- [x] HTML et CSS présents dans les pages du lab — [`shared/templates/`](../shared/templates/), [`shared/static/lab.css`](../shared/static/lab.css)
- [x] React utilisé pour le dashboard — [`dashboard/src/App.tsx`](../dashboard/src/App.tsx)
- [x] Next.js **ou** Vite + React (choix justifié en ADR) — Vite, [ADR 0008](decisions/0008-vite-pour-le-dashboard.md)
- [x] Tailwind CSS utilisé dans le dashboard — `@tailwindcss/vite`, [`dashboard/src/index.css`](../dashboard/src/index.css)
- [x] Node.js et Express utilisés dans le collecteur — Express 5, [`collector/src/app.ts`](../collector/src/app.ts)
- [x] Flask utilisé pour le lab — Flask 3.1, [`lab/server.py`](../lab/server.py)
- [x] MongoDB et Mongoose utilisés pour les événements — [`collector/src/models/`](../collector/src/models/)
- [x] PostgreSQL ou SQL utilisé pour le lab — PostgreSQL 16, [`db/`](../db/)
- [x] API REST exposée par chaque service — collecteur (`/events`, `/alerts`, `/stats`, `/auth`), lab (`/health`, `/a07/*/api/*`)
- [x] WebSocket utilisé pour les alertes en direct — Socket.IO, [ADR 0011](decisions/0011-socketio.md)
- [x] Authentification présente (session, hachage, JWT) — A01 (session), A02 (bcrypt), A07 (JWT), collecteur (session + bcrypt)
- [x] Gestion de base de données (schéma, init, seeds) — `db/schema.sql`, `db/seed.sql`, `python -m db.init` (test d'idempotence)
- [x] Docker et Docker Compose — [`docker-compose.yml`](../docker-compose.yml), 3 Dockerfiles
- [x] Git et GitHub (commits, CI) — Conventional Commits, [`.github/workflows/ci.yml`](../.github/workflows/ci.yml)

## Cybersécurité

- [x] Défense et attaque présentes, à peu près équilibrées — 10 exploits + 4 outils / 10 correctifs + middleware + détection
- [x] 10 modules OWASP (A01 à A10) avec vulnérable + corrigé + exploit — [`owasp-mapping.md`](owasp-mapping.md)
- [x] Chaque faille mappée à un CWE — 18 CWE distincts, [`owasp-mapping.md`](owasp-mapping.md)
- [x] Outils offensifs `redteam/` avec liste blanche de cibles — [`shared/targets.py`](../shared/targets.py), tests `redteam/tests/test_targets.py`
- [x] Détection par règles, alertes et WebSocket — 4 règles, [`collector/rules.json`](../collector/rules.json)
- [x] Middleware de sécurité défensif — [`shared/security_middleware.py`](../shared/security_middleware.py)
- [x] Bannière et avertissement légal présents — test `test_every_vulnerable_page_shows_the_banner`, README § Avertissement
- [x] Lab vulnérable lié à `127.0.0.1` uniquement — test `test_compose_binds_every_port_to_localhost_and_has_healthchecks`

## Qualité et documentation

- [x] Tests d'exploitation : réussite sur vulnérable, échec sur corrigé — 20 cas `tests/test_exploits.py` ; rejoués aussi contre la stack Docker (10/10)
- [x] Couverture ≥ 70 % sur `redteam/` et `collector/` — 93 % et 94,9 %
- [x] Lint et types verts (ruff, mypy, eslint, tsc)
- [ ] CI GitHub Actions verte — chaque job a été rejoué en local avec succès (Python, collecteur, dashboard, gitleaks, stack Docker + Playwright) ; **le premier run sur GitHub reste à confirmer** après la publication
- [x] `gitleaks` ne trouve aucun secret — gitleaks 8.30.1 : 19 commits analysés, « no leaks found »
- [x] README, mapping OWASP, ADR, write-ups, CHANGELOG présents
- [x] Aucun fichier `.db` ni `.env` versionné — test `test_no_database_or_env_file_versioned`

## Autonomie et déploiement

- [x] Tous les jalons J0 à J13 validés — un commit par jalon, tag `v1.0.0`
- [x] `docker compose up --build` fonctionne sans intervention — premier build ≈ 40 s (Mac Apple Silicon, Colima), 5 health checks verts
- [x] Démonstration enregistrée — [`media/demo-bruteforce.gif`](media/demo-bruteforce.gif)
- [x] Site personnel : aucune instance vulnérable hébergée — [`site/index.html`](site/index.html) est une page statique (GIF + captures)
- [x] Publication GitHub et site : effectuées uniquement après accord du porteur — push autorisé le 15/12/2026 ; mise en ligne du site laissée au porteur

**Bilan : 35 / 36.** Le seul point ouvert (CI verte sur GitHub) ne peut être constaté qu'après le push.
