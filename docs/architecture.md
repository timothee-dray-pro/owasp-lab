# Architecture

## Vue d'ensemble

```mermaid
flowchart LR
    subgraph poste["Poste de l'apprenant — tout sur 127.0.0.1"]
        nav["Navigateur"]
        rt["redteam/ (CLI Python)<br/>scanner · bruteforce · sqli-probe · ssrf-probe"]
    end

    subgraph lab["lab-flask :5000 (Python / Flask)"]
        vuln["10 apps vulnérables<br/>/aXX/vuln"]
        fixed["10 apps corrigées<br/>/aXX/fixed"]
        mw["shared/security_middleware<br/>en-têtes · CSRF · débit · journal JSON"]
        meta["faux service de métadonnées<br/>127.0.0.1:8169 (interne)"]
    end

    pg[("PostgreSQL 16<br/>users · profiles · products")]

    subgraph coll["collector :4000 (Node / Express / TypeScript)"]
        api["API REST<br/>/events · /alerts · /stats · /auth"]
        eng["Moteur de règles<br/>bruteforce · scan · injection · ssrf"]
        io["Socket.IO"]
    end

    mongo[("MongoDB 7<br/>events · alerts · users")]
    dash["dashboard :8080<br/>React · Vite · Tailwind · Recharts<br/>(nginx)"]

    nav --> vuln & fixed
    rt --> vuln & fixed
    fixed --- mw
    vuln & fixed --> pg
    vuln -. SSRF .-> meta
    lab -- "POST /events (X-Collector-Key)" --> api
    api --> eng --> mongo
    eng -- "nouvelle alerte" --> io
    nav --> dash
    dash -- "/api (session)" --> api
    io -- "WebSocket" --> dash
```

## Services

| Service | Techno | Rôle | Port hôte |
|---|---|---|---|
| `lab-flask` | Python 3.13, Flask 3, psycopg 3 | Les 20 applications (vulnérables + corrigées) montées sous un seul serveur WSGI (`DispatcherMiddleware`, ADR 0005) | `127.0.0.1:5000` |
| `postgres` | PostgreSQL 16 | Données du lab, cible de l'injection SQL (`db/schema.sql`, `db/seed.sql`) | non publié |
| `collector` | Node 22, Express 5, TypeScript, Mongoose 9, Socket.IO 4 | Reçoit les événements, applique les règles, stocke, pousse les alertes | `127.0.0.1:4000` |
| `mongo` | MongoDB 7 | Événements et alertes (documents hétérogènes, agrégations) | non publié |
| `dashboard` | React 19, Vite 8, Tailwind 4, Recharts 3, servi par nginx | Supervision temps réel pour l'analyste | `127.0.0.1:8080` |
| `redteam` | Python (profil `tools`) | Outils offensifs, lancés à la demande | aucun |

Tous les ports publiés sont liés à `127.0.0.1` ; un test (`tests/test_structure.py`) échoue si ce
n'est plus le cas.

## Flux d'un événement (scénario brute force)

```mermaid
sequenceDiagram
    autonumber
    participant A as Attaquant (bouton démo / redteam)
    participant F as a09/fixed (Flask)
    participant C as Collecteur
    participant M as MongoDB
    participant D as Tableau de bord
    A->>F: POST /login (mauvais mot de passe) ×8
    F->>F: journal JSON (mot de passe masqué)
    F-)C: POST /events {type: auth_failure, ip, module}
    C->>M: insert event
    C->>C: règle bruteforce : 5 échecs / 60 s / même IP ?
    C->>M: insert alert (preuves = événements)
    C-)D: Socket.IO "alert"
    D->>D: alerte affichée en direct (< 3 s)
```

L'envoi des événements est **asynchrone** (thread d'arrière-plan, `shared/events.py`) : si le
collecteur est arrêté, le lab continue de répondre normalement.

## Sécurité de l'architecture

- **Séparation vulnérable / corrigé** : fichiers `vuln_*.py` et `fixed_app.py` ; un test AST
  interdit tout import du code vulnérable depuis le code corrigé.
- **Authentification du collecteur** : en écriture, clé partagée `X-Collector-Key` (comparaison
  en temps constant) ; en lecture, session `httpOnly` de l'analyste (mot de passe bcrypt), aussi
  exigée pour la connexion Socket.IO.
- **Une seule origine** pour le tableau de bord : nginx relaie `/api` et `/socket.io` vers le
  collecteur, donc pas de CORS.
- **Conteneurs** : lab et collecteur exécutés sous un utilisateur non root (les workers nginx
  du tableau de bord aussi), health checks sur chaque service, secrets fournis par
  `.env` (obligatoires, aucun défaut).
- **Outils offensifs** : `shared/targets.py` refuse toute cible hors de `127.0.0.1`, `localhost`
  et des noms de services du lab, et revérifie chaque requête (redirections comprises).

## Arborescence

```text
owasp-lab/
├── a01_access_control/ … a10_ssrf/   modules (vuln_app.py, fixed_app.py, exploit.py, README.md)
├── shared/        middleware de sécurité, événements, configuration, gabarits HTML/CSS
├── lab/           serveur WSGI unique + faux service de métadonnées
├── db/            schéma, données fictives, init reproductible
├── redteam/       outils offensifs + tests
├── collector/     Express + TypeScript + Mongoose + Socket.IO
├── dashboard/     React + TypeScript + Tailwind + Playwright
├── tests/         exploits, middleware, structure, intégration
├── docs/          ADR, write-ups, mapping OWASP, médias
└── legacy/        code initial conservé
```
