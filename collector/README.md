# Collecteur et moteur de détection

Service **Node.js / Express / TypeScript** qui reçoit les événements de sécurité du lab,
les stocke dans **MongoDB** (Mongoose), applique des **règles de détection** configurables
et diffuse les alertes en temps réel par **WebSocket** (Socket.IO).

```
lab Flask ──POST /events──► Express ──► MongoDB (events, alerts, sessions)
                              │
                              └── Socket.IO ──► tableau de bord (alertes en direct)
```

## API REST

| Méthode | Route | Accès | Rôle |
|---|---|---|---|
| `GET` | `/health` | public | état du service et de MongoDB |
| `POST` | `/events` | clé `X-Collector-Key` | un événement ou un tableau (≤ 100), validé par Zod |
| `POST` | `/auth/login` | public, 5 essais/min | ouvre une session (`collector.sid`, HttpOnly, SameSite=Lax) |
| `POST` | `/auth/logout` | session | ferme la session |
| `GET` | `/auth/me` | session | utilisateur connecté |
| `GET` | `/alerts?page&limit&severity&rule&ip&since` | session | liste paginée et filtrée |
| `GET` | `/alerts/:id` | session | détail avec la preuve brute |
| `GET` | `/stats?minutes=30` | session | événements par type et par minute, alertes par sévérité |
| `POST` | `/demo/bruteforce` | session | rejoue un brute force contre `a09/fixed` du lab |

Événements WebSocket (connexion refusée sans session) : `alert` (alerte complète) et `event`
(résumé de chaque événement reçu, pour le graphique en direct).

## Règles de détection ([`rules.json`](rules.json))

| Règle | Déclenchement | Sévérité |
|---|---|---|
| `bruteforce` | ≥ 5 événements `auth_failure` / `rate_limited` / `token_rejected` d'une même IP en 60 s | high |
| `scan` | ≥ 10 chemins distincts en 404 pour une même IP en 60 s | medium |
| `injection` | motif SQL (`' OR`, `'--`, `UNION SELECT`, `pg_sleep(`), XSS (`<script`, `onerror=`, `javascript:`) ou YAML (`!!python/`) dans un paramètre | high |
| `ssrf` | requête sortante (`outbound_request`) vers une adresse interne (boucle locale, RFC 1918, link-local, IPv6 ULA, nom sans domaine...) ; `ssrf_blocked` en sévérité moyenne | critical |

Chaque règle a un délai de refroidissement par IP pour éviter les rafales d'alertes. Le moteur
([`src/rules/engine.ts`](src/rules/engine.ts)) utilise l'horodatage des événements : il est
déterministe et testé sans base de données.

## Commandes

```bash
npm ci
npm run dev:memory   # collecteur + MongoDB en mémoire (sans Docker)
npm run dev          # collecteur sur MONGO_URL
npm test             # vitest (règles, API, WebSocket, démo)
npm run coverage     # couverture (seuil 70 %)
npm run lint && npm run typecheck
npm run bench        # 10 000 événements : temps de réponse de l'API
```

## Mesure de performance (cahier des charges §9)

`npm run bench`, MacBook (Apple Silicon), MongoDB 8 en mémoire, 10 000 événements et
500 alertes, 50 requêtes par route :

| Route | p50 | p95 | max |
|---|---|---|---|
| `/alerts?limit=20` | 0,8 ms | 1,4 ms | 3,3 ms |
| `/alerts?rule=bruteforce&severity=low&page=3` | 0,7 ms | 0,8 ms | 0,8 ms |
| `/alerts?ip=10.0.0.42` | 0,5 ms | 0,6 ms | 2,1 ms |
| `/stats?minutes=30` | 4,5 ms | 5,5 ms | 5,9 ms |

Objectif < 200 ms atteint avec une large marge, grâce aux index `{ip, timestamp}`,
`{timestamp}`, `{type, timestamp}` (événements) et `{createdAt}`, `{ip, createdAt}`,
`{rule, severity, createdAt}` (alertes).

## Variables d'environnement

Voir [`.env.example`](../.env.example) : `MONGO_URL`, `COLLECTOR_API_KEY`, `SESSION_SECRET`,
`DASHBOARD_USER`, `DASHBOARD_PASSWORD` (haché en bcrypt coût 12 au premier démarrage),
`LAB_URL`, `SECURE_COOKIES`, `LOGIN_ATTEMPTS_PER_MINUTE`, `RULES_PATH`.
