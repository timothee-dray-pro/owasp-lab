# Tableau de bord de supervision

Interface de l'analyste : connexion, alertes **en direct**, détail des preuves, statistiques et
bouton de démonstration. React 19 + TypeScript strict + Vite 8 + Tailwind CSS 4 + Recharts 3
(choix : [ADR 0008](../docs/decisions/0008-vite-pour-le-dashboard.md),
[ADR 0010](../docs/decisions/0010-recharts.md), [ADR 0011](../docs/decisions/0011-socketio.md)).

![Vue d'ensemble du tableau de bord](../docs/media/dashboard-overview.png)

## Fonctionnalités

| Zone | Rôle | Fichier |
|---|---|---|
| Connexion | Session `httpOnly` du collecteur, message d'erreur générique | [`LoginForm.tsx`](src/components/LoginForm.tsx) |
| Indicateurs | Événements et alertes des 30 dernières minutes | [`StatCards.tsx`](src/components/StatCards.tsx) |
| Graphique | Événements par minute, empilés par type | [`EventsChart.tsx`](src/components/EventsChart.tsx), [`chart.ts`](src/chart.ts) |
| Flux d'alertes | Alertes chargées en REST puis complétées en direct par Socket.IO | [`AlertFeed.tsx`](src/components/AlertFeed.tsx), [`useLiveFeed.ts`](src/hooks/useLiveFeed.ts) |
| Détail | Règle, IP, module, fenêtre, preuves brutes en JSON | [`AlertDetail.tsx`](src/components/AlertDetail.tsx) |
| Démo | « Lancer la démo brute force » : le collecteur envoie 8 mauvais mots de passe à `a09/fixed` | [`DemoButton.tsx`](src/components/DemoButton.tsx) |

Le navigateur ne parle qu'à **une seule origine** : `/api/*` et `/socket.io/*` sont relayés vers
le collecteur (proxy Vite en développement, nginx dans Docker). Aucun jeton n'est stocké côté
client : tout passe par le cookie de session `httpOnly`.

## Commandes

```bash
npm ci
npm run dev          # http://127.0.0.1:5173 (collecteur attendu sur 127.0.0.1:4000)
npm test             # vitest + Testing Library (connexion, flux, détail, App)
npm run lint && npm run typecheck
npm run build        # dist/ servi par nginx dans l'image Docker
npm run preview      # http://127.0.0.1:4173 (build de production + proxy)
```

## Test de bout en bout (Playwright)

[`e2e/bruteforce-alert.spec.ts`](e2e/bruteforce-alert.spec.ts) rejoue le scénario de
démonstration :

1. connexion de l'analyste ;
2. clic sur « Lancer la démo brute force » ;
3. l'alerte « Brute force » doit apparaître **en direct** (nombre d'alertes +1, sans recharger) ;
4. le détail affiche la preuve ; le scénario complet doit tenir en moins de 30 s ;
5. second test : `/api/alerts` renvoie 401 sans session.

```bash
npx playwright install chromium
E2E_BASE_URL=http://127.0.0.1:8080 E2E_PASSWORD=<DASHBOARD_PASSWORD> npx playwright test
```

Variables : `E2E_BASE_URL` (défaut : preview sur 4173), `E2E_USER` (défaut `analyste`),
`E2E_PASSWORD`, `E2E_FRAMES_DIR` (captures d'écran de chaque étape, utilisées pour le GIF de
démonstration). La règle brute force a un délai de 60 s par IP : attendre une minute entre deux
exécutions.

## Note sur les dépendances

`package.json` force `vite` en 8.4.3 (`overrides`) : l'archive npm de la 8.4.4 était introuvable
(404) au moment de l'installation. À retirer dès qu'une version ultérieure s'installe.
