# 0011 — Socket.IO pour le temps réel

- **Statut :** accepté — 2026-12-15
- **Contexte :** les alertes doivent apparaître sur le tableau de bord sans rafraîchir, et seul un analyste connecté doit les recevoir.
- **Décision :** Socket.IO 4.8 côté collecteur et `socket.io-client` côté tableau de bord, transport `websocket` uniquement. Le middleware de session Express est branché sur `io.engine` : une connexion sans session authentifiée est refusée. Le serveur émet un événement `alert` à chaque alerte créée ; le client fusionne ces alertes avec la liste chargée par REST (`GET /alerts`).
- **Justification :** la même session (cookie `httpOnly`) protège l'API REST et le flux temps réel, sans jeton à stocker côté navigateur ; reconnexion automatique incluse ; `ws` brut aurait demandé de réécrire l'authentification et la reconnexion.
- **Conséquences :** le flux est en lecture seule (le client n'envoie rien) ; avec plusieurs instances du collecteur il faudrait l'adaptateur Redis de Socket.IO. Testé par `collector/test/realtime.test.ts` (connexion refusée sans session, alerte reçue avec session).
