# 0007 — Express + TypeScript pour le collecteur

- **Statut :** accepté — 2026-12-15
- **Contexte :** le cahier des charges impose Node.js / Express et TypeScript ; il faut un service qui reçoit les événements du lab, applique des règles de détection, stocke dans MongoDB et pousse les alertes en temps réel.
- **Décision :** Express 5 + TypeScript strict, validation des entrées avec `zod`, Mongoose 9, Socket.IO sur le même serveur HTTP. Le moteur de règles (`src/rules/engine.ts`) est une classe pure, sans dépendance à Express ni à MongoDB ; ses fenêtres glissantes sont **gardées en mémoire** et les alertes produites sont persistées.
- **Justification :** Express 5 gère nativement les erreurs des handlers `async` ; un moteur pur se teste en millisecondes avec des horloges injectées ; l'état en mémoire suffit pour une seule instance et garde la latence de détection sous la milliseconde.
- **Conséquences :** un redémarrage du collecteur vide les fenêtres en cours (une rafale à cheval sur un redémarrage peut ne pas déclencher) ; un déploiement multi-instances demanderait un état partagé (Redis). Les règles sont dans `rules.json`, validées au démarrage.
