# 0008 — Vite + React plutôt que Next.js

- **Statut :** accepté — 2026-12-15
- **Contexte :** le tableau de bord est une application interne derrière une connexion : pas de SEO, pas de rendu serveur utile, une seule page avec un flux temps réel. Le cahier des charges (§14.3) recommande Vite.
- **Décision :** Vite 8 + React 19 + TypeScript strict + Tailwind CSS 4 (plugin `@tailwindcss/vite`), servi en statique par nginx qui relaie `/api` et `/socket.io` vers le collecteur.
- **Justification :** une SPA statique n'ajoute aucun serveur Node à sécuriser ; le proxy nginx (ou le proxy Vite en développement) garde une seule origine, donc un cookie de session `httpOnly` `SameSite=Lax` sans CORS ; démarrage et tests très rapides (vitest partage la configuration Vite).
- **Conséquences :** pas de rendu serveur ni de routes API dans le front (elles sont dans le collecteur). La version de Vite est forcée à 8.4.3 par `overrides` dans `package.json` : l'archive npm de la 8.4.4 renvoyait une erreur 404 au moment de l'installation ; à retirer dès qu'une version suivante s'installe.
