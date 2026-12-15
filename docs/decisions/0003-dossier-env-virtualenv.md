# 0003 — Traitement du dossier `.env` (virtualenv)

- **Statut :** accepté — 2026-12-15
- **Contexte :** `.env/` est un environnement virtuel Python 3.14 (aucun secret, vérifié sans lire de fichier sensible). Docker Compose lit automatiquement un **fichier** `.env` à la racine pour ses variables : un dossier de ce nom provoque une erreur.
- **Décision :** le dossier n'est pas supprimé automatiquement (donnée locale, hors Git). Le projet utilise `.venv/` ; le README demande de supprimer `.env/` (`rm -rf .env`) puis de créer le fichier `.env` à partir de `.env.example`.
- **Justification :** ne rien détruire sur le poste du porteur sans accord ; un virtualenv se recrée en une commande.
- **Conséquences :** étape documentée dans le démarrage rapide.
