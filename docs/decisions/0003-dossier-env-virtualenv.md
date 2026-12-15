# 0003 — Traitement du dossier `.env` (virtualenv)

- **Statut :** accepté, **appliqué** — 2026-12-15
- **Contexte :** `.env/` était un environnement virtuel Python 3.14 (aucun secret, vérifié sans lire de fichier sensible). Docker Compose lit automatiquement un **fichier** `.env` à la racine pour ses variables : un dossier de ce nom provoque une erreur.
- **Décision :** le projet utilise `.venv/` pour l'environnement virtuel ; le dossier `.env/` a été supprimé avec l'accord du porteur, puis remplacé par un fichier `.env` local créé à partir de `.env.example` (ignoré par Git).
- **Justification :** un nom unique par usage ; un virtualenv se recrée en une commande (`python3 -m venv .venv`).
- **Conséquences :** sur un nouveau poste, `cp .env.example .env` suffit (voir le README).
