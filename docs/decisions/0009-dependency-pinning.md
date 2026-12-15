# 0009 — Épinglage exact des dépendances

- **Statut :** accepté — 2026-12-15
- **Contexte :** §5.2 : aucune dépendance non épinglée.
- **Décision :** Python : `requirements.txt` (exécution) et `requirements-dev.txt` (outils), versions exactes `==`, UTF-8. Node : `package-lock.json` versionné, `npm ci` en CI et dans les images.
- **Justification :** builds reproductibles, audit (`pip-audit`, `npm audit`) sur un ensemble connu.
- **Conséquences :** un test vérifie l'encodage et les `==` ; Dependabot (ou mise à jour manuelle) est nécessaire pour suivre les correctifs.
