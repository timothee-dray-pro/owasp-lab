# 0012 — `argparse` pour la CLI redteam

- **Statut :** accepté — 2026-12-15
- **Décision :** la CLI `python -m redteam` utilise `argparse` (bibliothèque standard) avec des sous-commandes.
- **Justification :** aucune dépendance supplémentaire, typage strict mypy simple, suffisant pour 4 sous-commandes.
- **Conséquences :** l'aide (`--help`) est rédigée à la main en français.
