# Version initiale du lab (novembre 2026)

Ces fichiers sont la **première version** du lab, écrite avant le cahier des charges.
Ils sont conservés tels quels pour garder une trace de la progression (cf.
`docs/decisions/0002-conserver-le-code-initial.md`). Ils ne sont plus exécutés :
chaque module a été réécrit à la racine du dépôt sous la forme
`vuln_app.py` / `fixed_app.py` / `exploit.py` / `README.md`.

Les bases SQLite `users.db` ont été retirées de l'index Git (elles restent dans
l'historique) et remplacées par `db/init.py` + PostgreSQL.
