# 0004 — PostgreSQL pour le lab, MongoDB pour les événements

- **Statut :** accepté — 2026-12-15
- **Contexte :** le CV demande SQL et MongoDB ; le lab a besoin d'une base relationnelle réaliste pour l'injection SQL, le collecteur stocke des événements au schéma variable.
- **Décision :** PostgreSQL 16 (via `psycopg` 3) pour les données du lab ; MongoDB 7 (via Mongoose) pour les événements et alertes.
- **Justification :** l'injection `UNION SELECT`, les commentaires `--` et `pg_sleep` sont représentatifs d'une vraie base de production ; les événements de sécurité sont des documents hétérogènes (détails propres à chaque type) et s'agrègent bien avec le pipeline d'agrégation MongoDB.
- **Conséquences :** `db/init.py` rejoue `schema.sql` + `seed.sql` (hash bcrypt précalculés pour un résultat identique) ; les tests PostgreSQL tournent en CI avec un conteneur de service.
