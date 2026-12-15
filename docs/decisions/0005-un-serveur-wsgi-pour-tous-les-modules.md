# 0005 — Un seul serveur WSGI pour les 20 applications

- **Statut :** accepté — 2026-12-15
- **Contexte :** 10 modules × 2 versions = 20 applications Flask. Les lancer séparément (20 ports) complique Docker, la CI et la démonstration.
- **Décision :** `lab/server.py` monte chaque application sous `/<module>/<vuln|fixed>/` avec `DispatcherMiddleware` de Werkzeug ; un middleware WSGI émet un événement `http_request` par requête (équivalent d'un journal d'accès, secrets masqués).
- **Justification :** une seule commande, un seul port (5000), des URL lisibles ; chaque application reste indépendante (cookie de session distinct, état propre).
- **Conséquences :** le serveur de développement Werkzeug est utilisé (nécessaire pour le débogueur d'A05) ; acceptable car le lab n'est jamais exposé (127.0.0.1).
