# 0002 — Conserver le code initial dans `legacy/`

- **Statut :** accepté — 2026-12-15
- **Contexte :** la nouvelle structure (`vuln_app.py` / `fixed_app.py` / `exploit.py`) remplace les `app.py` d'origine. Le cahier des charges (§12.3) interdit de supprimer le code existant sans accord.
- **Décision :** les fichiers d'origine sont déplacés avec `git mv` dans `legacy/`, non exécutés et exclus du lint. Les bases SQLite sont retirées de l'index (`git rm --cached`) mais restent dans l'historique.
- **Justification :** on garde la trace de la progression sans dupliquer de code actif ; aucune réécriture d'historique.
- **Conséquences :** le porteur peut supprimer `legacy/` plus tard s'il le souhaite (décision qui lui appartient).
