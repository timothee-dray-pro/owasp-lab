# 0015 — Cahier des charges hors du dépôt public

- **Statut :** accepté — 2026-12-15
- **Contexte :** le cahier des charges (§4.3) prévoyait une copie de lui-même à la racine. C'est un document de travail du porteur, pas une documentation destinée aux visiteurs du dépôt public.
- **Décision :** à la demande du porteur, `CAHIER_DES_CHARGES.md` reste sur le poste mais est ignoré par Git (`.gitignore`) et retiré des commits de la v1.0.0, qui n'avaient pas encore été publiés.
- **Justification :** rien n'est perdu (le fichier est conservé en local) et rien n'est publié par inadvertance via l'historique.
- **Conséquences :** les références « cahier des charges §… » dans la documentation renvoient à ce document privé ; la checklist de conformité est reprise dans [`docs/checklist.md`](../checklist.md).
