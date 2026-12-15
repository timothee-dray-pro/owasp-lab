# 0006 — A06 : PyYAML 5.3.1 isolé dans `vuln_vendor/`

- **Statut :** accepté — 2026-12-15
- **Contexte :** A06 exige une dépendance réellement vulnérable (CVE officielle) et sa mise à jour prouvée par `pip-audit`. Installer une vieille version dans l'environnement principal casserait la version corrigée.
- **Décision :** PyYAML 5.3.1 (CVE-2020-14343, GHSA-8q59-q68h-6hv4) est déclaré dans `a06_vulnerable_components/requirements-vuln.txt`, installé avec `pip install --target vuln_vendor/` et chargé sous le nom `vuln_yaml`. L'environnement principal garde PyYAML 6.0.5.
- **Justification :** vraie bibliothèque vulnérable, exploit réel ; aucune interférence avec le reste du lab ; preuve `pip-audit` sur deux fichiers de dépendances distincts.
- **Conséquences :** étape `python -m a06_vulnerable_components.vuln_install` (faite automatiquement dans l'image Docker et la CI) ; le test vulnérable d'A06 est ignoré avec un message si la dépendance n'est pas installée.
