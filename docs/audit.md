# Audit initial du dépôt (jalon J0)

**Date :** 15 décembre 2026 · **Périmètre :** commit `c6a2c88` (branche `main`), avant toute modification.

## 1. Inventaire

| Élément | Constat |
|---|---|
| Modules | 8 dossiers : A01, A02, A03, A04, A05, A07, A09, A10. A06 et A08 absents. |
| Structure | Un `app.py` par module ; vulnérable et corrigé mélangés dans le même fichier (correctif en commentaire `"""SOLUTION"""`), sauf A04 et A09 (`corrected.py`). |
| Exploits | 3 scripts (`a04_design/bruteforce_token.py`, `a07_auth/bruteforce.py`, `a09_logging/bruteforce.py`), URL codée en dur, pas de critère de réussite. |
| Tests | Aucun. |
| Base de données | SQLite : `a02_crypto/users.db` et `a03_sqli/users.db` **versionnés**, créés par des `init_db.py` non idempotents (A03 plante au 2e lancement : `INSERT` sans `OR IGNORE`). |
| Dépendances | `requirements.txt` encodé en **UTF-16 LE avec CRLF** (illisible par `pip` sur certaines plateformes, par les scanners et par GitHub). Pas de `psycopg`, `PyJWT`, outils de test. |
| `.env` | **Dossier**, pas un fichier : c'est un environnement virtuel Python 3.14 (contient `bin/`, `lib/`, `pyvenv.cfg`). Aucun secret. Il est ignoré par Git, mais son nom entre en conflit avec le fichier `.env` attendu par Docker Compose. |
| Secrets | Clé de session Flask codée en dur dans A01 (`"cle-secrete-tres-longue"`). Pas d'autre secret. |
| Documentation | README unique ; section A03 courte, pas de CWE, pas d'avertissement légal, pas de démarrage rapide. |
| Sécurité du lab | Tous les modules lancent `app.run(debug=True)` (console Werkzeug exposée sur **tous** les modules, pas seulement A05). Pas de bannière « lab vulnérable ». |
| CI / Docker | Absents. |

## 2. Défauts relevés et traitement

| # | Défaut | Gravité | Traitement | Jalon |
|---|---|---|---|---|
| D1 | `requirements.txt` en UTF-16 | Bloquant | Réécrit en UTF-8, versions exactes ; test `test_requirements_are_utf8_and_pinned` | J1 |
| D2 | Bases `.db` versionnées | Majeur | `git rm --cached` (conservées dans l'historique), `*.db` ignoré, remplacées par PostgreSQL + `db/init.py` | J2 |
| D3 | Dossier `.env` = virtualenv | Majeur | Non supprimé (hors Git, donnée locale du porteur). Nouveau venv dans `.venv/` ; ADR 0003 recommande de supprimer `.env/` avant `docker compose up` | J1 |
| D4 | Vulnérable et corrigé dans le même fichier | Majeur | Séparation `vuln_app.py` / `fixed_app.py`, test AST qui interdit tout import du code vulnérable depuis le code corrigé | J3 |
| D5 | `debug=True` partout | Majeur | Un seul serveur, debug désactivé ; seul A05 vulnérable active volontairement le débogueur | J3 |
| D6 | Pas d'exploit reproductible ni de test | Majeur | `exploit.py` par module + `tests/test_exploits.py` (20 cas) | J3-J4 |
| D7 | Clé de session en dur | Moyen | Conservée **uniquement** dans A01 vulnérable (pédagogique) ; versions corrigées : `LAB_SECRET_KEY` | J3 |
| D8 | Mots de passe passés en query string (A01, A03, A07) | Moyen | Formulaires `POST` + CSRF dans les versions corrigées ; A09 vulnérable garde `GET` pour illustrer CWE-532 | J3 |
| D9 | A06 et A08 absents | Majeur | Modules ajoutés (PyYAML CVE-2020-14343, désérialisation pickle) | J4 |
| D10 | README A03 incomplet, pas de CWE | Mineur | README par module + `docs/owasp-mapping.md` | J11 |

## 3. Conservation de l'existant

Rien n'a été supprimé de l'historique Git. Les fichiers d'origine ont été **déplacés** dans
[`legacy/`](../legacy/) (`git mv`, historique suivi) et la logique de chaque faille a été reprise
dans la nouvelle structure (ADR 0002).
