# Correspondance OWASP Top 10 (2021) ↔ modules ↔ CWE ↔ tests

Chaque ligne est vérifiée automatiquement : `tests/test_exploits.py` lance l'exploit du module
contre la version **vulnérable** (il doit réussir) puis contre la version **corrigée** (il doit
échouer). Statut ✅ = les deux tests sont verts.

| OWASP 2021 | Module | Faille démontrée | CWE | Correctif | Détection (collecteur) | Tests | Statut |
|---|---|---|---|---|---|---|---|
| **A01** Broken Access Control | [`a01_access_control`](../a01_access_control/) | `?role=admin` → panel admin ; IDOR `/profile?id=` | [CWE-284](https://cwe.mitre.org/data/definitions/284.html), [CWE-639](https://cwe.mitre.org/data/definitions/639.html) | rôle en session serveur, contrôle par objet | événements `access_denied` | `test_exploits.py[a01]` | ✅ |
| **A02** Cryptographic Failures | [`a02_crypto`](../a02_crypto/) | empreintes MD5 sans sel cassées hors ligne | [CWE-327](https://cwe.mitre.org/data/definitions/327.html), [CWE-916](https://cwe.mitre.org/data/definitions/916.html) | bcrypt coût 12, hash factice anti-énumération | `auth_failure` → règle brute force | `test_exploits.py[a02]` | ✅ |
| **A03** Injection | [`a03_sqli`](../a03_sqli/) | `admin'--`, `UNION SELECT`, XSS réfléchi | [CWE-89](https://cwe.mitre.org/data/definitions/89.html), [CWE-79](https://cwe.mitre.org/data/definitions/79.html) | requêtes paramétrées, échappement, CSP | règle `injection` (SQL, XSS) | `test_exploits.py[a03]`, `redteam/tests` (sqli-probe) | ✅ |
| **A04** Insecure Design | [`a04_design`](../a04_design/) | jeton de réinitialisation à 4 chiffres | [CWE-330](https://cwe.mitre.org/data/definitions/330.html), [CWE-640](https://cwe.mitre.org/data/definitions/640.html) | jeton 128 bits, SHA-256, 5 min, usage unique | `token_rejected` → brute force | `test_exploits.py[a04]` | ✅ |
| **A05** Security Misconfiguration | [`a05_misconfig`](../a05_misconfig/) | débogueur Werkzeug, stack traces, versions exposées | [CWE-16](https://cwe.mitre.org/data/definitions/16.html), [CWE-209](https://cwe.mitre.org/data/definitions/209.html) | erreurs génériques, en-têtes de sécurité | règle `scan` (404 en rafale) | `test_exploits.py[a05]`, `test_security_middleware.py` | ✅ |
| **A06** Vulnerable and Outdated Components | [`a06_vulnerable_components`](../a06_vulnerable_components/) | PyYAML 5.3.1, CVE-2020-14343 (exécution de code) | [CWE-1104](https://cwe.mitre.org/data/definitions/1104.html), [CWE-502](https://cwe.mitre.org/data/definitions/502.html) | PyYAML 6.0.5, `pip-audit` en CI | motif `yaml-python-tag` | `test_exploits.py[a06]`, job CI `pip-audit` | ✅ |
| **A07** Identification and Authentication Failures | [`a07_auth`](../a07_auth/) | brute force illimité, JWT `alg=none` accepté | [CWE-307](https://cwe.mitre.org/data/definitions/307.html), [CWE-347](https://cwe.mitre.org/data/definitions/347.html) | 3 essais / 60 s, JWT HS256 strict | règle `bruteforce` | `test_exploits.py[a07]`, `redteam/tests` (bruteforce) | ✅ |
| **A08** Software and Data Integrity Failures | [`a08_integrity`](../a08_integrity/) | cookie `pickle` forgé → `eval` | [CWE-502](https://cwe.mitre.org/data/definitions/502.html), [CWE-345](https://cwe.mitre.org/data/definitions/345.html) | JSON signé HMAC (`itsdangerous`) | `integrity_failure` | `test_exploits.py[a08]` | ✅ |
| **A09** Security Logging and Monitoring Failures | [`a09_logging`](../a09_logging/) | brute force invisible, mots de passe dans les logs | [CWE-778](https://cwe.mitre.org/data/definitions/778.html), [CWE-532](https://cwe.mitre.org/data/definitions/532.html) | journal JSON masqué, événements au collecteur | règle `bruteforce` (démo du dashboard) | `test_exploits.py[a09]`, `tests/integration`, Playwright | ✅ |
| **A10** Server-Side Request Forgery | [`a10_ssrf`](../a10_ssrf/) | lecture d'un service de métadonnées interne | [CWE-918](https://cwe.mitre.org/data/definitions/918.html) | liste blanche + `is_global`, pas de redirection | règle `ssrf` (critique / moyenne) | `test_exploits.py[a10]`, `redteam/tests` (ssrf-probe) | ✅ |

## Couverture attaque / défense

| Côté | Éléments |
|---|---|
| **Attaque** | 10 exploits (`aXX/exploit.py`), 4 outils `redteam/` (scanner, bruteforce, sqli-probe, ssrf-probe) avec liste blanche de cibles et rapports JSON / Markdown |
| **Défense** | 10 versions corrigées, middleware partagé (en-têtes, CSRF, limitation de débit, journal JSON), collecteur avec 4 règles de détection, tableau de bord temps réel |

Les rapports détaillés de chaque faille sont dans [`writeups/`](writeups/).
