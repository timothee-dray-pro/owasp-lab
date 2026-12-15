# A05 — Mauvaise configuration de sécurité (Security Misconfiguration)

> **[CWE-16](https://cwe.mitre.org/data/definitions/16.html) Configuration · [CWE-209](https://cwe.mitre.org/data/definitions/209.html) Generation of Error Message Containing Sensitive Information**
>
> Version vulnérable : `http://127.0.0.1:5000/a05/vuln/` · version corrigée : `http://127.0.0.1:5000/a05/fixed/`
> Write-up détaillé : [`docs/writeups/a05.md`](../docs/writeups/a05.md)

## Principe

L'application tourne comme en développement (`debug=True`) : la moindre exception affiche
la **stack trace complète** (code source, chemins absolus, noms de variables) et le débogueur
Werkzeug expose une **console Python interactive** (`/console`). L'application annonce aussi ses
versions (`X-Powered-By`) et n'envoie aucun en-tête de sécurité.

## Scénario d'attaque pas à pas

1. L'attaquant appelle `/a05/vuln/error` : la page d'erreur du débogueur montre le code et la
   ligne qui lit `DATABASE_URL`.
2. Il ouvre `/a05/vuln/console` : la console est servie (protégée par un PIN dans Werkzeug 3,
   mais le PIN est dérivable si l'attaquant lit certains fichiers du serveur).
3. Il note les versions annoncées et les en-têtes absents (CSP, X-Frame-Options...).

```bash
python -m a05_misconfig.exploit --target http://127.0.0.1:5000/a05/vuln
python -m redteam scanner --target http://127.0.0.1:5000/a05/vuln/
```

## Preuve

Sortie réelle de l'exploit sur la **version vulnérable** (code de sortie `0`) :

```text
[A05] cible : http://127.0.0.1:5000/a05/vuln
  - GET /error -> HTTP 500
  - GET /console -> HTTP 200
  - En-têtes de sécurité absents : Content-Security-Policy, X-Frame-Options, X-Content-Type-Options
  - Bannière de version : X-Powered-By: Flask/3.1.3 Python/3.14.0
==> EXPLOIT RÉUSSI — cible vulnérable
  * Stack trace complète exposée (code source, chemins, ligne lisant DATABASE_URL) (CWE-209)
  * Console Python interactive du débogueur accessible (protégée par PIN)
```

Même exploit sur la **version corrigée** (code de sortie `2`) :

```text
[A05] cible : http://127.0.0.1:5000/a05/fixed
  - GET /error -> HTTP 500
  - GET /console -> HTTP 404
==> EXPLOIT BLOQUÉ
```

Ces deux résultats sont vérifiés automatiquement à chaque push par
[`tests/test_exploits.py`](../tests/test_exploits.py).

## Correctif

- debug désactivé, aucun débogueur ni console ;
- pages d'erreur génériques fournies par [`shared/security_middleware.py`](../shared/security_middleware.py) :
  le type d'erreur est journalisé (`server_error`), le détail ne sort jamais ;
- en-têtes ajoutés à toutes les réponses : `Content-Security-Policy`, `Strict-Transport-Security`,
  `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`,
  `Permissions-Policy`, `Cross-Origin-Opener-Policy` ;
- plus de bannière de version.

## Ce qui reste à faire en production

- Configuration par environnement (variables d'environnement, 12-factor) et vérification au démarrage (`DEBUG` interdit si `ENV=production`).
- Serveur WSGI de production (gunicorn/uwsgi) derrière un reverse proxy qui masque aussi l'en-tête `Server`.
- Scan de configuration automatisé en CI (le `redteam scanner` du projet, ZAP baseline) et durcissement des images (utilisateur non root, image minimale).

## Fichiers

| Fichier | Rôle |
|---|---|
| [`vuln_app.py`](vuln_app.py) | application vulnérable (ne jamais réutiliser) |
| [`fixed_app.py`](fixed_app.py) | application corrigée (n'importe jamais le code vulnérable) |
| [`exploit.py`](exploit.py) | exploit reproductible : `0` = vulnérable, `2` = bloqué, `3` = cible refusée |
