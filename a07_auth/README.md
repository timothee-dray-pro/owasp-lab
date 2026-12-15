# A07 — Authentification défaillante (Identification and Authentication Failures)

> **[CWE-307](https://cwe.mitre.org/data/definitions/307.html) Improper Restriction of Excessive Authentication Attempts · [CWE-347](https://cwe.mitre.org/data/definitions/347.html) Improper Verification of Cryptographic Signature**
>
> Version vulnérable : `http://127.0.0.1:5000/a07/vuln/` · version corrigée : `http://127.0.0.1:5000/a07/fixed/`
> Write-up détaillé : [`docs/writeups/a07.md`](../docs/writeups/a07.md)

## Principe

Deux défauts d'authentification classiques :

- **brute force** : le formulaire accepte un nombre illimité de tentatives, une liste de mots
  de passe courants finit par trouver le bon ;
- **JWT non vérifié** : l'API décode le jeton sans vérifier sa signature. Un jeton
  `{"alg": "none"}` contenant `"role": "admin"` est accepté.

## Scénario d'attaque pas à pas

1. L'attaquant envoie la liste `common-passwords.txt` sur `/a07/vuln/login` pour `admin` :
   le 26e essai (`letmein`) fonctionne, sans aucun blocage.
2. Il fabrique un JWT non signé :
   `base64url({"alg":"none","typ":"JWT"}).base64url({"sub":"attacker","role":"admin"}).`
3. Il appelle `GET /a07/vuln/api/admin` avec `Authorization: Bearer <jeton>` : accès admin.

```bash
python -m a07_auth.exploit --target http://127.0.0.1:5000/a07/vuln
python -m redteam bruteforce --url http://127.0.0.1:5000/a07/vuln/login --username admin
```

## Preuve

Sortie réelle de l'exploit sur la **version vulnérable** (code de sortie `0`) :

```text
[A07] cible : http://127.0.0.1:5000/a07/vuln
  - 26 essais sans aucun blocage
  - GET /api/admin avec un JWT alg=none forgé -> HTTP 200
==> EXPLOIT RÉUSSI — cible vulnérable
  * Brute force : mot de passe de admin = « letmein » (CWE-307)
  * JWT forgé accepté : accès admin à l'API sans signature (CWE-347)
```

Même exploit sur la **version corrigée** (code de sortie `2`) :

```text
[A07] cible : http://127.0.0.1:5000/a07/fixed
  - HTTP 429 après 3 essais : brute force bloqué par le serveur
  - GET /api/admin avec un JWT alg=none forgé -> HTTP 403
==> EXPLOIT BLOQUÉ
```

Ces deux résultats sont vérifiés automatiquement à chaque push par
[`tests/test_exploits.py`](../tests/test_exploits.py).

## Correctif

- **3 tentatives par IP sur 60 secondes**, puis `429 Too Many Requests` + `Retry-After`
  (décorateur `rate_limit` du middleware commun) ;
- chaque échec produit un événement `auth_failure` (et `rate_limited`) : la règle « brute force »
  du collecteur lève une alerte en temps réel ;
- JWT signé avec un secret d'environnement et vérifié strictement :

```python
jwt.decode(token, config.jwt_secret,
           algorithms=["HS256"],          # liste blanche : "none" est refusé
           audience=AUDIENCE, issuer=ISSUER,
           options={"require": ["exp", "iat", "sub"]})
```

## Ce qui reste à faire en production

- Limitation par compte **et** par IP (un attaquant distribué change d'IP), délais progressifs, CAPTCHA après plusieurs échecs, MFA.
- Limiteur partagé (Redis) quand l'application tourne sur plusieurs instances.
- JWT : clés asymétriques (RS256/EdDSA) avec rotation, durée courte + refresh token, liste de révocation.
- Le bypass `--delay` du `redteam bruteforce` montre qu'une limite par IP seule ralentit mais n'arrête pas un attaquant patient : surveiller (A09) reste indispensable.

## Fichiers

| Fichier | Rôle |
|---|---|
| [`vuln_app.py`](vuln_app.py) | application vulnérable (ne jamais réutiliser) |
| [`fixed_app.py`](fixed_app.py) | application corrigée (n'importe jamais le code vulnérable) |
| [`exploit.py`](exploit.py) | exploit reproductible : `0` = vulnérable, `2` = bloqué, `3` = cible refusée |
