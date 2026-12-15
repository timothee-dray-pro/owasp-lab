# A08 — Défaillances d'intégrité (Software and Data Integrity Failures)

> **[CWE-502](https://cwe.mitre.org/data/definitions/502.html) Deserialization of Untrusted Data · [CWE-345](https://cwe.mitre.org/data/definitions/345.html) Insufficient Verification of Data Authenticity**
>
> Version vulnérable : `http://127.0.0.1:5000/a08/vuln/` · version corrigée : `http://127.0.0.1:5000/a08/fixed/`
> Write-up détaillé : [`docs/writeups/a08.md`](../docs/writeups/a08.md)

## Principe

Les préférences de l'utilisateur sont stockées dans un cookie contenant un objet Python
**sérialisé avec `pickle`**, ni signé ni validé. Or `pickle.loads` peut appeler n'importe quelle
fonction décrite dans les données (`__reduce__`) : contrôler le cookie, c'est exécuter du code
sur le serveur.

## Scénario d'attaque pas à pas

1. L'attaquant observe le cookie `a08_prefs` : du base64 qui commence par `gAS` (signature pickle).
2. Il fabrique un objet dont `__reduce__` renvoie `(eval, ("'A08-PWNED-' + str(6*7)",))` — charge
   utile inoffensive qui ne fait que calculer une chaîne.
3. Il l'encode en base64, le place dans le cookie et charge `/a08/vuln/preferences` : la page
   affiche `A08-PWNED-42`.

```bash
python -m a08_integrity.exploit --target http://127.0.0.1:5000/a08/vuln
```

## Preuve

Sortie réelle de l'exploit sur la **version vulnérable** (code de sortie `0`) :

```text
[A08] cible : http://127.0.0.1:5000/a08/vuln
  - GET /preferences avec un cookie pickle forgé -> HTTP 200
==> EXPLOIT RÉUSSI — cible vulnérable
  * Désérialisation non sûre : eval() exécuté par pickle.loads (CWE-502)
```

Même exploit sur la **version corrigée** (code de sortie `2`) :

```text
[A08] cible : http://127.0.0.1:5000/a08/fixed
  - GET /preferences avec un cookie pickle forgé -> HTTP 200
  - Cookie rejeté : préférences par défaut renvoyées
==> EXPLOIT BLOQUÉ
```

Ces deux résultats sont vérifiés automatiquement à chaque push par
[`tests/test_exploits.py`](../tests/test_exploits.py).

## Correctif

- format **JSON** (données uniquement, aucun objet exécutable) ;
- cookie **signé HMAC-SHA256** (`itsdangerous.URLSafeSerializer` avec le secret du serveur) :
  toute modification est détectée et le cookie est ignoré ;
- validation par liste blanche des valeurs (`theme ∈ {clair, sombre}`, `langue ∈ {fr, en}`) ;
- événement `integrity_failure` à chaque signature invalide ; cookie `HttpOnly`, `SameSite=Lax`.

## Ce qui reste à faire en production

- Ne jamais désérialiser `pickle`, `marshal`, `yaml.load` ou des objets Java/PHP provenant d'une source non fiable.
- Signer aussi les artefacts logiciels (mises à jour, images Docker avec Sigstore/cosign) et vérifier les signatures avant usage.
- Protéger la chaîne CI/CD (dépendances épinglées par hash, actions GitHub épinglées par SHA).

## Fichiers

| Fichier | Rôle |
|---|---|
| [`vuln_app.py`](vuln_app.py) | application vulnérable (ne jamais réutiliser) |
| [`fixed_app.py`](fixed_app.py) | application corrigée (n'importe jamais le code vulnérable) |
| [`exploit.py`](exploit.py) | exploit reproductible : `0` = vulnérable, `2` = bloqué, `3` = cible refusée |
