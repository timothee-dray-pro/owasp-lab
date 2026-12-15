# A02 — Défaillances cryptographiques (Cryptographic Failures)

> **[CWE-327](https://cwe.mitre.org/data/definitions/327.html) Use of a Broken or Risky Cryptographic Algorithm · [CWE-916](https://cwe.mitre.org/data/definitions/916.html) Use of Password Hash With Insufficient Computational Effort**
>
> Version vulnérable : `http://127.0.0.1:5000/a02/vuln/` · version corrigée : `http://127.0.0.1:5000/a02/fixed/`
> Write-up détaillé : [`docs/writeups/a02.md`](../docs/writeups/a02.md)

## Principe

MD5 est une fonction de hachage **rapide** (des milliards de calculs par seconde sur GPU) et
ici **sans sel** : deux utilisateurs qui ont le même mot de passe ont la même empreinte, et
les empreintes des mots de passe courants sont dans des tables publiques. Le jour où la base
fuit (sauvegarde exposée, injection SQL — voir A03), les mots de passe sont retrouvés immédiatement.

## Scénario d'attaque pas à pas

1. L'attaquant récupère la table des utilisateurs (`/a02/vuln/leak` simule une sauvegarde volée).
2. Il reconnaît le format : 32 caractères hexadécimaux = MD5.
3. Il remarque qu'alice et dave ont la même empreinte : même mot de passe.
4. Il hache une liste de mots de passe publique (`redteam/wordlists/common-passwords.txt`) et
   compare : tous les comptes tombent en quelques millisecondes.

```bash
python -m a02_crypto.exploit --target http://127.0.0.1:5000/a02/vuln
```

## Preuve

Sortie réelle de l'exploit sur la **version vulnérable** (code de sortie `0`) :

```text
[A02] cible : http://127.0.0.1:5000/a02/vuln
  - Fuite récupérée : 4 comptes
  - Algorithme détecté : MD5 sans sel
  - 1 empreinte(s) partagée(s) : même mot de passe, pas de sel
  - Temps utilisé : 0.00 s
==> EXPLOIT RÉUSSI — cible vulnérable
  * admin : mot de passe retrouvé « supersecret »
  * alice : mot de passe retrouvé « sunshine »
  * bob : mot de passe retrouvé « dragon »
  * dave : mot de passe retrouvé « sunshine »
```

Même exploit sur la **version corrigée** (code de sortie `2`) :

```text
[A02] cible : http://127.0.0.1:5000/a02/fixed
  - Fuite récupérée : 4 comptes
  - Algorithme détecté : bcrypt (sel intégré, fonction lente)
  - 18 essais bcrypt dans le budget de 3 s
  - Temps utilisé : 3.00 s
==> EXPLOIT BLOQUÉ
```

Ces deux résultats sont vérifiés automatiquement à chaque push par
[`tests/test_exploits.py`](../tests/test_exploits.py).

## Correctif

Stockage avec **bcrypt, coût 12** (colonne `password_bcrypt`, cf. [`db/seed.sql`](../db/seed.sql)) :
sel aléatoire intégré à chaque empreinte, et environ 250 ms par essai. Dans le même budget de
3 secondes, l'attaque ne teste plus qu'une quinzaine de mots de passe au lieu de la liste entière.

```python
stored = user["password_bcrypt"].encode() if user else DUMMY_HASH
if bcrypt.checkpw(password, stored) and user:
    ...
```

Le hash factice `DUMMY_HASH` est vérifié même quand l'utilisateur n'existe pas : le temps de
réponse ne révèle plus si un nom d'utilisateur est valide.

## Ce qui reste à faire en production

- Préférer **Argon2id** (recommandation OWASP 2024+) et réévaluer le coût chaque année.
- Migrer les anciens hash au fil des connexions (re-hachage transparent) puis supprimer la colonne MD5.
- Politique de mots de passe (longueur ≥ 12, refus des mots de passe connus via HaveIBeenPwned k-anonymity) et MFA.
- Chiffrer les sauvegardes, restreindre leur accès : le meilleur hash ne remplace pas la protection de la base.

## Fichiers

| Fichier | Rôle |
|---|---|
| [`vuln_app.py`](vuln_app.py) | application vulnérable (ne jamais réutiliser) |
| [`fixed_app.py`](fixed_app.py) | application corrigée (n'importe jamais le code vulnérable) |
| [`exploit.py`](exploit.py) | exploit reproductible : `0` = vulnérable, `2` = bloqué, `3` = cible refusée |
