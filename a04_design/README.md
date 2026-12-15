# A04 — Conception non sécurisée (Insecure Design)

> **[CWE-330](https://cwe.mitre.org/data/definitions/330.html) Use of Insufficiently Random Values · [CWE-640](https://cwe.mitre.org/data/definitions/640.html) Weak Password Recovery Mechanism for Forgotten Password**
>
> Version vulnérable : `http://127.0.0.1:5000/a04/vuln/` · version corrigée : `http://127.0.0.1:5000/a04/fixed/`
> Write-up détaillé : [`docs/writeups/a04.md`](../docs/writeups/a04.md)

## Principe

La faille n'est pas une ligne de code mais **la conception** de la réinitialisation de mot
de passe : un code à 4 chiffres (9 000 possibilités), généré avec `random` (non cryptographique),
sans expiration, sans usage unique et sans limite d'essais. Même parfaitement codée, cette
fonctionnalité est cassable.

## Scénario d'attaque pas à pas

1. L'attaquant demande une réinitialisation pour `admin` : le code part dans la boîte mail
   de la victime, il ne le voit pas.
2. Il essaie tous les codes de 1000 à 9999 en parallèle (32 requêtes simultanées).
3. En quelques secondes le bon code est trouvé et le mot de passe d'admin est remplacé.

```bash
python -m a04_design.exploit --target http://127.0.0.1:5000/a04/vuln
```

## Preuve

Sortie réelle de l'exploit sur la **version vulnérable** (code de sortie `0`) :

```text
[A04] cible : http://127.0.0.1:5000/a04/vuln
  - Réinitialisation demandée pour admin -> HTTP 200
  - 7424 essais en 2.6 s
==> EXPLOIT RÉUSSI — cible vulnérable
  * Jeton 8269 trouvé : mot de passe de admin remplacé (CWE-640)
```

Même exploit sur la **version corrigée** (code de sortie `2`) :

```text
[A04] cible : http://127.0.0.1:5000/a04/fixed
  - Réinitialisation demandée pour admin -> HTTP 200
  - Limitation de débit : 5 essais traités sur 256 envoyés, les autres refusés en HTTP 429 — attaque stoppée
==> EXPLOIT BLOQUÉ
```

Ces deux résultats sont vérifiés automatiquement à chaque push par
[`tests/test_exploits.py`](../tests/test_exploits.py).

## Correctif

Nouvelle conception ([`fixed_app.py`](fixed_app.py)) :

| Propriété | Vulnérable | Corrigé |
|---|---|---|
| Espace du jeton | 9 000 (4 chiffres) | 2^128 (`secrets.token_urlsafe(16)`) |
| Générateur | `random` | `secrets` (CSPRNG) |
| Stockage | jeton en clair | SHA-256 du jeton |
| Expiration | jamais | 5 minutes |
| Usage | réutilisable | unique |
| Comparaison | `==` | `hmac.compare_digest` |
| Essais | illimités | 5 / minute / IP + événement `token_rejected` |

La limitation de débit n'est qu'une défense en profondeur : c'est la taille du jeton qui ferme
la faille (même sans limite, 2^128 essais restent hors de portée).

## Ce qui reste à faire en production

- Envoyer un **lien** à usage unique plutôt qu'un code à recopier, invalider les sessions existantes après changement.
- Notifier l'utilisateur par email de toute réinitialisation.
- Modélisation des menaces (STRIDE) dès la conception des parcours sensibles : c'est l'esprit de A04.
- Stockage des demandes en base partagée (pas en mémoire d'un processus) pour fonctionner derrière plusieurs instances.

## Fichiers

| Fichier | Rôle |
|---|---|
| [`vuln_app.py`](vuln_app.py) | application vulnérable (ne jamais réutiliser) |
| [`fixed_app.py`](fixed_app.py) | application corrigée (n'importe jamais le code vulnérable) |
| [`exploit.py`](exploit.py) | exploit reproductible : `0` = vulnérable, `2` = bloqué, `3` = cible refusée |
