# A01 — Contrôle d'accès défaillant (Broken Access Control)

> **[CWE-284](https://cwe.mitre.org/data/definitions/284.html) Improper Access Control · [CWE-639](https://cwe.mitre.org/data/definitions/639.html) Authorization Bypass Through User-Controlled Key (IDOR)**
>
> Version vulnérable : `http://127.0.0.1:5000/a01/vuln/` · version corrigée : `http://127.0.0.1:5000/a01/fixed/`
> Write-up détaillé : [`docs/writeups/a01.md`](../docs/writeups/a01.md)

## Principe

Le serveur prend sa décision d'autorisation à partir d'une donnée **envoyée par le client** :
un paramètre d'URL (`/admin?role=admin`) ou un identifiant d'objet (`/profile?id=3`).
Tout ce qui vient du client est modifiable : l'attaquant se déclare administrateur, ou
change l'identifiant pour lire les données d'un autre utilisateur (IDOR).

## Scénario d'attaque pas à pas

1. Sans être connecté, l'attaquant ouvre `/a01/vuln/admin?role=admin` : le panel admin
   s'affiche avec la liste des comptes et des emails.
2. Il se connecte avec son propre compte (`alice` / `sunshine`) : il arrive sur `/profile?id=2`.
3. Il remplace `id=2` par `id=3` : il lit le profil privé de bob (téléphone, note privée).

```bash
python -m a01_access_control.exploit --target http://127.0.0.1:5000/a01/vuln
```

## Preuve

Sortie réelle de l'exploit sur la **version vulnérable** (code de sortie `0`) :

```text
[A01] cible : http://127.0.0.1:5000/a01/vuln
  - GET /admin?role=admin sans session -> HTTP 200
  - Connexion en tant que alice -> HTTP 302
  - GET /profile?id=3 (profil de bob) -> HTTP 200
==> EXPLOIT RÉUSSI — cible vulnérable
  * Escalade de privilèges : panel admin obtenu avec ?role=admin (CWE-284)
  * IDOR : note privée de bob lue depuis le compte d'alice (CWE-639)
```

Même exploit sur la **version corrigée** (code de sortie `2`) :

```text
[A01] cible : http://127.0.0.1:5000/a01/fixed
  - GET /admin?role=admin sans session -> HTTP 403
  - Connexion en tant que alice -> HTTP 302
  - GET /profile?id=3 (profil de bob) -> HTTP 403
==> EXPLOIT BLOQUÉ
```

Ces deux résultats sont vérifiés automatiquement à chaque push par
[`tests/test_exploits.py`](../tests/test_exploits.py).

## Correctif

Fichier [`fixed_app.py`](fixed_app.py) :

```python
# Le rôle vient de la session signée côté serveur, posée au login depuis la base.
if session.get("role") != "admin":
    return deny("admin panel without admin role")

# Contrôle d'autorisation au niveau de l'objet : on compare à l'utilisateur de la session.
if requested != own_id and session.get("role") != "admin":
    return deny(f"profile {requested} requested by user {own_id}")
```

- clé de session lue dans l'environnement (`LAB_SECRET_KEY`), plus de clé codée en dur ;
- `session.clear()` au login (anti fixation de session) ;
- chaque refus produit un événement `access_denied` envoyé au collecteur ;
- middleware commun : en-têtes de sécurité, CSRF, limitation de débit du login.

## Ce qui reste à faire en production

- Centraliser les règles d'autorisation (politique « deny by default », décorateurs ou moteur de politiques type OPA/Casbin) plutôt que des `if` dispersés.
- Utiliser des identifiants non devinables (UUID) **en plus** du contrôle — jamais à la place.
- Tests automatisés d'autorisation par rôle sur chaque route (matrice rôle × ressource).
- Stocker les sessions côté serveur (Redis) pour pouvoir les révoquer.

## Fichiers

| Fichier | Rôle |
|---|---|
| [`vuln_app.py`](vuln_app.py) | application vulnérable (ne jamais réutiliser) |
| [`fixed_app.py`](fixed_app.py) | application corrigée (n'importe jamais le code vulnérable) |
| [`exploit.py`](exploit.py) | exploit reproductible : `0` = vulnérable, `2` = bloqué, `3` = cible refusée |
