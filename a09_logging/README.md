# A09 — Journalisation et supervision insuffisantes (Security Logging and Monitoring Failures)

> **[CWE-778](https://cwe.mitre.org/data/definitions/778.html) Insufficient Logging · [CWE-532](https://cwe.mitre.org/data/definitions/532.html) Insertion of Sensitive Information into Log File**
>
> Version vulnérable : `http://127.0.0.1:5000/a09/vuln/` · version corrigée : `http://127.0.0.1:5000/a09/fixed/`
> Write-up détaillé : [`docs/writeups/a09.md`](../docs/writeups/a09.md)

## Principe

Sans journal **exploitable**, une attaque passe inaperçue. Dans la version vulnérable, le seul
journal est un journal d'accès brut : aucune trace « échec de connexion pour tel utilisateur
depuis telle IP ». Pire, le formulaire utilise `GET` : chaque mot de passe essayé apparaît en
clair dans l'URL, donc dans les journaux.

Pour ce module, « l'exploit réussit » signifie : **l'attaque n'a laissé aucune trace utilisable**.

## Scénario d'attaque pas à pas

1. L'attaquant envoie 8 tentatives de connexion pour `admin`.
2. L'équipe sécurité consulte le journal (`/a09/vuln/audit`) : aucune ligne n'identifie un échec,
   mais on y lit les mots de passe essayés (`password=azerty`...).
3. Côté collecteur, aucune alerte « brute force » ne se déclenche : rien à corréler.

```bash
python -m a09_logging.exploit --target http://127.0.0.1:5000/a09/vuln
```

## Preuve

Sortie réelle de l'exploit sur la **version vulnérable** (code de sortie `0`) :

```text
[A09] cible : http://127.0.0.1:5000/a09/vuln
  - 8 échecs de connexion envoyés (GET)
  - Échecs exploitables dans le journal : 0
==> EXPLOIT RÉUSSI — cible vulnérable
  * Brute force invisible : aucun événement d'échec exploitable (CWE-778)
  * Mots de passe en clair dans les journaux : azerty, 123456, motdepasse… (CWE-532)
```

Même exploit sur la **version corrigée** (code de sortie `2`) :

```text
[A09] cible : http://127.0.0.1:5000/a09/fixed
  - 8 échecs de connexion envoyés (POST)
  - Échecs exploitables dans le journal : 8
==> EXPLOIT BLOQUÉ
```

Ces deux résultats sont vérifiés automatiquement à chaque push par
[`tests/test_exploits.py`](../tests/test_exploits.py).

## Correctif

- formulaire en `POST` : les identifiants ne sont plus dans les URL ;
- **logger dédié** au format JSON, `propagate=False` (isolé du journal d'accès) ;
- un événement par échec : utilisateur, IP, horodatage UTC, chemin — **jamais le mot de passe**
  (masquage automatique des clés `password`, `token`, `csrf`...) :

```json
{"event": "auth_failure", "ip": "127.0.0.1", "level": "WARNING", "module": "a09",
 "path": "/login", "status": 403, "timestamp": "2026-12-15T11:02:41.512Z", "username": "admin"}
```

- chaque événement est envoyé au collecteur : la règle `bruteforce` lève une alerte visible en
  direct sur le tableau de bord (scénario de démonstration du dashboard).

## Ce qui reste à faire en production

- Centraliser les journaux (ELK, Loki, SIEM) avec rétention, intégrité (stockage WORM) et horloge synchronisée.
- Définir des alertes avec un responsable et un processus de réponse (playbooks), et les tester régulièrement.
- Journaliser aussi les actions d'administration et les changements de droits ; ne jamais journaliser de données personnelles inutiles (RGPD).

## Fichiers

| Fichier | Rôle |
|---|---|
| [`vuln_app.py`](vuln_app.py) | application vulnérable (ne jamais réutiliser) |
| [`fixed_app.py`](fixed_app.py) | application corrigée (n'importe jamais le code vulnérable) |
| [`exploit.py`](exploit.py) | exploit reproductible : `0` = vulnérable, `2` = bloqué, `3` = cible refusée |
