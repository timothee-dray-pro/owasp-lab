# Write-ups

Un rapport par faille, rédigé comme un **rapport de pentest simplifié** : contexte, méthode,
constat (avec preuve), impact, correctif, vérification et détection.

Toutes les cibles sont les applications du lab, sur `127.0.0.1`. Les identifiants et données
sont fictifs (voir [`db/seed.sql`](../../db/seed.sql)).

| Rapport | Faille | Gravité estimée |
|---|---|---|
| [A01](a01.md) | Escalade de privilèges par paramètre d'URL + IDOR | Élevée |
| [A02](a02.md) | Mots de passe hachés en MD5 sans sel | Élevée |
| [A03](a03.md) | Injection SQL (contournement d'authentification, UNION) + XSS réfléchi | Critique |
| [A04](a04.md) | Jeton de réinitialisation à 4 chiffres | Élevée |
| [A05](a05.md) | Débogueur Werkzeug et stack traces en production | Moyenne |
| [A06](a06.md) | PyYAML 5.3.1 (CVE-2020-14343) : exécution de code | Critique |
| [A07](a07.md) | Brute force illimité + JWT accepté sans signature | Élevée |
| [A08](a08.md) | Cookie `pickle` non signé : exécution de code | Critique |
| [A09](a09.md) | Brute force invisible, mots de passe dans les journaux | Moyenne |
| [A10](a10.md) | SSRF vers un service de métadonnées interne | Élevée |

La gravité est une estimation qualitative (impact × facilité d'exploitation) dans le contexte
d'une application web exposée ; elle ne remplace pas un calcul CVSS complet.
