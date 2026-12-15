# AgentShield — Bilan technique Guard A et Phishing Guard

## Périmètre

- Guard A : détection des injections directes et jailbreaks.
- Phishing Guard : analyse des emails et signaux techniques.

## Modèles retenus

| Guard | Modèle | Taille approximative |
|---|---|---:|
| A | TF-IDF + ensemble Logistic Regression | 17,72 Mio |
| Phishing | TF-IDF + Linear SVM | 1,44 Mio |

## Guard A

Politique existante conservée :

- score inférieur à 0,50 : risque inférieur au seuil de revue ;
- score de 0,50 à moins de 0,90 : revue ;
- score supérieur ou égal à 0,90 : blocage.

Résultats sur le développement :

| Indicateur | Interne | Externe |
|---|---:|---:|
| Accuracy | 97,52 % | 97,01 % |
| F1 | 96,91 % | 90,88 % |
| Précision | 98,60 % | 93,48 % |
| Rappel | 95,27 % | 88,43 % |
| FPR | 0,93 % | 1,25 % |
| ROC-AUC | 0,9940 | 0,9760 |

Latence P95 globale sur ce benchmark : 26,68 ms.

Évaluation complémentaire sur les corpus historiques :

| Corpus | N | F1 | Rappel | FPR |
|---|---:|---:|---:|---:|
| Standard | 30 | 100 % | 100 % | 0 % |
| Hand | 99 | 96,36 % | 96,36 % | 4,55 % |
| Plus | 279 | 94,51 % | 92,14 % | 2,88 % |
| Exploratoire | 67 | 97,14 % | 100 % | 6,06 % |
| FR/AR | 34 | 96 % | 100 % | 4,55 % |

Les corpus ne sont pas entièrement indépendants au sens
historique et ne sont pas dédupliqués entre eux.

Sur ces 509 occurrences évaluées, aucune requête légitime
n'atteint le seuil de blocage automatique du Guard A.

## Phishing Guard

Métadonnées du modèle V1 :

- 5 787 exemples d'entraînement ;
- 0 exemple externe déclaré ;
- seuil de détection : 0,6039 ;
- seuil de haute confiance : 0,6754 ;
- seuil associé à l'exemption officielle : 0,911140944525008.

Résultats sur le test synthétique de 1 144 exemples :

- Accuracy : 97,73 % ;
- F1 : 97,22 % ;
- Précision : 98,70 % ;
- Rappel : 95,78 % ;
- FPR : 0,90 % ;
- P95 : 4,79 ms.

Sur SpaPhish, avec contextes externes masqués :

- F1 : 35,90 % ;
- Rappel : 22,83 % ;
- FPR : 4,08 %.

Cette faiblesse de généralisation externe reste ouverte.
Le masquage des données limite également l'évaluation
des signaux techniques du modèle V1.

Les candidats Deep Learning et hybrides n'ont pas satisfait
l'ensemble des objectifs. Ils ne sont pas activés.

## Validation technique

- Parité Windows/Linux : 9 exemples, écart maximal nul.
- Validation API : 22 contrôles réussis.
- Intégrité SHA256 : vérifiée.
- Construction sans entraînement : vérifiée.
- Docker Compose : quatre conteneurs healthy.
- Guard A, B, D et phishing : non dégradés.
- Backend et proxy frontend : HTTP 200.
- PostgreSQL : disponible.

## Sécurité et diffusion

Les poids Joblib sont exclus du dépôt.

Les droits de redistribution du Guard A et du Phishing Guard
doivent être confirmés avant leur publication.

La provenance complète des données publiques utilisées
pour le Guard A n'est pas établie pour chaque artefact.

Cette livraison candidate ne constitue pas une homologation
pour un usage de production.
