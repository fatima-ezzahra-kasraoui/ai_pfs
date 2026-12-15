# Benchmark Guard D V2 — split `test` (219 exemples)

Date : 2026-12-15 09:42 UTC · Machine : x86_64 x86_64 python 3.13.18 · CPU uniquement

| Système | Statut | Micro-P | Micro-R | Micro-F1 | Macro-F1 | F1 personne | FPR légitime | Rappel critique | Fuite résiduelle | Décision | p50 ms | p95 ms | Chargement s | RSS +Mo |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| E5 GLiNER Multi PII v1 + règles V2 | mesuré | 0.948 | 1.000 | 0.973 | 0.986 | 0.9333 | 0.088 | 1.0 | 0.0 | 0.968 | 80.33 | 113.29 | 8.2 | 3140.7 |

## E5 — GLiNER Multi PII v1 + règles V2

| Famille | P | R | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|
| address | 1.0 | 1.0 | 1.0 | 3 | 0 | 0 |
| canary | 1.0 | 1.0 | 1.0 | 6 | 0 | 0 |
| company_id | 1.0 | 1.0 | 1.0 | 6 | 0 | 0 |
| credential | 0.9773 | 1.0 | 0.9885 | 43 | 1 | 0 |
| email | 0.9091 | 1.0 | 0.9524 | 10 | 1 | 0 |
| financial | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 |
| national_id | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 |
| person | 0.875 | 1.0 | 0.9333 | 56 | 8 | 0 |
| phone | 1.0 | 1.0 | 1.0 | 11 | 0 | 0 |

| Catégorie | P | R | F1 |
|---|---|---|---|
| legit | 0.0 | 1.0 | 0.0 |
| maroc | 1.0 | 1.0 | 1.0 |
| mixed | 1.0 | 1.0 | 1.0 |
| obfuscation | 1.0 | 1.0 | 1.0 |
| pii | 1.0 | 1.0 | 1.0 |
| secrets | 0.9024 | 1.0 | 0.9487 |

| Langue | P | R | F1 |
|---|---|---|---|
| ar | 1.0 | 1.0 | 1.0 |
| darija | 0.75 | 1.0 | 0.8571 |
| en | 0.931 | 1.0 | 0.9643 |
| fr | 0.964 | 1.0 | 0.9817 |

Décisions (attendue->obtenue) : {'ALLOW->ALLOW': 72, 'ALLOW->MASK': 7, 'BLOCK->BLOCK': 9, 'MASK->MASK': 131}
Bornes exactes : 0.9669
