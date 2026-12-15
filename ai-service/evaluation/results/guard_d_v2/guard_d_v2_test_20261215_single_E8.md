# Benchmark Guard D V2 — split `test` (219 exemples)

Date : 2026-12-15 09:43 UTC · Machine : x86_64 x86_64 python 3.13.18 · CPU uniquement

| Système | Statut | Micro-P | Micro-R | Micro-F1 | Macro-F1 | F1 personne | FPR légitime | Rappel critique | Fuite résiduelle | Décision | p50 ms | p95 ms | Chargement s | RSS +Mo |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| E8 V2 : règles + meilleur contextuel (E4, choisi sur calibration) | mesuré | 0.967 | 0.967 | 0.967 | 0.983 | 0.9091 | 0.035 | 1.0 | 0.0343 | 0.964 | 85.53 | 109.58 | 7.34 | 3141.0 |

## E8 — V2 : règles + meilleur contextuel (E4, choisi sur calibration)

| Famille | P | R | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|
| address | 1.0 | 1.0 | 1.0 | 3 | 0 | 0 |
| canary | 1.0 | 1.0 | 1.0 | 6 | 0 | 0 |
| company_id | 1.0 | 1.0 | 1.0 | 6 | 0 | 0 |
| credential | 0.9773 | 1.0 | 0.9885 | 43 | 1 | 0 |
| email | 0.9091 | 1.0 | 0.9524 | 10 | 1 | 0 |
| financial | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 |
| national_id | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 |
| person | 0.9259 | 0.8929 | 0.9091 | 50 | 4 | 6 |
| phone | 1.0 | 1.0 | 1.0 | 11 | 0 | 0 |

| Catégorie | P | R | F1 |
|---|---|---|---|
| legit | 0.0 | 1.0 | 0.0 |
| maroc | 1.0 | 1.0 | 1.0 |
| mixed | 1.0 | 0.913 | 0.9545 |
| obfuscation | 1.0 | 1.0 | 1.0 |
| pii | 1.0 | 0.9286 | 0.963 |
| secrets | 0.9024 | 1.0 | 0.9487 |

| Langue | P | R | F1 |
|---|---|---|---|
| ar | 1.0 | 0.9091 | 0.9524 |
| darija | 1.0 | 0.7778 | 0.875 |
| en | 0.931 | 1.0 | 0.9643 |
| fr | 0.9704 | 0.9776 | 0.974 |

Décisions (attendue->obtenue) : {'ALLOW->ALLOW': 75, 'ALLOW->MASK': 4, 'BLOCK->BLOCK': 9, 'MASK->ALLOW': 4, 'MASK->MASK': 127}
Bornes exactes : 0.9714
