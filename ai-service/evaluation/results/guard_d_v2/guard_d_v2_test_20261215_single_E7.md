# Benchmark Guard D V2 — split `test` (219 exemples)

Date : 2026-12-15 09:43 UTC · Machine : x86_64 x86_64 python 3.13.18 · CPU uniquement

| Système | Statut | Micro-P | Micro-R | Micro-F1 | Macro-F1 | F1 personne | FPR légitime | Rappel critique | Fuite résiduelle | Décision | p50 ms | p95 ms | Chargement s | RSS +Mo |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| E7 Piiranha v1 + règles V2 | mesuré | 0.942 | 0.901 | 0.921 | 0.965 | 0.7451 | 0.070 | 1.0 | 0.1029 | 0.931 | 75.68 | 90.62 | 4.7 | 1004.8 |

## E7 — Piiranha v1 + règles V2

| Famille | P | R | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|
| address | 1.0 | 1.0 | 1.0 | 3 | 0 | 0 |
| canary | 1.0 | 1.0 | 1.0 | 6 | 0 | 0 |
| company_id | 1.0 | 1.0 | 1.0 | 6 | 0 | 0 |
| credential | 0.9773 | 1.0 | 0.9885 | 43 | 1 | 0 |
| email | 0.9091 | 1.0 | 0.9524 | 10 | 1 | 0 |
| financial | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 |
| national_id | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 |
| person | 0.8261 | 0.6786 | 0.7451 | 38 | 8 | 18 |
| phone | 1.0 | 1.0 | 1.0 | 11 | 0 | 0 |

| Catégorie | P | R | F1 |
|---|---|---|---|
| legit | 0.0 | 1.0 | 0.0 |
| maroc | 1.0 | 1.0 | 1.0 |
| mixed | 0.8636 | 0.8261 | 0.8444 |
| obfuscation | 1.0 | 1.0 | 1.0 |
| pii | 1.0 | 0.75 | 0.8571 |
| secrets | 0.9487 | 1.0 | 0.9737 |

| Langue | P | R | F1 |
|---|---|---|---|
| ar | 1.0 | 0.8182 | 0.9 |
| darija | 1.0 | 0.6667 | 0.8 |
| en | 0.875 | 0.7778 | 0.8235 |
| fr | 0.9478 | 0.9478 | 0.9478 |

Décisions (attendue->obtenue) : {'ALLOW->ALLOW': 73, 'ALLOW->MASK': 6, 'BLOCK->BLOCK': 9, 'MASK->ALLOW': 9, 'MASK->MASK': 122}
Bornes exactes : 0.9632
