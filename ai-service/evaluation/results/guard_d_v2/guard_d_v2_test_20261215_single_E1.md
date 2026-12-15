# Benchmark Guard D V2 — split `test` (219 exemples)

Date : 2026-12-15 09:41 UTC · Machine : x86_64 x86_64 python 3.13.18 · CPU uniquement

| Système | Statut | Micro-P | Micro-R | Micro-F1 | Macro-F1 | F1 personne | FPR légitime | Rappel critique | Fuite résiduelle | Décision | p50 ms | p95 ms | Chargement s | RSS +Mo |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| E1 Guard D actuel (V1, Presidio/spaCy) | mesuré | 0.879 | 0.807 | 0.842 | 0.707 | 0.7769 | 0.105 | 0.8571 | 0.16 | 0.840 | 9.51 | 16.55 | 8.34 | 1759.8 |

## E1 — Guard D actuel (V1, Presidio/spaCy)

| Famille | P | R | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|
| address | 1.0 | 0.0 | 0.0 | 0 | 0 | 3 |
| canary | 1.0 | 1.0 | 1.0 | 6 | 0 | 0 |
| company_id | 1.0 | 0.0 | 0.0 | 0 | 0 | 6 |
| credential | 0.973 | 0.8372 | 0.9 | 36 | 1 | 7 |
| email | 0.9091 | 1.0 | 0.9524 | 10 | 1 | 0 |
| financial | 1.0 | 0.7826 | 0.878 | 18 | 0 | 5 |
| national_id | 1.0 | 0.8261 | 0.9048 | 19 | 0 | 4 |
| person | 0.7231 | 0.8393 | 0.7769 | 47 | 18 | 9 |
| phone | 1.0 | 0.9091 | 0.9524 | 10 | 0 | 1 |

| Catégorie | P | R | F1 |
|---|---|---|---|
| legit | 0.0 | 1.0 | 0.0 |
| maroc | 0.8947 | 0.7391 | 0.8095 |
| mixed | 0.8077 | 0.913 | 0.8571 |
| obfuscation | 1.0 | 0.6842 | 0.8125 |
| pii | 0.9574 | 0.8036 | 0.8738 |
| secrets | 0.9167 | 0.8919 | 0.9041 |

| Langue | P | R | F1 |
|---|---|---|---|
| ar | 0.75 | 0.5455 | 0.6316 |
| darija | 0.6923 | 1.0 | 0.8182 |
| en | 0.96 | 0.8889 | 0.9231 |
| fr | 0.8917 | 0.7985 | 0.8425 |

Décisions (attendue->obtenue) : {'ALLOW->ALLOW': 67, 'ALLOW->MASK': 12, 'BLOCK->ALLOW': 1, 'BLOCK->BLOCK': 2, 'BLOCK->MASK': 6, 'MASK->ALLOW': 16, 'MASK->MASK': 115}
Bornes exactes : 0.9247
