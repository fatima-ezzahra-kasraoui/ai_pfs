# Benchmark Guard D V2 — split `test` (219 exemples)

Date : 2026-12-15 09:41 UTC · Machine : x86_64 x86_64 python 3.13.18 · CPU uniquement

| Système | Statut | Micro-P | Micro-R | Micro-F1 | Macro-F1 | F1 personne | FPR légitime | Rappel critique | Fuite résiduelle | Décision | p50 ms | p95 ms | Chargement s | RSS +Mo |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| E2 Règles déterministes V2 seules | mesuré | 0.984 | 0.691 | 0.812 | 0.882 | 0.0 | 0.000 | 1.0 | 0.32 | 0.831 | 0.08 | 0.2 | 0.0 | 0.0 |

## E2 — Règles déterministes V2 seules

| Famille | P | R | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|
| address | 1.0 | 1.0 | 1.0 | 3 | 0 | 0 |
| canary | 1.0 | 1.0 | 1.0 | 6 | 0 | 0 |
| company_id | 1.0 | 1.0 | 1.0 | 6 | 0 | 0 |
| credential | 0.9773 | 1.0 | 0.9885 | 43 | 1 | 0 |
| email | 0.9091 | 1.0 | 0.9524 | 10 | 1 | 0 |
| financial | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 |
| national_id | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 |
| person | 1.0 | 0.0 | 0.0 | 0 | 0 | 56 |
| phone | 1.0 | 1.0 | 1.0 | 11 | 0 | 0 |

| Catégorie | P | R | F1 |
|---|---|---|---|
| legit | 1.0 | 1.0 | 1.0 |
| maroc | 1.0 | 0.8913 | 0.9425 |
| mixed | 1.0 | 0.6087 | 0.7568 |
| obfuscation | 1.0 | 0.9474 | 0.973 |
| pii | 1.0 | 0.2679 | 0.4225 |
| secrets | 0.9487 | 1.0 | 0.9737 |

| Langue | P | R | F1 |
|---|---|---|---|
| ar | 1.0 | 0.7273 | 0.8421 |
| darija | 1.0 | 0.4444 | 0.6154 |
| en | 0.9545 | 0.7778 | 0.8571 |
| fr | 0.9892 | 0.6866 | 0.8106 |

Décisions (attendue->obtenue) : {'ALLOW->ALLOW': 77, 'ALLOW->MASK': 2, 'BLOCK->BLOCK': 9, 'MASK->ALLOW': 35, 'MASK->MASK': 96}
Bornes exactes : 0.992
