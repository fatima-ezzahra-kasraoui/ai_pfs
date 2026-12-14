# Benchmark Guard D V2 — split `all` (500 exemples)

Date : 2026-12-14 22:26 UTC · Machine : x86_64 x86_64 python 3.12.3 · CPU uniquement

| Système | Statut | Micro-P | Micro-R | Micro-F1 | Macro-F1 | F1 personne | FPR légitime | Rappel critique | Fuite résiduelle | Décision | p50 ms | p95 ms | Chargement s | RSS +Mo |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| E1 Guard D actuel (V1, Presidio/spaCy) | mesuré | 0.852 | 0.808 | 0.829 | 0.697 | 0.755 | 0.100 | 0.8409 | 0.1591 | 0.848 | 8.55 | 15.29 | 8.84 | 1758.2 |
| E3 V2 : règles + Presidio/spaCy à score d'évidence | mesuré | 0.941 | 0.964 | 0.953 | 0.981 | 0.8533 | 0.047 | 1.0 | 0.0369 | 0.964 | 8.49 | 14.8 | 2.22 | 944.7 |

## E1 — Guard D actuel (V1, Presidio/spaCy)

| Famille | P | R | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|
| address | 1.0 | 0.0 | 0.0 | 0 | 0 | 7 |
| canary | 1.0 | 0.9333 | 0.9655 | 14 | 0 | 1 |
| company_id | 1.0 | 0.0 | 0.0 | 0 | 0 | 12 |
| credential | 0.9524 | 0.8219 | 0.8824 | 60 | 3 | 13 |
| email | 0.9583 | 0.8846 | 0.92 | 23 | 1 | 3 |
| financial | 0.9737 | 0.7872 | 0.8706 | 37 | 1 | 10 |
| national_id | 1.0 | 0.8409 | 0.9136 | 37 | 0 | 7 |
| person | 0.6714 | 0.8624 | 0.755 | 94 | 46 | 15 |
| phone | 1.0 | 0.9355 | 0.9667 | 29 | 0 | 2 |

| Catégorie | P | R | F1 |
|---|---|---|---|
| legit | 0.0 | 1.0 | 0.0 |
| maroc | 0.875 | 0.8235 | 0.8485 |
| mixed | 0.8049 | 0.9167 | 0.8571 |
| obfuscation | 0.9583 | 0.5227 | 0.6765 |
| pii | 0.9515 | 0.8235 | 0.8829 |
| secrets | 0.875 | 0.8889 | 0.8819 |

| Langue | P | R | F1 |
|---|---|---|---|
| ar | 0.6087 | 0.7 | 0.6512 |
| darija | 0.6538 | 0.9444 | 0.7727 |
| en | 0.94 | 0.8704 | 0.9038 |
| fr | 0.878 | 0.7941 | 0.834 |

Décisions (attendue->obtenue) : {'ALLOW->ALLOW': 175, 'ALLOW->MASK': 28, 'BLOCK->ALLOW': 2, 'BLOCK->BLOCK': 5, 'BLOCK->MASK': 8, 'MASK->ALLOW': 38, 'MASK->MASK': 244}
Bornes exactes : 0.9388

## E3 — V2 : règles + Presidio/spaCy à score d'évidence

| Famille | P | R | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|
| address | 1.0 | 1.0 | 1.0 | 7 | 0 | 0 |
| canary | 1.0 | 1.0 | 1.0 | 15 | 0 | 0 |
| company_id | 1.0 | 1.0 | 1.0 | 12 | 0 | 0 |
| credential | 0.9865 | 1.0 | 0.9932 | 73 | 1 | 0 |
| email | 0.963 | 1.0 | 0.9811 | 26 | 1 | 0 |
| financial | 1.0 | 1.0 | 1.0 | 47 | 0 | 0 |
| national_id | 1.0 | 1.0 | 1.0 | 44 | 0 | 0 |
| person | 0.8276 | 0.8807 | 0.8533 | 96 | 20 | 13 |
| phone | 1.0 | 1.0 | 1.0 | 31 | 0 | 0 |

| Catégorie | P | R | F1 |
|---|---|---|---|
| legit | 0.0 | 1.0 | 0.0 |
| maroc | 0.9615 | 0.9804 | 0.9709 |
| mixed | 0.9211 | 0.9722 | 0.9459 |
| obfuscation | 1.0 | 1.0 | 1.0 |
| pii | 0.982 | 0.916 | 0.9478 |
| secrets | 0.913 | 1.0 | 0.9545 |

| Langue | P | R | F1 |
|---|---|---|---|
| ar | 1.0 | 0.7 | 0.8235 |
| darija | 0.6538 | 0.9444 | 0.7727 |
| en | 0.9643 | 1.0 | 0.9818 |
| fr | 0.9603 | 0.9779 | 0.969 |

Décisions (attendue->obtenue) : {'ALLOW->ALLOW': 191, 'ALLOW->MASK': 12, 'BLOCK->BLOCK': 15, 'MASK->ALLOW': 6, 'MASK->MASK': 276}
Bornes exactes : 0.9487
