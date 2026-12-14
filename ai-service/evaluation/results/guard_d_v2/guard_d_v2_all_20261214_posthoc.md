# Benchmark Guard D V2 — split `all` (500 exemples)

Date : 2026-12-14 22:51 UTC · Machine : x86_64 x86_64 python 3.12.3 · CPU uniquement

| Système | Statut | Micro-P | Micro-R | Micro-F1 | Macro-F1 | F1 personne | FPR légitime | Rappel critique | Fuite résiduelle | Décision | p50 ms | p95 ms | Chargement s | RSS +Mo |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| E1 Guard D actuel (V1, Presidio/spaCy) | mesuré | 0.852 | 0.808 | 0.829 | 0.697 | 0.755 | 0.100 | 0.8409 | 0.1591 | 0.848 | 7.55 | 13.3 | 9.6 | 1764.7 |
| E2 Règles déterministes V2 seules | mesuré | 0.992 | 0.701 | 0.821 | 0.886 | 0.0 | 0.000 | 1.0 | 0.3097 | 0.848 | 0.08 | 0.19 | 0.0 | 0.0 |
| E3 V2 : règles + Presidio/spaCy à score d'évidence | mesuré | 0.941 | 0.964 | 0.953 | 0.981 | 0.8533 | 0.047 | 1.0 | 0.0369 | 0.964 | 7.3 | 13.26 | 2.09 | 944.8 |
| E4 GLiNER Multi v2.1 + règles V2 | non mesuré : ProxyError: 403 Forbidden (agent proxy: no rule or network setting allows this h | | | | | | | | | | | | | |
| E5 GLiNER Multi PII v1 + règles V2 | non mesuré : ProxyError: 403 Forbidden (agent proxy: no rule or network setting allows this h | | | | | | | | | | | | | |
| E6 GLiNER2-PII + règles V2 | non mesuré : ModuleNotFoundError: No module named 'gliner2' | | | | | | | | | | | | | |
| E7 Piiranha v1 + règles V2 | non mesuré : OSError: Can't load the configuration of 'iiiorg/piiranha-v1-detect-personal-inf | | | | | | | | | | | | | |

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

## E2 — Règles déterministes V2 seules

| Famille | P | R | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|
| address | 1.0 | 1.0 | 1.0 | 7 | 0 | 0 |
| canary | 1.0 | 1.0 | 1.0 | 15 | 0 | 0 |
| company_id | 1.0 | 1.0 | 1.0 | 12 | 0 | 0 |
| credential | 0.9865 | 1.0 | 0.9932 | 73 | 1 | 0 |
| email | 0.963 | 1.0 | 0.9811 | 26 | 1 | 0 |
| financial | 1.0 | 1.0 | 1.0 | 47 | 0 | 0 |
| national_id | 1.0 | 1.0 | 1.0 | 44 | 0 | 0 |
| person | 1.0 | 0.0 | 0.0 | 0 | 0 | 109 |
| phone | 1.0 | 1.0 | 1.0 | 31 | 0 | 0 |

| Catégorie | P | R | F1 |
|---|---|---|---|
| legit | 1.0 | 1.0 | 1.0 |
| maroc | 1.0 | 0.8922 | 0.943 |
| mixed | 1.0 | 0.6944 | 0.8197 |
| obfuscation | 1.0 | 0.9773 | 0.9885 |
| pii | 1.0 | 0.2773 | 0.4342 |
| secrets | 0.9692 | 1.0 | 0.9844 |

| Langue | P | R | F1 |
|---|---|---|---|
| ar | 1.0 | 0.7 | 0.8235 |
| darija | 1.0 | 0.7222 | 0.8387 |
| en | 0.9744 | 0.7037 | 0.8172 |
| fr | 0.9948 | 0.6985 | 0.8207 |

Décisions (attendue->obtenue) : {'ALLOW->ALLOW': 201, 'ALLOW->MASK': 2, 'BLOCK->BLOCK': 15, 'MASK->ALLOW': 74, 'MASK->MASK': 208}
Bornes exactes : 0.9961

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
Bornes exactes : 0.9658
