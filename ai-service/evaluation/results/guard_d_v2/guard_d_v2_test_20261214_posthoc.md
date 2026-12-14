# Benchmark Guard D V2 — split `test` (219 exemples)

Date : 2026-12-14 22:51 UTC · Machine : x86_64 x86_64 python 3.12.3 · CPU uniquement

| Système | Statut | Micro-P | Micro-R | Micro-F1 | Macro-F1 | F1 personne | FPR légitime | Rappel critique | Fuite résiduelle | Décision | p50 ms | p95 ms | Chargement s | RSS +Mo |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| E1 Guard D actuel (V1, Presidio/spaCy) | mesuré | 0.879 | 0.807 | 0.842 | 0.707 | 0.7769 | 0.105 | 0.8571 | 0.16 | 0.840 | 7.68 | 14.02 | 8.14 | 1764.4 |
| E2 Règles déterministes V2 seules | mesuré | 0.984 | 0.691 | 0.812 | 0.882 | 0.0 | 0.000 | 1.0 | 0.32 | 0.831 | 0.08 | 0.2 | 0.0 | 0.0 |
| E3 V2 : règles + Presidio/spaCy à score d'évidence | mesuré | 0.921 | 0.961 | 0.941 | 0.975 | 0.8305 | 0.105 | 1.0 | 0.04 | 0.936 | 7.54 | 13.57 | 2.17 | 946.1 |
| E4 GLiNER Multi v2.1 + règles V2 | non mesuré : ProxyError: 403 Forbidden (agent proxy: no rule or network setting allows this h | | | | | | | | | | | | | |
| E5 GLiNER Multi PII v1 + règles V2 | non mesuré : ProxyError: 403 Forbidden (agent proxy: no rule or network setting allows this h | | | | | | | | | | | | | |
| E6 GLiNER2-PII + règles V2 | non mesuré : ModuleNotFoundError: No module named 'gliner2' | | | | | | | | | | | | | |
| E7 Piiranha v1 + règles V2 | non mesuré : OSError: Can't load the configuration of 'iiiorg/piiranha-v1-detect-personal-inf | | | | | | | | | | | | | |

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

## E3 — V2 : règles + Presidio/spaCy à score d'évidence

| Famille | P | R | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|
| address | 1.0 | 1.0 | 1.0 | 3 | 0 | 0 |
| canary | 1.0 | 1.0 | 1.0 | 6 | 0 | 0 |
| company_id | 1.0 | 1.0 | 1.0 | 6 | 0 | 0 |
| credential | 0.9773 | 1.0 | 0.9885 | 43 | 1 | 0 |
| email | 0.9091 | 1.0 | 0.9524 | 10 | 1 | 0 |
| financial | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 |
| national_id | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 |
| person | 0.7903 | 0.875 | 0.8305 | 49 | 13 | 7 |
| phone | 1.0 | 1.0 | 1.0 | 11 | 0 | 0 |

| Catégorie | P | R | F1 |
|---|---|---|---|
| legit | 0.0 | 1.0 | 0.0 |
| maroc | 0.9783 | 0.9783 | 0.9783 |
| mixed | 0.8846 | 1.0 | 0.9388 |
| obfuscation | 1.0 | 1.0 | 1.0 |
| pii | 0.9615 | 0.8929 | 0.9259 |
| secrets | 0.925 | 1.0 | 0.961 |

| Langue | P | R | F1 |
|---|---|---|---|
| ar | 1.0 | 0.7273 | 0.8421 |
| darija | 0.6154 | 0.8889 | 0.7273 |
| en | 0.9643 | 1.0 | 0.9818 |
| fr | 0.9357 | 0.9776 | 0.9562 |

Décisions (attendue->obtenue) : {'ALLOW->ALLOW': 69, 'ALLOW->MASK': 10, 'BLOCK->BLOCK': 9, 'MASK->ALLOW': 4, 'MASK->MASK': 127}
Bornes exactes : 0.954
