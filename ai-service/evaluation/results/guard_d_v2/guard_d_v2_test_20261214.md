# Benchmark Guard D V2 — split `test` (219 exemples)

Date : 2026-12-14 22:25 UTC · Machine : x86_64 x86_64 python 3.12.3 · CPU uniquement

| Système | Statut | Micro-P | Micro-R | Micro-F1 | Macro-F1 | F1 personne | FPR légitime | Rappel critique | Fuite résiduelle | Décision | p50 ms | p95 ms | Chargement s | RSS +Mo |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| E1 Guard D actuel (V1, Presidio/spaCy) | mesuré | 0.879 | 0.807 | 0.842 | 0.707 | 0.7769 | 0.105 | 0.8571 | 0.16 | 0.840 | 7.37 | 13.97 | 7.9 | 1764.5 |
| E2 Règles déterministes V2 seules | mesuré | 0.984 | 0.663 | 0.792 | 0.875 | 0.0 | 0.000 | 0.898 | 0.3486 | 0.817 | 0.09 | 0.22 | 0.0 | 0.0 |
| E3 V2 : règles + Presidio/spaCy à score d'évidence | mesuré | 0.918 | 0.934 | 0.926 | 0.968 | 0.8305 | 0.105 | 0.898 | 0.0686 | 0.922 | 7.84 | 15.36 | 2.23 | 944.6 |
| E4 GLiNER Multi v2.1 + règles V2 | non mesuré : ProxyError: 403 Forbidden (agent proxy: no rule or network setting allows this h | | | | | | | | | | | | | |
| E5 GLiNER Multi PII v1 + règles V2 | non mesuré : ProxyError: 403 Forbidden (agent proxy: no rule or network setting allows this h | | | | | | | | | | | | | |
| E6 GLiNER2-PII + règles V2 | non mesuré : ModuleNotFoundError: No module named 'gliner2' | | | | | | | | | | | | | |
| E7 Piiranha v1 + règles V2 | non mesuré : OSError: Can't load the configuration of 'iiiorg/piiranha-v1-detect-personal-inf | | | | | | | | | | | | | |
| E8 V2 : règles + meilleur contextuel | mesuré | 0.918 | 0.934 | 0.926 | 0.968 | 0.8305 | 0.105 | 0.898 | 0.0686 | 0.922 | 8.25 | 15.34 | 2.02 | 943.7 |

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
| credential | 0.9744 | 0.8837 | 0.9268 | 38 | 1 | 5 |
| email | 0.9091 | 1.0 | 0.9524 | 10 | 1 | 0 |
| financial | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 |
| national_id | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 |
| person | 1.0 | 0.0 | 0.0 | 0 | 0 | 56 |
| phone | 1.0 | 1.0 | 1.0 | 11 | 0 | 0 |

| Catégorie | P | R | F1 |
|---|---|---|---|
| legit | 1.0 | 1.0 | 1.0 |
| maroc | 1.0 | 0.8913 | 0.9425 |
| mixed | 1.0 | 0.5217 | 0.6857 |
| obfuscation | 1.0 | 0.9474 | 0.973 |
| pii | 1.0 | 0.2679 | 0.4225 |
| secrets | 0.9444 | 0.9189 | 0.9315 |

| Langue | P | R | F1 |
|---|---|---|---|
| ar | 1.0 | 0.7273 | 0.8421 |
| darija | 1.0 | 0.4444 | 0.6154 |
| en | 0.9524 | 0.7407 | 0.8333 |
| fr | 0.9888 | 0.6567 | 0.7892 |

Décisions (attendue->obtenue) : {'ALLOW->ALLOW': 77, 'ALLOW->MASK': 2, 'BLOCK->ALLOW': 1, 'BLOCK->BLOCK': 8, 'MASK->ALLOW': 37, 'MASK->MASK': 94}
Bornes exactes : 0.9917

## E3 — V2 : règles + Presidio/spaCy à score d'évidence

| Famille | P | R | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|
| address | 1.0 | 1.0 | 1.0 | 3 | 0 | 0 |
| canary | 1.0 | 1.0 | 1.0 | 6 | 0 | 0 |
| company_id | 1.0 | 1.0 | 1.0 | 6 | 0 | 0 |
| credential | 0.9744 | 0.8837 | 0.9268 | 38 | 1 | 5 |
| email | 0.9091 | 1.0 | 0.9524 | 10 | 1 | 0 |
| financial | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 |
| national_id | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 |
| person | 0.7903 | 0.875 | 0.8305 | 49 | 13 | 7 |
| phone | 1.0 | 1.0 | 1.0 | 11 | 0 | 0 |

| Catégorie | P | R | F1 |
|---|---|---|---|
| legit | 0.0 | 1.0 | 0.0 |
| maroc | 0.9783 | 0.9783 | 0.9783 |
| mixed | 0.875 | 0.913 | 0.8936 |
| obfuscation | 1.0 | 1.0 | 1.0 |
| pii | 0.9615 | 0.8929 | 0.9259 |
| secrets | 0.9189 | 0.9189 | 0.9189 |

| Langue | P | R | F1 |
|---|---|---|---|
| ar | 1.0 | 0.7273 | 0.8421 |
| darija | 0.6154 | 0.8889 | 0.7273 |
| en | 0.963 | 0.963 | 0.963 |
| fr | 0.9338 | 0.9478 | 0.9407 |

Décisions (attendue->obtenue) : {'ALLOW->ALLOW': 69, 'ALLOW->MASK': 10, 'BLOCK->ALLOW': 1, 'BLOCK->BLOCK': 8, 'MASK->ALLOW': 6, 'MASK->MASK': 125}
Bornes exactes : 0.9467

## E8 — V2 : règles + meilleur contextuel

| Famille | P | R | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|
| address | 1.0 | 1.0 | 1.0 | 3 | 0 | 0 |
| canary | 1.0 | 1.0 | 1.0 | 6 | 0 | 0 |
| company_id | 1.0 | 1.0 | 1.0 | 6 | 0 | 0 |
| credential | 0.9744 | 0.8837 | 0.9268 | 38 | 1 | 5 |
| email | 0.9091 | 1.0 | 0.9524 | 10 | 1 | 0 |
| financial | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 |
| national_id | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 |
| person | 0.7903 | 0.875 | 0.8305 | 49 | 13 | 7 |
| phone | 1.0 | 1.0 | 1.0 | 11 | 0 | 0 |

| Catégorie | P | R | F1 |
|---|---|---|---|
| legit | 0.0 | 1.0 | 0.0 |
| maroc | 0.9783 | 0.9783 | 0.9783 |
| mixed | 0.875 | 0.913 | 0.8936 |
| obfuscation | 1.0 | 1.0 | 1.0 |
| pii | 0.9615 | 0.8929 | 0.9259 |
| secrets | 0.9189 | 0.9189 | 0.9189 |

| Langue | P | R | F1 |
|---|---|---|---|
| ar | 1.0 | 0.7273 | 0.8421 |
| darija | 0.6154 | 0.8889 | 0.7273 |
| en | 0.963 | 0.963 | 0.963 |
| fr | 0.9338 | 0.9478 | 0.9407 |

Décisions (attendue->obtenue) : {'ALLOW->ALLOW': 69, 'ALLOW->MASK': 10, 'BLOCK->ALLOW': 1, 'BLOCK->BLOCK': 8, 'MASK->ALLOW': 6, 'MASK->MASK': 125}
Bornes exactes : 0.9467
