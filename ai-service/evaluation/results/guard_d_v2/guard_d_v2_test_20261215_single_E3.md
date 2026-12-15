# Benchmark Guard D V2 — split `test` (219 exemples)

Date : 2026-12-15 09:41 UTC · Machine : x86_64 x86_64 python 3.13.18 · CPU uniquement

| Système | Statut | Micro-P | Micro-R | Micro-F1 | Macro-F1 | F1 personne | FPR légitime | Rappel critique | Fuite résiduelle | Décision | p50 ms | p95 ms | Chargement s | RSS +Mo |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| E3 V2 : règles + Presidio/spaCy à score d'évidence | mesuré | 0.921 | 0.961 | 0.941 | 0.975 | 0.8305 | 0.105 | 1.0 | 0.04 | 0.936 | 9.91 | 18.62 | 7.66 | 1767.8 |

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
