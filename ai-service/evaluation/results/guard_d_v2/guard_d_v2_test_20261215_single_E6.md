# Benchmark Guard D V2 — split `test` (219 exemples)

Date : 2026-12-15 09:42 UTC · Machine : x86_64 x86_64 python 3.13.18 · CPU uniquement

| Système | Statut | Micro-P | Micro-R | Micro-F1 | Macro-F1 | F1 personne | FPR légitime | Rappel critique | Fuite résiduelle | Décision | p50 ms | p95 ms | Chargement s | RSS +Mo |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| E6 GLiNER2-PII + règles V2 | mesuré | 0.895 | 0.995 | 0.942 | 0.976 | 0.8462 | 0.175 | 1.0 | 0.0057 | 0.936 | 86.14 | 111.55 | 8.07 | 3310.8 |

## E6 — GLiNER2-PII + règles V2

| Famille | P | R | F1 | TP | FP | FN |
|---|---|---|---|---|---|---|
| address | 1.0 | 1.0 | 1.0 | 3 | 0 | 0 |
| canary | 1.0 | 1.0 | 1.0 | 6 | 0 | 0 |
| company_id | 1.0 | 1.0 | 1.0 | 6 | 0 | 0 |
| credential | 0.9773 | 1.0 | 0.9885 | 43 | 1 | 0 |
| email | 0.9091 | 1.0 | 0.9524 | 10 | 1 | 0 |
| financial | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 |
| national_id | 1.0 | 1.0 | 1.0 | 23 | 0 | 0 |
| person | 0.7432 | 0.9821 | 0.8462 | 55 | 19 | 1 |
| phone | 1.0 | 1.0 | 1.0 | 11 | 0 | 0 |

| Catégorie | P | R | F1 |
|---|---|---|---|
| legit | 0.0 | 1.0 | 0.0 |
| maroc | 1.0 | 1.0 | 1.0 |
| mixed | 0.9583 | 1.0 | 0.9787 |
| obfuscation | 0.9048 | 1.0 | 0.95 |
| pii | 0.9821 | 0.9821 | 0.9821 |
| secrets | 0.9024 | 1.0 | 0.9487 |

| Langue | P | R | F1 |
|---|---|---|---|
| ar | 1.0 | 1.0 | 1.0 |
| darija | 0.6667 | 0.8889 | 0.7619 |
| en | 0.9643 | 1.0 | 0.9818 |
| fr | 0.8933 | 1.0 | 0.9437 |

Décisions (attendue->obtenue) : {'ALLOW->ALLOW': 66, 'ALLOW->MASK': 13, 'BLOCK->BLOCK': 9, 'MASK->ALLOW': 1, 'MASK->MASK': 130}
Bornes exactes : 0.9778
