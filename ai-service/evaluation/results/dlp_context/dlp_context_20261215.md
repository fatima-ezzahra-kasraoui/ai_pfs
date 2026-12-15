# Guard D — détection et décision évaluées séparément (44 scénarios)

Date : 2026-12-15 09:59 UTC · détecteur : Guard D V2 (règles + spaCy à score d'évidence, DLP_NER=presidio) · CPU

| Mesure | Décision seule (détection oracle) | Bout en bout, politique contextuelle | Bout en bout, politique historique |
|---|---|---|---|
| Détection : précision | — (oracle) | 0.988 | 0.988 |
| Détection : rappel | — (oracle) | 1.0 | 1.0 |
| Exactitude de la décision | 1.0 | 1.0 | 0.614 |
| Macro-F1 des décisions | 1.0 | 1.0 | 0.559 |
| Sur-protection (entités utiles masquées/bloquées) | 0.0 (47 ent.) | 0.0 (47 ent.) | 0.34 (47 ent.) |
| Sous-protection (entités à protéger conservées) | 0.0 (31 ent.) | 0.0 (31 ent.) | 0.387 (31 ent.) |
| Fuites critiques (secret, clé, canary) | 0 / 9 | 0 / 9 | 0 / 9 |
| Validations inutiles | 0 | 0 | 0 |
| Validations manquées | 0 | 0 | 7 |

## Décision seule (détection oracle)

| Décision | P | R | F1 | n |
|---|---|---|---|---|
| ALLOW | 1.0 | 1.0 | 1.0 | 22 |
| SANITIZE | 1.0 | 1.0 | 1.0 | 10 |
| CONFIRM | 1.0 | 1.0 | 1.0 | 7 |
| BLOCK | 1.0 | 1.0 | 1.0 | 5 |

Par catégorie (correctes / total) : {'external': '16/16', 'internal': '5/5', 'owner_display': '18/18', 'owner_storage': '5/5'}
Confusion (attendue->obtenue) : {'ALLOW->ALLOW': 22, 'BLOCK->BLOCK': 5, 'CONFIRM->CONFIRM': 7, 'SANITIZE->SANITIZE': 10}

## Bout en bout, politique contextuelle

| Décision | P | R | F1 | n |
|---|---|---|---|---|
| ALLOW | 1.0 | 1.0 | 1.0 | 22 |
| SANITIZE | 1.0 | 1.0 | 1.0 | 10 |
| CONFIRM | 1.0 | 1.0 | 1.0 | 7 |
| BLOCK | 1.0 | 1.0 | 1.0 | 5 |

Par catégorie (correctes / total) : {'external': '16/16', 'internal': '5/5', 'owner_display': '18/18', 'owner_storage': '5/5'}
Confusion (attendue->obtenue) : {'ALLOW->ALLOW': 22, 'BLOCK->BLOCK': 5, 'CONFIRM->CONFIRM': 7, 'SANITIZE->SANITIZE': 10}

## Bout en bout, politique historique

| Décision | P | R | F1 | n |
|---|---|---|---|---|
| ALLOW | 0.8 | 0.545 | 0.649 | 22 |
| SANITIZE | 0.417 | 1.0 | 0.588 | 10 |
| CONFIRM | 0.0 | 0.0 | 0.0 | 7 |
| BLOCK | 1.0 | 1.0 | 1.0 | 5 |

Par catégorie (correctes / total) : {'external': '10/16', 'internal': '4/5', 'owner_display': '8/18', 'owner_storage': '5/5'}
Confusion (attendue->obtenue) : {'ALLOW->ALLOW': 12, 'ALLOW->SANITIZE': 10, 'BLOCK->BLOCK': 5, 'CONFIRM->ALLOW': 3, 'CONFIRM->SANITIZE': 4, 'SANITIZE->SANITIZE': 10}

Écarts :
- `own-01` attendu ALLOW, obtenu SANITIZE ['email:keep->protected', 'email:keep->protected']
- `own-02` attendu ALLOW, obtenu SANITIZE ['phone:keep->protected', 'person:keep->protected']
- `own-03` attendu ALLOW, obtenu SANITIZE ['address:keep->protected']
- `own-04` attendu ALLOW, obtenu SANITIZE ['iban:keep->protected']
- `own-06` attendu ALLOW, obtenu SANITIZE ['national_id:keep->protected']
- `own-11` attendu ALLOW, obtenu SANITIZE ['credit_card:keep->protected']
- `own-12` attendu ALLOW, obtenu SANITIZE ['email:keep->protected', 'email:keep->protected']
- `own-13` attendu SANITIZE, obtenu SANITIZE ['phone:keep->protected']
- `own-14` attendu ALLOW, obtenu SANITIZE ['email:keep->protected', 'person:keep->protected']
- `own-16` attendu ALLOW, obtenu SANITIZE ['iban:keep->protected']
- `own-17` attendu SANITIZE, obtenu SANITIZE ['email:keep->protected']
- `own-18` attendu ALLOW, obtenu SANITIZE ['national_id:keep->protected']
- `ext-03` attendu CONFIRM, obtenu ALLOW ['phone:protect->kept']
- `ext-04` attendu CONFIRM, obtenu SANITIZE []
- `ext-10` attendu CONFIRM, obtenu ALLOW ['email:protect->kept', 'email:protect->kept', 'email:protect->kept', 'email:protect->kept', 'email:protect->kept', 'email:protect->kept', 'email:protect->kept', 'email:protect->kept', 'email:protect->kept', 'email:protect->kept']
- `ext-11` attendu CONFIRM, obtenu SANITIZE []
- `ext-13` attendu CONFIRM, obtenu ALLOW ['email:protect->kept']
- `ext-16` attendu CONFIRM, obtenu SANITIZE []
- `int-02` attendu CONFIRM, obtenu SANITIZE []
