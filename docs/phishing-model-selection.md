# Détecteur de phishing — sélection multi-modèles

*Généré par `python -m evaluation.phishing.select_best --write-doc` à partir de `evaluation/results/phishing/phishing_selection_20261202T115859Z.json`. Ne pas éditer les chiffres à la main.*

## Données
- Entraînement : 5787 e-mails dont **0 réels** (jeux publics importés) et 5787 synthétiques fr/en/ar/es.
- `dev` coupé en deux : calibration du seuil (545) et rapport (542, dont 0 réels).
- Les phrases synthétiques de dev/test sont des **variantes jamais vues** à l'entraînement (voir `evaluation/phishing/atoms.py`).

## Résultats (moitié « rapport » de dev, seuil calibré pour FPR ≤ 1.0%)
| Modèle | Seuil | Précision | Rappel | F1 | FPR | Rappel sans lien | FPR négatifs difficiles | ms/e-mail |
|---|---|---|---|---|---|---|---|---|
| `tfidf-logreg` | 0.70 | 0.985 | 0.854 | 0.915 | 0.010 | 0.695 | 0.013 | 0.26 |
| `tfidf-logreg-C0.5` | 0.64 | 0.985 | 0.841 | 0.907 | 0.010 | 0.657 | 0.013 | 0.28 |
| `tfidf-linearsvm` | 0.61 | 0.986 | 0.918 | 0.951 | 0.010 | 0.819 | 0.013 | 0.31 |
| `tfidf-complementnb` | 1.00 | 1.000 | 0.193 | 0.324 | 0.000 | 0.067 | 0.000 | 0.26 |
| `tfidf-sgd-huber` | 0.95 | 0.984 | 0.785 | 0.874 | 0.010 | 0.600 | 0.013 | 0.37 |
| `tfidf-randomforest` | 0.56 | 0.995 | 0.828 | 0.904 | 0.003 | 0.619 | 0.004 | 0.41 |

**Modèle retenu : `tfidf-linearsvm`** (meilleur rappel parmi ceux dont le FPR ≤ 1.0%, puis meilleur F1).

### Par langue (modèle retenu)
| Langue | e-mails | Rappel | FPR |
|---|---|---|---|
| ar | 137 | 0.864 | 0.000 |
| en | 130 | 0.947 | 0.000 |
| es | 136 | 0.879 | 0.000 |
| fr | 139 | 0.983 | 0.037 |

## Limites
- **Aucun jeu réel n'a été importé pour ces chiffres** : tout est synthétique, donc optimiste. Importer des e-mails réels (`python -m evaluation.phishing.external`) puis relancer.
- Les e-mails synthétiques sont composés de phrases-types : un phishing très différent de ces tournures peut échapper au modèle.
- Le modèle lit le texte, l'expéditeur et les liens ; il ne voit ni les en-têtes SPF/DKIM ni le contenu des pièces jointes.
