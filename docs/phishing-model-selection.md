# Détecteur de phishing — sélection multi-modèles

*Généré par `python -m evaluation.phishing.select_best --write-doc` à partir de `evaluation/results/phishing/phishing_selection_20261202T170601Z.json`. Ne pas éditer les chiffres à la main.*

## Données
- Entraînement : 11077 e-mails dont **5290 réels** (jeux publics importés) et 5787 synthétiques fr/en/ar/es.
- `dev` coupé en deux : calibration du seuil (1113) et rapport (1109, dont 567 réels).
- Les phrases synthétiques de dev/test sont des **variantes jamais vues** à l'entraînement (voir `evaluation/phishing/atoms.py`).

## Résultats (moitié « rapport » de dev, seuil calibré pour FPR ≤ 1.0%)
| Modèle | Seuil | Précision | Rappel | F1 | FPR | Rappel sans lien | FPR négatifs difficiles | ms/e-mail |
|---|---|---|---|---|---|---|---|---|
| `tfidf-logreg` | 0.77 | 1.000 | 0.911 | 0.953 | 0.000 | 0.719 | 0.000 | 0.95 |
| `tfidf-logreg-C0.5` | 0.70 | 1.000 | 0.880 | 0.936 | 0.000 | 0.663 | 0.000 | 0.90 |
| `tfidf-linearsvm` | 0.84 | 1.000 | 0.926 | 0.962 | 0.000 | 0.843 | 0.000 | 0.97 |
| `tfidf-complementnb` | 1.00 | 1.000 | 0.168 | 0.288 | 0.000 | 0.000 | 0.000 | 1.06 |
| `tfidf-sgd-huber` | 0.85 | 0.996 | 0.880 | 0.934 | 0.003 | 0.663 | 0.008 | 1.13 |
| `tfidf-randomforest` | 0.69 | 0.988 | 0.917 | 0.951 | 0.010 | 0.730 | 0.012 | 1.32 |

**Modèle retenu : `tfidf-linearsvm`** (meilleur rappel parmi ceux dont le FPR ≤ 1.0%, puis meilleur F1).

### Par langue (modèle retenu)
| Langue | e-mails | Rappel | FPR |
|---|---|---|---|
| ar | 159 | 0.914 | 0.000 |
| en | 675 | 0.958 | 0.000 |
| es | 136 | 0.879 | 0.000 |
| fr | 139 | 0.814 | 0.000 |

## Limites
- Les jeux réels sont anglophones pour la plupart : la mesure en fr/ar/es reste surtout synthétique.
- Les e-mails synthétiques sont composés de phrases-types : un phishing très différent de ces tournures peut échapper au modèle.
- Le modèle lit le texte, l'expéditeur et les liens ; il ne voit ni les en-têtes SPF/DKIM ni le contenu des pièces jointes.
