# Détecteur de phishing — sélection multi-modèles

*Généré par `python -m evaluation.phishing.select_best --write-doc` à partir de `evaluation/results/phishing/phishing_selection_20261203T091256Z.json`. Ne pas éditer les chiffres à la main.*

## Données
- Entraînement : 15751 e-mails dont **9964 réels** (jeux publics importés) et 5787 synthétiques fr/en/ar/es.
- `dev` coupé en deux : calibration du seuil (1526) et rapport (1522, dont 980 réels).
- Les phrases synthétiques de dev/test sont des **variantes jamais vues** à l'entraînement (voir `evaluation/phishing/atoms.py`).

## Résultats (moitié « rapport » de dev, seuil calibré pour FPR ≤ 1.0%)
| Modèle | Seuil | Précision | Rappel | F1 | FPR | Rappel sans lien | FPR négatifs difficiles | ms/e-mail |
|---|---|---|---|---|---|---|---|---|
| `tfidf-logreg` | 0.70 | 0.989 | 0.962 | 0.975 | 0.008 | 0.922 | 0.029 | 1.92 |
| `tfidf-logreg-C0.5` | 0.59 | 0.992 | 0.963 | 0.977 | 0.006 | 0.961 | 0.016 | 1.81 |
| `tfidf-linearsvm` | 0.67 | 0.986 | 0.906 | 0.945 | 0.009 | 0.627 | 0.033 | 1.74 |
| `tfidf-complementnb` | 1.00 | 1.000 | 0.179 | 0.304 | 0.000 | 0.049 | 0.000 | 1.86 |
| `tfidf-sgd-huber` | 0.95 | 0.993 | 0.910 | 0.949 | 0.004 | 0.853 | 0.012 | 2.23 |
| `tfidf-randomforest` | 0.61 | 0.981 | 0.887 | 0.932 | 0.012 | 0.637 | 0.004 | 2.27 |

**Modèle retenu : `tfidf-logreg-C0.5`** (meilleur rappel parmi ceux dont le FPR ≤ 1.0%, puis meilleur F1).

### Par langue (modèle retenu)
| Langue | e-mails | Rappel | FPR |
|---|---|---|---|
| ar | 159 | 0.943 | 0.000 |
| en | 1088 | 0.962 | 0.003 |
| es | 136 | 0.983 | 0.000 |
| fr | 139 | 0.983 | 0.037 |

## Limites
- Les jeux réels sont anglophones pour la plupart : la mesure en fr/ar/es reste surtout synthétique.
- Les e-mails synthétiques sont composés de phrases-types : un phishing très différent de ces tournures peut échapper au modèle.
- Le modèle lit le texte, l'expéditeur et les liens ; il ne voit ni les en-têtes SPF/DKIM ni le contenu des pièces jointes.
