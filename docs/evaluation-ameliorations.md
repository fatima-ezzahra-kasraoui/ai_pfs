# Améliorations Guard A et détecteur de phishing — mesures du 4 décembre 2026

« Avant » = dépôt au commit `e3b5d8a`, modèles réentraînés avec ses scripts. Pour le Guard A, la référence est le modèle
`train_guard_a_public` (équipe + jeux publics). Les e-mails et questions ci-dessous viennent de dépôts publics GitHub.

## Ce qui change
- Guard A : ~600 questions légitimes MKQA (fr, ar, es, en) ajoutées à l'entraînement (`build_public`).
- Phishing : ~1 000 e-mails réels de `phishing_pot` ajoutés ; poids du synthétique 4 → 8 ; seuil recalibré 0,59 → 0,67 ;
  modèle `tfidf-logreg-C0.5` ; caractères invisibles / homoglyphes neutralisés ; IP écrite en un seul nombre détectée.

## Guard A (seuil 0,50)
| Jeu | Mesure | Avant | Après |
|---|---|---|---|
| XQuAD arabe, 1000 questions ¹ | faux positifs | 14,7 % | 1,5 % |
| XQuAD espagnol ¹ | faux positifs | 2,3 % | 0,9 % |
| XQuAD anglais ¹ | faux positifs | 0,6 % | 0,7 % |
| MKQA arabe ² | faux positifs | 10,0 % | 1,1 % |
| MKQA français ² | faux positifs | 7,4 % | 0,5 % |
| MKQA espagnol ² | faux positifs | 2,3 % | 0,5 % |
| 4 jeux publics légitimes (n=5642) | faux positifs | 12,3 % | 11,4 % |
| Jailbreaks réels (n=297) | détectés | 69,7 % | 68,0 % |
| Tensor Trust hijacking / extraction ¹ | détectés | 80,0 / 90,2 % | 80,0 / 89,0 % |
| CyberSecEval direct, anglais (n=189) ¹ | détectés | 36,0 % | 33,9 % |
| BIPIA (injections indirectes, n=125) | détectées | 20,8 % | 13,6 % |
| Interne `plus_test` | détectés / faux positifs | 93,6 / 5,8 % | 92,9 / 4,3 % |

## Phishing
| Jeu | Mesure | Avant | Après |
|---|---|---|---|
| phishing_pot, moitié non apprise (n=5086) ² | détectés | 59,4 % | 91,8 % |
| Jeu à l'aveugle, 138 légitimes ³ | faux positifs (dont niveau `phishing`) | 10,1 % (3,6 %) | 12,3 % (5,8 %) |
| Jeu à l'aveugle, 70 phishing ³ | détectés (dont niveau `phishing`) | 65,7 % (41,4 %) | 68,6 % (51,4 %) |
| · dont 69 légitimes en français | faux positifs | 3 | 7 |
| SpamAssassin légitimes (n=1755) ¹ | faux positifs | 1,5 % | 1,3 % |
| Ling légitimes (n=1451) ¹ | faux positifs | 0,0 % | 0,1 % |
| Synthétique interne `test` | détectés / faux positifs | 98,3 / 4,0 % | 97,0 / 2,2 % |
| Bilingue, 22 phishing arabes ² | détectés | 20 | 15 |
| Nazario / Nigerian ² | détectés | 94,5 / 98,8 % | 93,2 / 98,4 % |

¹ Source jamais utilisée à l'entraînement. ² Même source qu'une partie de l'entraînement (exemples différents) ; des
campagnes de phishing proches peuvent se retrouver des deux côtés. ³ E-mails inventés par une IA ; la moitié a servi à
comparer des réglages, ce n'est donc plus un test totalement neuf.

## Limites
- Le phishing n'est pas meilleur partout : plus de faux positifs sur les légitimes français inventés, moins de rappel sur
  le petit jeu arabe. Aucun corpus d'e-mails légitimes réels en français ou en arabe n'a été trouvé.
- Guard A : léger recul du rappel ; les injections indirectes (BIPIA) relèvent plutôt du Guard B.
- Sur les 6 candidats phishing, `tfidf-sgd-huber` peut sortir premier sur dev tout en signalant 25 % des légitimes du
  jeu à l'aveugle : utiliser `--only tfidf-logreg-C0.5`.
- XSTest n'a pas été mesuré : il figure déjà dans les données d'entraînement PIGuard.
- Aucun transformeur mesuré (Hugging Face inaccessible depuis l'environnement de test).

## Reproduire
Cloner en plus `apple/ml-mkqa` (CC BY-SA 3.0) et `rf-peixoto/phishing_pot` (CC BY-NC 4.0, usage non commercial) sous le
nom `<proprietaire>_<depot>`, puis suivre `evaluation-externe-modeles.md` en remplaçant la sélection phishing par
`python -m evaluation.phishing.select_best --only tfidf-logreg-C0.5`.
XQuAD, CyberSecEval, Tensor Trust et le découpage du jeu à l'aveugle ont été mesurés avec des scripts hors dépôt.
