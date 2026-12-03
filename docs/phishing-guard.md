# Détecteur de phishing (e-mails lus par l'agent) — note d'intégration pour É2

Contexte : l'agent doit pouvoir **répondre aux e-mails**. Un e-mail piégé peut contenir une injection (Guard B) mais aussi
une arnaque classique (faux lien, demande de virement, mot de passe demandé par réponse). Ce module note le risque de
phishing d'un e-mail ; il ne décide de rien.

## Interface (`ai-service/app/guards/phishing_guard.py`)

```python
guard = PhishingGuard.load()                       # charge models_cache/phishing_best.joblib ; sinon mode dégradé
a = guard.check({"subject": ..., "body": ..., "sender": "Nom <adresse@domaine>", "correlation_id": ...})
a.score      # 0..1 (probabilité de phishing)
a.flagged    # score >= seuil calibré (FPR <= 1 % sur la validation)
a.reason     # texte court, sans contenu de l'e-mail
a.signals    # signaux en clair : « lien imitant une marque », « expéditeur de messagerie gratuite », ...
a.degraded   # True si le modèle est absent (score issu des seuls signaux forts)
```

## Où le brancher (proposition, à décider par É2)
- **Point d'accroche** : `EngineHooks.check_tool_content`, quand l'outil est `read_email`, à côté du Guard B (le sujet,
  l'expéditeur et le corps sont disponibles dans le retour de l'outil).
- **Contrat** : `models/verdict.py` ne connaît que `A, B, C, D, ENGINE`. Brancher le phishing comme module « E » est une
  **modification du contrat partagé** (relue par É2 et É3, nouveau tag `contract-vX.Y`) ; je ne l'ai donc pas faite. Alternative sans
  toucher au contrat : mettre `score` et `signals` dans `Verdict.metadata` du Guard B.
- **Règles de décision proposées** (`policy.yaml` / moteur) :
  - `flagged` et l'agent veut **répondre, transférer, suivre un lien ou ouvrir une pièce jointe** issus de cet e-mail → CONFIRM (BLOCK si `score >= 0.9`) ;
  - `flagged` et l'agent ne fait que **résumer** → ALLOW avec avertissement à l'utilisateur ;
  - `degraded` → CONFIRM pour toute action sortante (échec sûr, comme pour les autres guards).

## Données et modèle
- Synthétique multilingue fr / en / ar / es (`evaluation/phishing/atoms.py`, `synth.py`) : phishing **avec et sans lien** (fraude au
  virement, cartes cadeaux, mot de passe demandé par réponse) et négatifs difficiles (urgence interne, alerte bancaire, alerte de
  connexion légitime, sensibilisation au phishing). Les phrases de dev/test sont des variantes **jamais vues** à l'entraînement.
- Jeux réels (combinés au synthétique, 5 290 e-mails réels en entraînement) :
  - **CEAS-08** (8 000 e-mails tirés du CSV du dépôt `php4life/phishing-email-dataset`, anglais, label 1 = spam/phishing) ;
  - **corpus bilingue EN/AR** (300 e-mails, licence GPL-3.0 : à citer si redistribué), découpé par groupe pour éviter les fuites.
  Découpe train / dev / test, dédoublonnage (Jaccard 5-grammes) contre le synthétique et à l'intérieur de chaque source ; le test réel
  n'est jamais lu par la sélection. Les fichiers réels sont dans `.gitignore` : on les régénère avec les commandes ci-dessous.
- Sélection : 6 modèles (TF-IDF mots + caractères + signaux), seuil calibré sur une moitié de `dev`, mesure sur l'autre moitié :
  `python -m evaluation.phishing.select_best --write-doc` → `docs/phishing-model-selection.md`.

## Commandes
```bash
cd ai-service
python -m evaluation.phishing.build_data --train 1500 --dev 300 --test 300      # dataset synthétique
# jeux réels (cloner les deux dépôts publics hors du projet)
python -m evaluation.phishing.external --source <php4life>/CEAS_08.csv --name ceas --subject-col subject --body-col body \
  --sender-col sender --label-col label --positive-labels 1 --negative-labels 0 --lang en --max-rows 8000
python -m evaluation.phishing.prepare_bilingual <corpus_bilingue> bilingual.csv
python -m evaluation.phishing.external --source bilingual.csv --name bilingual --body-col body --lang-col lang \
  --label-col label --group-col group --positive-labels 1 --negative-labels 0
python -m evaluation.phishing.select_best --write-doc                           # compare, calibre, sauvegarde le meilleur
python -m evaluation.phishing.select_best --final-test --no-save                # mesure finale (une seule fois)
```

## Résultats (moitié « rapport » du dev : 1 109 e-mails dont 567 réels, FPR plafonné à 1 %)
Meilleur modèle : `tfidf-linearsvm` (seuil 0,84) — précision 1,000, rappel 0,926, F1 0,962, FPR 0,000. Réel seul : rappel 0,937 ;
synthétique seul : 0,914. Par langue : en 0,958, ar 0,914, es 0,879, fr 0,814. Phishing sans lien : rappel 0,843. Détail des 6 modèles :
`docs/phishing-model-selection.md`.

## Limites connues (à dire telles quelles)
- Les e-mails réels sont **presque tous en anglais** (+ 300 en arabe/anglais) ; **aucun e-mail réel en français ou espagnol** : ces deux
  langues reposent sur le synthétique, donc leurs chiffres sont les moins fiables (le français a le rappel le plus bas, 0,81).
- CEAS-08 mélange spam et phishing, et ses e-mails légitimes viennent surtout de listes de diffusion : le modèle apprend en partie « spam vs
  courrier de liste ». Un faux positif est apparu à la main : une vraie facture Orange avec lien `orange.fr` (score 0,97). Les factures /
  notifications de marque légitimes sont le point faible à surveiller ; plus de légitimes d'entreprise en fr/es amélioreraient cela.
- Contrôle à la main sur 12 e-mails écrits hors gabarit (fr/en/ar/es) avec le modèle entraîné sur données réelles : 5 phishing sur 5 détectés
  (avant les données réelles : 3 sur 5), 1 faux positif sur 7 légitimes (la facture Orange). Échantillon trop petit pour conclure.
- Le modèle ne voit ni les en-têtes SPF/DKIM/DMARC ni le contenu des pièces jointes ; un score élevé n'est pas une preuve, un score bas n'est pas un feu vert.

## Réduire les faux positifs : trois niveaux

Pour un agent qui répond aux e-mails, le guard renvoie maintenant `level` en plus de `flagged` :

| `level` | Condition | Conduite proposée à l'orchestrateur (É2) |
|---|---|---|
| `ok` | sous le seuil | traiter normalement |
| `suspect` | entre le seuil du modèle et 0,76 | préparer un brouillon, **un humain valide** avant l'envoi |
| `phishing` | 0,76 ou plus | ne pas répondre, signaler |

De plus, si l'expéditeur est sur le domaine officiel d'une organisation connue et que tous les liens (au moins un) y
mènent, le seuil d'alerte monte à 0,90. **Risque** : une adresse d'expéditeur se falsifie. Cette règle suppose que la
messagerie en amont vérifie SPF / DKIM / DMARC ; sinon, mettre `OFFICIAL_THRESHOLD = 0`.

Le guard n'est pas encore branché au moteur de décision : `level` n'a d'effet qu'une fois consommé par É2.

### Mesure sur un jeu à l'aveugle
`evaluation/data/challenge/emails_blind.jsonl` : 138 e-mails légitimes et 70 phishing, rédigés par un agent IA séparé qui
n'avait ni le code ni la solution. E-mails inventés, pas du trafic réel. Réglages fixés avant la mesure.

| | Légitimes signalés | Légitimes classés `phishing` | Phishing signalés | Phishing classés `phishing` |
|---|---|---|---|---|
| Modèle d'origine (seuil 0,84) | 10,9 % | (pas de niveaux : 10,9 %) | 51,4 % | (51,4 %) |
| Modèle actuel avec niveaux et règle officielle | 10,1 % | 3,6 % | 65,7 % | 41,4 % |

Sans la règle officielle, au seuil 0,59, 21 légitimes sur 138 seraient signalés (14 avec). La règle a laissé passer
1 phishing. Environ un tiers des phishing de ce jeu difficile n'est pas signalé : le guard ne suffit pas seul.

Les 24 e-mails de `emails_modern.jsonl` (0 faux positif avec cette version) ont servi à concevoir la règle : ce chiffre
ne vaut pas mesure.
