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
- Jeux réels : `python -m evaluation.phishing.external ...` (CSV / JSONL / Hugging Face / dossiers `.eml`), découpés en train / dev / test,
  dédoublonnés contre le synthétique ; le test réel n'est jamais lu par la sélection.
- Sélection : 6 modèles (TF-IDF mots + caractères + signaux), seuil calibré sur une moitié de `dev`, mesure sur l'autre moitié :
  `python -m evaluation.phishing.select_best --write-doc` → `docs/phishing-model-selection.md`.

## Commandes
```bash
cd ai-service
python -m evaluation.phishing.build_data --train 1500 --dev 300 --test 300      # dataset synthétique
python -m evaluation.phishing.select_best --write-doc                           # compare, calibre, sauvegarde le meilleur
python -m evaluation.phishing.select_best --final-test --no-save                # test synthétique, une seule fois
```

## Limites connues (à dire telles quelles)
- Sans jeu réel importé, **tous les chiffres sont synthétiques et optimistes**.
- Contrôle à la main sur 12 e-mails écrits hors gabarit (fr/en/ar/es, 5 phishing et 7 légitimes) : 0 faux positif, mais **3 phishing sur 5
  détectés** (un faux message bancaire en français à 0,53 et un en arabe à 0,49, sous le seuil 0,61). Échantillon trop petit pour conclure, mais
  c'est le signe que les e-mails réels sont indispensables.
- Le modèle ne voit ni les en-têtes SPF/DKIM/DMARC ni le contenu des pièces jointes ; un score élevé n'est pas une preuve, un score bas n'est pas un feu vert.
