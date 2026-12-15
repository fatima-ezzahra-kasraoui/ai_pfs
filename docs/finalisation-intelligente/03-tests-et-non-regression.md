# Tests et rapport de non-régression

Environnement d'exécution : conteneur Linux de la session. Python 3.13 (venv `requirements.txt`), Java 21 + Maven hors ligne, Node (npm ci), Docker (Testcontainers PostgreSQL). Exécution du 15 décembre 2026.

## 1. Statut de chaque type de test

| Catégorie | Signification |
|---|---|
| **Exécuté** | Lancé dans cette session ; le résultat ci-dessous est le résultat réel. |
| **Simulé** | Exécuté, mais avec des doublures pour Google (Gmail, Drive, Agenda) ou pour le service IA (`StubAiService` côté backend). Aucun résultat d'API simulé n'est utilisé en mode réel. |
| **Non exécuté** | Rien n'a été lancé. |
| **Environnement local requis** | Nécessite un compte Google OAuth, Ollama/Qwen ou les modèles V4 (torch/peft), absents de la session. |

## 2. Résultats

| Suite | Commande | Résultat | Statut |
|---|---|---|---|
| Service IA (complète) | `python -m pytest` | **1 589 tests, 0 échec, 0 erreur, 65 ignorés** | Exécuté (Google simulé) |
| dont nouveaux tests | `tests/test_final_intelligent_workspace.py` (37), `tests/test_final_complete.py` (14) | 51 / 51 | Exécuté (Google simulé) |
| Lint Python | `ruff check .` | Aucun problème | Exécuté |
| Évaluation de non-régression des Guards | `python -m evaluation.run_regression` | **394/400 bien classés ; corrigés 0 ; nouveaux 0 ; régressions 0** | Exécuté |
| Backend (complète) | `mvn -B verify` | **235 tests, 0 échec, 0 erreur, 2 ignorés** — BUILD SUCCESS | Exécuté (PostgreSQL réel via Testcontainers, service IA simulé) |
| dont nouveaux / modifiés | `NotificationApiTest` (7), `WorkspaceDraftSendApiTest` (+2), `ProactiveApiTest` (2), `FlywayMigrationTest` (7 migrations) | Verts | Exécuté |
| Frontend lint | `npm run lint` | Aucun problème | Exécuté |
| Frontend tests | `npm test` | **240 tests, 25 fichiers, tous verts** (base : 221) | Exécuté |
| dont nouveaux | `NotificationCenter.test.tsx` (5), `Markdown.test.tsx` (+4), `DraftAttachments.test.tsx` (6), `ApprovalCard.meeting.test.tsx` (2), `ProactiveSuggestions.test.tsx` (2) | Verts | Exécuté |
| Frontend build | `npm run build` | OK | Exécuté |
| Contrat OpenAPI public | `python scripts/check_openapi.py` | 43 chemins, 45 opérations, rôles explicites | Exécuté |
| Contrat OpenAPI interne | `python scripts/validate_openapi.py` | Valide | Exécuté |
| Sécurité frontend | `python scripts/check_frontend_security.py` | Aucun HTML non échappé, aucune évaluation dynamique | Exécuté |
| Docker Compose | `python scripts/check_compose.py` | Conforme | Exécuté |
| Secrets | `python scripts/scan_secrets.py` | Aucun secret détecté | Exécuté |
| Données temporaires | `python scripts/check_no_temp_data.py` | OK | Exécuté |
| Dépendances Python | `pip check` | Aucune dépendance cassée | Exécuté |
| Test E2E avec le vrai service IA | `RealAiServiceE2ETest` | Ignoré (désactivé par défaut dans la base) | Non exécuté |
| Gmail / Drive / Agenda réels | Campagne manuelle (document 05) | — | Environnement local requis |
| Qwen 2.5 7B via Ollama | Campagne manuelle | — | Environnement local requis |
| Phishing V4 complet (ModernBERT + LoRA) | `docs/phishing-v4.md` | V1 dégradé dans la session (torch/peft absents), comportement prévu | Environnement local requis |

## 3. Couverture des nouveaux tests (service IA)

- Classification fonctionnelle : newsletter, publicité, notification automatique, demande de réunion, urgence.
- Réponses automatiques : aucun brouillon pour les catégories sans réponse.
- Surveillance :
  - jamais le corps de l'e-mail ;
  - fonctionne avec un LLM simulé ;
  - exclusion des messages déjà vus ;
  - phishing (via le détecteur existant) et injection détectés ;
  - erreur d'authentification Google ;
  - réunions à venir et conflits ;
  - endpoint protégé (401) puis indisponible sans outils réels.
- Agenda :
  - créneau libre ou en conflit ;
  - alternatives dans les heures ouvrées ;
  - refus d'une date passée, d'un agenda indisponible ou d'un horaire sans fuseau ;
  - **conflit apparu après l'approbation : rien n'est créé** ;
  - création de réunion dans le chat (libre → demande avec disponibilité ; conflit ou indisponible → aucune demande).
- Allowlist : blocage avec un LLM simulé ; libellé distinct.
- Recherche sémantique Drive : classement par le contenu (et non le nom), embeddings + cache de vecteurs, repli lexical explicite si le modèle échoue, passage contenant un secret jamais renvoyé, volume borné, panne Drive signalée (jamais « aucun résultat »), **passage piégé isolé par Guard B dans le chat**, pièce jointe trouvée par le contenu proposée sans choix automatique.
- Gmail : lu / non lu, retrait d'un libellé (libellé système ou inexistant refusé), fil complet, réponse à tous (copie calculée par le serveur, copie du LLM remplacée, copie hors destinataires d'origine refusée, allowlist appliquée à chaque adresse, aucun envoi avant approbation).
- Assistant proactif : suggestions = demandes à relire, jamais d'action sur un e-mail signalé, jamais le texte d'un tiers dans la demande, priorités factuelles ; endpoint protégé.
- Pièces jointes :
  - compréhension de la demande et de la négation (« sans pièce jointe ») ;
  - sélection et candidats ;
  - SHA-256 ;
  - export natif ;
  - refus d'un secret, d'une injection ou d'un fichier illisible ;
  - **envoi après approbation puis fichier modifié : aucun envoi** ;
  - paramètres historiques inchangés ;
  - champ `attachments` proposé par le LLM ignoré ;
  - chat « avec mon CV » qui joint le vrai fichier.

## 4. Rapport de non-régression

- **Aucune suite existante n'a régressé.** Service IA : 1 538 tests existants, tous verts (le test qui vérifie que le LLM ne voit que `email_id`, `to`, `body` pour `reply_email` est inchangé : la réponse à tous est un outil distinct). Frontend : les 221 tests existants restent verts. Backend : suite complète verte.
- Un seul test existant a été **adapté** : `FlywayMigrationTest` attend désormais 7 migrations au lieu de 6 (ajout de V7).
- `PermissionMatrixTest` (non modifié) échouait au premier essai : un utilisateur authentifié mais absent de la table `users` recevait un 403 sur `/api/notifications`. Le service a été corrigé : un tel utilisateur reçoit une liste vide.
- Évaluation des Guards : 0 régression sur 400 cas ; seuils, modèles et jeux de test inchangés.
- Fichiers **non modifiés** : `ai-service/pretrained/**`, `requirements*.txt`, `frontend/package.json`, `backend/pom.xml`, Guard D et la politique DLP (`app/guards/dlp/**`), le détecteur de phishing. Seule exception dans `app/guards` : 5 descriptions d'actions ajoutées à `coherence.py` pour les nouveaux outils (aucun seuil ni modèle).
- Compatibilité des approbations : sans pièce jointe, les paramètres de `send_email` et `create_draft` sont strictement identiques à ceux de la base (même hachage de paramètres).
