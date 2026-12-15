# Changelog et API : finalisation « Workspace intelligent »

Base : `b2caa5f`. Branche : `feat/agentshield-final-intelligent-workspace`.

## Changelog

### Sécurité et fiabilité
- **Correction (allowlist)** : `AGENT_SEND_ALLOWLIST` est appliquée dès que `AGENT_REAL_TOOLS=true`, même avec le LLM simulé, pour `send_email`, `reply_email` et `create_draft`. Un destinataire hors allowlist est **bloqué** : aucune approbation n'est créée.
- **Cohérence** : le code `C_UNKNOWN_RECIPIENT` (Guard C, contacts connus) s'intitule désormais « Destinataire inconnu : vérification humaine » et ne se confond plus avec le blocage d'allowlist.
- **Agenda imposé par le workflow** : avant toute demande d'approbation de `create_calendar_event`, le graphe vérifie l'agenda. Un conflit ou un agenda injoignable entraîne un refus expliqué, sans approbation. La disponibilité est **revérifiée** juste avant la création ; si le créneau a été pris entre-temps, rien n'est créé. Les dates passées et les horaires sans fuseau sont refusés. Nouveaux codes : `ENGINE_CALENDAR_CONFLICT`, `ENGINE_CALENDAR_UNVERIFIED`.

### Gmail
- Classification **fonctionnelle** (`mail_classify.py`) distincte du verdict de sécurité : demande de réunion, demande de document, demande d'information, professionnel, urgent, accusé de réception, newsletter, publicité, notification automatique.
- Réponses automatiques : aucun brouillon pour les newsletters, publicités et notifications automatiques (raison `no_reply_<catégorie>`).
- Envoi et brouillon avec **vraies pièces jointes** (MIME multipart).

### Notifications
- Table `notifications` (migration **V7**) : 15 catégories, 4 sévérités, déduplication par utilisateur, suppression en cascade.
- Surveillance Gmail/Agenda **indépendante** des réponses automatiques : nouvel e-mail, e-mail important, phishing, injection indirecte, réunion imminente, conflit d'agenda, état de la connexion Google. Jamais le corps d'un e-mail ; sujets masqués par `SecretMasker`.
- Notifications du cycle d'approbation : à approuver, approuvée, exécutée, refusée, échouée, document importé.
- Frontend : cloche avec compteur, panneau, filtres (Tout, E-mails, Sécurité, Approbations, Agenda, Système), « non lues », historique paginé, marquer lu / non lu / tout lu, navigation vers l'objet.

### Documents et pièces jointes
- Résolution **côté serveur** du fichier demandé (« avec mon CV en pièce jointe ») dans le dossier Drive autorisé. Le fichier réel est téléchargé, son SHA-256 calculé et son contenu analysé. Sont refusés : un secret critique, un contenu suspect selon Guard B, ou un fichier illisible.
- Documents Google natifs exportés en fichier (Docs → PDF/DOCX, Sheets → XLSX/PDF, Slides → PPTX/PDF), liés à la version Drive.
- Empreinte revérifiée à l'envoi : un fichier modifié après approbation n'est **jamais** envoyé.
- Ajout, retrait et remplacement depuis le brouillon : chaque modification crée une nouvelle version et annule la demande d'approbation en attente.
- Prise en charge de PowerPoint (`.pptx`) : extraction des diapositives et des notes, import dans le Workspace.

### Étape finale (branche `feat/agentshield-final-complete`)
- **Recherche sémantique sécurisée dans Drive** (`semantic_search_drive`) : documents du dossier autorisé classés par leur contenu ; embeddings (Ollama ou sentence-transformers, réglages existants ou `DRIVE_SEMANTIC_*`) ou repli TF-IDF annoncé ; passages contrôlés par Guard B ; secrets jamais renvoyés.
- **Gmail** : `read_email_thread`, `mark_email_read`, `remove_email_label`, `reply_all_email` (copie calculée par le serveur).
- **Assistant proactif** : `GET /api/assistant/suggestions`, panneau de suggestions dans le Workspace (rien n'est exécuté).

### Interface
- Tableaux GFM placés dans un bloc ```markdown (ou dans un bloc sans langage ne contenant qu'un tableau) rendus comme de vrais tableaux. Les vrais blocs de code restent du code. Aucun HTML brut.
- Cartes d'approbation : créneau Agenda vérifié (heure, fuseau, invités non vérifiés) et pièces jointes lisibles (nom, format, taille, SHA court) dans le chat et l'Approval Center.

### Configuration
- `docker-compose.yml` et `.env.example` : `MAIL_WATCH_*`. Côté frontend : `VITE_NOTIFICATIONS_POLL_MS`.

### Non modifié (volontairement)
Détecteur de phishing V4-E2-HYBRID et ses seuils, Guard D V2/GLiNER, Qwen 2.5 7B, dépendances (`requirements*.txt`, `package.json`, `pom.xml`), volumes Docker et modèles.

## API

### API publique (backend, session + CSRF) : documentée dans `docs/contract/openapi-public.yaml`

| Méthode | Chemin | Rôles | Description |
|---|---|---|---|
| GET | `/api/notifications?group=&unreadOnly=&before=&limit=` | ADMIN, ANALYST, APPROVER | Notifications de l'appelant (les plus récentes d'abord ; `before` = pagination), compteurs par groupe, état de la surveillance |
| GET | `/api/notifications/unread-count` | idem | `{ "unread": n }` |
| POST | `/api/notifications/{id}/read` · `/{id}/unread` | idem | 404 si la notification n'appartient pas à l'appelant |
| POST | `/api/notifications/read-all?group=` | idem | Tout marquer comme lu (éventuellement un seul groupe) |
| POST | `/api/notifications/watch/scan` | ADMIN | Analyse immédiate Gmail/Agenda (même verrou que le planificateur) |

### API du Workspace (propriétaire de la conversation uniquement)

| Méthode | Chemin | Corps / paramètres | Réponse |
|---|---|---|---|
| POST | `/api/workspace/conversations/{id}/runs/{runId}/composition/attachments` | `{ fileId \| query, replaceFileId?, version? }` | `{status:"resolved", composition, analysis}` ; `{status:"ambiguous", candidates, composition}` (rien n'est modifié) ; 422 si refusé par les contrôles, 409 si introuvable ou indisponible, ou si la version est obsolète ; 400 si l'entrée est invalide |
| DELETE | `/api/workspace/conversations/{id}/runs/{runId}/composition/attachments/{fileId}?version=` | — | `{composition}` (nouvelle version) ; 404 si absent |

Audit : `DRAFT_ATTACHMENT_ADDED`, `DRAFT_ATTACHMENT_REPLACED`, `DRAFT_ATTACHMENT_REMOVED`, `DRAFT_ATTACHMENT_REFUSED`.

| GET | `/api/assistant/suggestions` | ANALYST, APPROVER, ADMIN (contenu réservé à `MAIL_WATCH_MAIL_ROLES`) | Suggestions d'actions de l'assistant proactif (titres masqués ; `prompt` absent pour un e-mail signalé) |

### API interne (service IA, en-tête `X-AI-Service-Key`) : documentée dans `docs/contract/openapi-internal.yaml`

| Méthode | Chemin | Description |
|---|---|---|
| POST | `/internal/watch/scan` | `{exclude?, lookbackHours? (1-168), maxMessages? (1-20), upcomingMinutes? (5-1440), correlationId?}` → métadonnées des messages, classification fonctionnelle, verdict de sécurité, réunions à venir, conflits, état Google. `available=false` si `AGENT_REAL_TOOLS≠true`. |
| POST | `/internal/watch/suggestions` | `{lookbackHours?, upcomingMinutes?}` → suggestions de l'assistant proactif (vide si les outils réels sont désactivés) |
| POST | `/internal/attachments/resolve` | `{fileId}` **ou** `{query}` → `resolved` (référence exacte : `file_id`, `name`, `mime_type`, `size_bytes`, `sha256`, `md5` ou `export_from`+`version`) / `ambiguous` (candidats) / `not_found` / `rejected` / `unavailable` |

### Paramètres d'outils
`send_email` et `create_draft` acceptent `attachments: DriveAttachmentRef[]` (au plus 5). Ce champ est **réservé au serveur** (`SERVER_ONLY_FIELDS`) : une valeur proposée par le LLM est ignorée. Sans pièce jointe, les paramètres historiques (`to`, `subject`, `body`) sont inchangés : les approbations existantes et leur hachage restent compatibles.
