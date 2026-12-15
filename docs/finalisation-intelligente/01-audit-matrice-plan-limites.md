# AgentShield AI : finalisation « Workspace intelligent »
## Audit, matrice d'audit, plan et limites

Base auditée : `fatima-ezzahra-kasraoui/ai_pfs`, `main` au commit **b2caa5f** (fusion de la PR 64 « guards-model-optimization »).
Branche de travail : `feat/agentshield-final-intelligent-workspace` sur le fork `lakbita-khadija/ai_pfs`.

### 1. Constats de l'audit (avant modification)

| # | Domaine | Constat | Gravité | Cause racine |
|---|---|---|---|---|
| A1 | Allowlist d'envoi | Une carte affichait « Destinataire non autorisé » mais une approbation était quand même créée. | Haute | Deux mécanismes distincts portaient le même libellé : `AGENT_SEND_ALLOWLIST` (blocage strict) et `known_recipients` de Guard C (CONFIRM `C_UNKNOWN_RECIPIENT`). De plus, le contrôle d'allowlist de `prepare()` n'était appliqué que si le LLM était réel : avec le LLM simulé, il était sauté. |
| A2 | Agenda | La vérification de disponibilité reposait sur le prompt ; aucune revérification entre l'approbation et la création. | Haute | Le contrôle n'était pas une étape du workflow LangGraph. |
| A3 | Réponses automatiques | Des brouillons pouvaient être préparés pour des newsletters, publicités et notifications automatiques. | Moyenne | Aucune classification fonctionnelle distincte du verdict de sécurité. |
| A4 | Notifications | Aucun centre de notifications : ni cloche, ni historique, ni persistance. Pas de surveillance Gmail/Agenda hors réponses automatiques. | Haute (P0) | Fonctionnalité absente. |
| A5 | Pièces jointes | `send_email` et `create_draft` n'acceptaient pas de fichier : l'agent ne pouvait proposer qu'un lien ou un texte. PPTX non pris en charge. Documents Google natifs non exportables en fichier. | Haute (P0) | Fonctionnalité absente. |
| A6 | Rendu Markdown | Un tableau GFM placé dans un bloc ```markdown s'affichait comme du code brut. | Moyenne | Toute clôture était rendue en `<pre>`. |
| A7 | Cartes d'approbation | Les paramètres complexes apparaissaient en JSON brut ; la disponibilité Agenda n'était pas visible. | Basse | Rendu générique. |
| A8 | Détecteur de phishing | **Conforme.** Le détecteur V4-E2-HYBRID (TF-IDF+SVM V1 + ModernBERT/LoRA, PR 64) est la dernière implémentation. Il est réutilisé tel quel. | — | — |
| A9 | Guard D V2 / GLiNER | **Conforme.** Aucun changement de modèle, de seuil, de tokenizer ou de `cryptography`. | — | — |

### 2. Matrice d'audit : exigence → état → preuve

Légende : **Fait** = implémenté et testé ; **Partiel** = une partie seulement, détaillée ; **Existant** = déjà présent dans la base, conservé ; **Non commencé**.

| Exigence | État | Ce qui est livré | Preuve (tests) |
|---|---|---|---|
| Audit et matrice | Fait | Ce document | — |
| Centre de notifications (cloche, compteur, panneau, filtres, historique) | Fait | `NotificationCenter.tsx`, `/api/notifications*` | `NotificationCenter.test.tsx` (5), `NotificationApiTest` (7) |
| Persistance PostgreSQL, déduplication, RBAC, isolation par utilisateur | Fait | Migration `V7`, `UNIQUE(recipient_id, dedup_key)`, `@PreAuthorize`, 404 sur la notification d'un autre utilisateur | `NotificationApiTest`, `FlywayMigrationTest`, `PermissionMatrixTest` |
| Navigation depuis une notification | Fait | Approbation `?id=`, conversation `?conversation=`, incident, Gmail/Agenda externes validés | `NotificationCenter.test.tsx` |
| Surveillance Gmail/Agenda indépendante des réponses automatiques | Fait | `WorkspaceWatcher` (IA) + `MailWatchService` (backend, verrou, tick 2 min) | `test_final_intelligent_workspace.py` |
| Gmail : classification fonctionnelle distincte du verdict de sécurité | Fait | `mail_classify.py` (9 catégories) | idem |
| Gmail : réponses automatiques fiables | Fait | Pas de brouillon pour newsletter, publicité, notification automatique | idem |
| Gmail complet (marquer lu/non lu, retirer un libellé, répondre à tous, fil) | **Partiel** | Existant : lister, lire, envoyer, répondre, transférer, libeller, archiver, brouillon, pièces jointes, recherche. Ajouté : pièces jointes réelles à l'envoi et au brouillon. **Non fait** : lu/non lu, retrait de libellé, répondre à tous, lecture d'un fil complet. | — |
| Vraies pièces jointes Drive (SHA-256, Guards, MIME multipart) | Fait | `mail_attachments.py`, `gmail._raw` multipart, empreinte revérifiée à l'envoi | tests IA, `WorkspaceDraftSendApiTest` (2 nouveaux), `DraftAttachments.test.tsx` (6) |
| Ajout / retrait / remplacement, invalidation de l'approbation | Fait | `POST/DELETE …/composition/attachments`, nouvelle version, demande en attente annulée | `WorkspaceDraftSendApiTest` |
| Export des documents Google natifs, PPTX, jamais de simple lien | Fait | Docs → PDF/DOCX, Sheets → XLSX/PDF, Slides → PPTX/PDF, lié à la version Drive ; extraction PPTX | tests IA |
| Drive intelligent | **Partiel** | Sélection par termes, type (« la présentation PowerPoint ») et « le plus récent » ; candidats proposés en cas d'ambiguïté, jamais de choix au hasard. **Non fait** : recherche sémantique dans le contenu. | tests IA |
| Agenda : vérification imposée par le workflow + revérification avant exécution | Fait | `calendar_check.py`, étape dans `graph.py`, revérification dans `_create_calendar_event` ; carte : créneau vérifié | tests IA, `ApprovalCard.meeting.test.tsx` |
| Orchestration multi-outils | **Partiel** | Existant : LangGraph multi-étapes. Ajouté : chaîne Drive → Guards → Gmail pour « rédige un e-mail avec mon CV en pièce jointe » ; chaîne Agenda → approbation → revérification. | tests IA |
| Approbations dans les cartes du Workspace | Fait | Existant + disponibilité Agenda + pièces jointes lisibles (carte et Approval Center) | `ApprovalCard.meeting.test.tsx` |
| Contexte conversationnel | Existant | Conservé (destinataire du dernier e-mail, révisions) | tests existants |
| Réduction des hallucinations | **Partiel** | Pièces jointes, disponibilités et destinataires établis par le serveur, jamais par le LLM. Aucun autre changement de prompt. | tests IA |
| Interface du Workspace | Fait (périmètre ci-dessus) | Cloche, pièces jointes dans le brouillon, cartes | tests frontend |
| Rendu Markdown (tableaux GFM dans les blocs, pas de XSS) | Fait | `presentationFence` ; les vrais blocs de code restent en `<pre>` | `Markdown.test.tsx` (18), `check_frontend_security.py` |
| Cohérence des décisions de sécurité | Fait | Libellé « Destinataire inconnu : vérification humaine » distinct du blocage d'allowlist | tests IA |
| Bug d'allowlist | Fait | Contrôle actif dès `AGENT_REAL_TOOLS=true` (même avec LLM simulé) pour `send_email`, `reply_email`, `create_draft` | tests IA |
| Préserver Guard D V2 / GLiNER | Fait | Aucun fichier de `app/guards` ni de modèle modifié | `git diff --stat b2caa5f..HEAD -- ai-service/app/guards` vide |
| Préserver le détecteur de phishing de la collègue | Fait | Réutilisé via `hooks.check_tool_content("read_email")` ; aucun second détecteur ; seuils inchangés | idem |
| P1 : assistant proactif | **Partiel** | Notifications proactives : réunion imminente, conflit d'agenda, e-mail important, phishing. **Non fait** : suggestions d'actions (résumé du matin, relances). | — |

### 3. Plan suivi (ordre des commits)

1. Fiabilité et sécurité : allowlist, Agenda imposé par le workflow, classification, surveillance (service IA).
2. Notifications : backend (V7, RBAC, déduplication, planificateur).
3. Notifications : frontend (cloche, panneau, navigation).
4. Rendu Markdown.
5. Documents : vraies pièces jointes Drive (IA, backend, frontend).
6. Approbations : disponibilité Agenda et pièces jointes lisibles.
7. Configuration, documentation, tests.

### 4. Limites restantes (honnêtes)

- **Google réel non testé dans cette session** : aucune connexion OAuth n'était disponible. Tous les appels Google sont testés avec des doublures (Drive, Gmail, Agenda factices) ; la campagne manuelle (document 05) doit être exécutée sur le poste local.
- **Modèle phishing V4** : dans l'environnement de test (sans torch/peft), V4 retombe sur V1 en mode dégradé, comme prévu par sa conception. Les résultats V4 publiés dans `docs/phishing-v4.md` ne sont pas remesurés ici.
- **Polling, pas de SSE** : le compteur est relu toutes les 30 s (onglet visible uniquement).
- **Surveillance mono-compte** : la boîte surveillée est celle de l'agent (compte Google unique de l'instance). Les notifications « e-mail reçu » vont aux rôles `MAIL_WATCH_MAIL_ROLES` (ADMIN par défaut).
- **Événements de sécurité de la surveillance** : notifiés mais pas insérés dans la table `events`, pour éviter un double comptage avec les analyses du chat.
- **Disponibilité des invités** non vérifiée (API free/busy non utilisée) ; c'est affiché sur la carte.
- **Modification d'un e-mail avec pièce jointe pendant l'approbation** (fonction « réviser » de l'approbateur) : refusée par sécurité (`ResumeConflict`) ; il faut modifier le brouillon, ce qui crée une nouvelle demande.
- **Patch `AgentShield_phase2_cumulatif.patch`** : introuvable dans le dépôt et dans les fichiers du projet ; il n'a pas pu être pris en compte.
- **PR vers le dépôt d'origine** : cette session n'a accès qu'au fork ; la PR est ouverte dans le fork (voir le README de ce dossier).
