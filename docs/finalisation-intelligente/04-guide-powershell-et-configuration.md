# Guide PowerShell (Windows) et configuration

Toutes les commandes sont pour **PowerShell 5.1 ou 7+**, lancées depuis la racine du dépôt. **Aucune** de ces commandes ne supprime de volume Docker, de modèle téléchargé ni de donnée PostgreSQL (jamais `docker compose down -v`).

## 1. Récupérer la branche

```powershell
cd C:\chemin\vers\ai_pfs
git status                      # doit être propre ; sinon : git stash push -m "avant finalisation"
git fetch https://github.com/lakbita-khadija/ai_pfs.git feat/agentshield-final-intelligent-workspace
git switch -c feat/agentshield-final-intelligent-workspace FETCH_HEAD
```

### Variante : appliquer le patch cumulatif sur `main` à jour (base b2caa5f)

```powershell
git switch main
git pull
git log -1 --format=%H          # attendu : b2caa5f… ou un descendant
git switch -c finalisation-intelligente
git apply --check .\AgentShield_finalisation_intelligente.patch   # aucune sortie = applicable
git am .\AgentShield_finalisation_intelligente.patch              # conserve les commits et leurs messages
# ou, sans historique : git apply .\AgentShield_finalisation_intelligente.patch
```

Si `git apply --check` signale un conflit (votre `main` contient d'autres travaux), utilisez `git am -3` et résolvez les conflits **sans écraser** le travail de vos collègues.

## 2. Configuration (`.env`)

Copiez les nouvelles variables de `.env.example` dans votre `.env` (les valeurs par défaut conviennent) :

| Variable | Défaut | Rôle |
|---|---|---|
| `MAIL_WATCH_ENABLED` | `true` | Surveillance Gmail/Agenda périodique (notifications) |
| `MAIL_WATCH_TICK` | `PT2M` | Intervalle entre deux analyses (format ISO-8601) |
| `MAIL_WATCH_LOOKBACK_HOURS` | `24` | Fenêtre des e-mails examinés |
| `MAIL_WATCH_UPCOMING_MINUTES` | `60` | Réunions annoncées dans cette fenêtre |
| `MAIL_WATCH_MAIL_ROLES` | `ADMIN` | Rôles notifiés des e-mails reçus |
| `MAIL_WATCH_SECURITY_ROLES` | `ADMIN,ANALYST` | Rôles notifiés du phishing et des injections |
| `VITE_NOTIFICATIONS_POLL_MS` | `30000` | Frontend : rafraîchissement du compteur (minimum 10 000) |
| `DRIVE_SEMANTIC_PROVIDER` / `DRIVE_SEMANTIC_MODEL` / `DRIVE_SEMANTIC_URL` | vides (repris de `COHERENCE_EMBEDDING_*`) | Recherche sémantique Drive. En mode `ollama`, le modèle d'embeddings déjà configuré (`OLLAMA_EMBEDDING_MODEL`, par défaut `qwen3-embedding:0.6b`) est réutilisé automatiquement. Sans modèle : classement lexical, annoncé comme tel |
| `AGENT_WORK_HOURS` | `09:00-18:00` | Heures ouvrées pour proposer des créneaux libres (existant) |
| `AGENT_SEND_ALLOWLIST` | vide | Adresses ou domaines autorisés en envoi réel ; vide = tous, toujours après approbation (existant) |
| `AGENT_DRIVE_PROVIDER` / `AGENT_DRIVE_FOLDER_ID` | `gdrive` / — | Les pièces jointes ne sont prises **que** dans ce dossier (existant) |

Les pièces jointes et la surveillance exigent `AGENT_REAL_TOOLS=true` et un compte Google connecté (Paramètres > Intégrations). Le jeton OAuth reste hors de Git.

## 3. Démarrer

```powershell
.\scripts\start-agentshield.ps1 -Mode connected            # construit, démarre, attend les services sains
# Développement (code Python monté, frontend Vite sur http://localhost:5173) :
.\scripts\start-agentshield.ps1 -Mode connected -LocalDev -DevFrontend
```

La migration Flyway **V7** (tables `notifications`, `mail_watch_messages`, `mail_watch_state`) s'applique automatiquement au démarrage du backend. Elle **n'efface aucune donnée**.

```powershell
docker compose logs backend --tail 80 | Select-String "V7|Migrating|Successfully applied"
docker compose ps
```

Arrêter sans perte de données : `.\scripts\start-agentshield.ps1 -Stop` (ou `docker compose stop`).

## 4. Lancer les tests sur le poste

```powershell
# Service IA
cd ai-service
python -m venv .venv ; .\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
python -m pytest -q
python -m pytest -q tests\test_final_intelligent_workspace.py
python -m evaluation.run_regression
cd ..

# Backend (Maven installé ; Docker Desktop démarré pour Testcontainers)
cd backend ; mvn -B verify ; cd ..

# Frontend
cd frontend ; npm ci ; npm run lint ; npm test ; npm run build ; cd ..

# Contrôles du dépôt
python scripts\check_openapi.py
python scripts\check_frontend_security.py
python scripts\check_compose.py
python scripts\scan_secrets.py
```

## 5. Dépannage

| Symptôme | Cause probable | Action |
|---|---|---|
| Cloche toujours à 0 | `AGENT_REAL_TOOLS≠true`, Google non connecté ou `MAIL_WATCH_ENABLED=false` | Vérifier `.env`, puis Paramètres > Intégrations. Un ADMIN peut cliquer sur « Vérifier maintenant » (icône d'actualisation du panneau) : le message affiché indique la cause |
| Notification « Connexion Google » | Jeton expiré ou révoqué | Reconnecter le compte Google |
| « Pièce jointe non ajoutée : Google Drive n'est pas configuré » | `AGENT_DRIVE_PROVIDER=off` | Mettre `gdrive` et définir `AGENT_DRIVE_FOLDER_ID` |
| « Plusieurs fichiers correspondent » | Ambiguïté volontairement signalée | Choisir le fichier dans la liste |
| Réunion refusée « créneau occupé » | Conflit réel dans l'agenda | Choisir un créneau proposé |
| Envoi « Bloqué par la sécurité » vers une adresse | Hors `AGENT_SEND_ALLOWLIST` | Ajouter l'adresse ou le domaine à l'allowlist, si c'est légitime |
