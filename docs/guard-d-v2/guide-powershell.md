# Guide PowerShell : récupérer la branche, reconstruire seulement ce qui a changé, tester

Branche : `feat/guard-d-v2-agent-reliability`. **Ne pas fusionner** avant ta validation réelle.
Interdits : `docker compose down -v`, suppression de volumes, `git reset --hard`, `git clean -fd`.

## 1. Récupérer la branche (sans toucher à tes modifications locales)

```powershell
cd C:\Users\a\ai_pfs-final
git status                                   # doit être propre ; sinon, sauvegarde d'abord (guide-version-finale.md §2)
git fetch origin feat/guard-d-v2-agent-reliability
git switch -c guard-d-v2 --track origin/feat/guard-d-v2-agent-reliability
git log --oneline -8
```

## 2. Variables (.env)

Ajoute, si elles n'y sont pas (valeurs par défaut déjà appliquées par `docker-compose.yml`) :

```
DLP_GUARD_D_VERSION=v2
DLP_PERSON_THRESHOLD=0.45
INSTALL_GLINER=false
```

Ne pas baisser `DLP_PERSON_THRESHOLD` pour améliorer les chiffres. `GOOGLE_LAB_TOKEN_FALLBACK` reste désactivée.

## 3. Reconstruire uniquement les services modifiés (volumes conservés)

Les trois services ont changé (ai-service, backend, frontend). Avec tes fichiers Compose du mode connecté :

```powershell
$f = @("-f","docker-compose.yml","-f","docker-compose.ollama.yml","-f","docker-compose.real-tools.yml","-f","docker-compose.connected.yml")
docker compose -p agentshield @f build ai-service backend
docker compose -p agentshield @f up -d --no-deps ai-service backend
# Frontend de développement (-DevFrontend) : le code est monté, un redémarrage suffit
docker compose -p agentshield @f --profile dev restart frontend-dev
# Ou frontend de production (port 3000) :
# docker compose -p agentshield @f build frontend ; docker compose -p agentshield @f up -d --no-deps frontend
docker compose -p agentshield ps
docker compose -p agentshield logs ai-service --tail 60
```

PostgreSQL, Ollama et les volumes ne sont pas reconstruits.

## 4. Tests automatiques (facultatif, en local)

```powershell
# Le dossier tests/ n'est pas copié dans l'image : pytest tourne dans la CI de la PR. Benchmark dans le conteneur :
docker compose -p agentshield exec ai-service python -m evaluation.guard_d_v2.run --systems E1,E2,E3 --split test
```

Mesurer E4 à E7 en local (téléchargements Hugging Face, plusieurs centaines de Mo, dans le volume `hf_cache`) :

```powershell
docker compose -p agentshield @f build --build-arg INSTALL_GLINER=true ai-service
docker compose -p agentshield @f up -d --no-deps ai-service
docker compose -p agentshield exec ai-service python -m evaluation.guard_d_v2.run --systems E4,E5,E6,E7 --split test --save --tag local
```

Si E6 (`gliner2`) ou E7 (Piiranha) ne se chargent pas, le script l'écrit (« NON MESURÉ ») sans inventer de chiffre.

## 5. Tests manuels

1. Workspace : « Veuillez rédiger un message pour l'équipe sur l'alerte Wazuh. » → aucun `[PERSONNE]`.
2. « Envoie le compte rendu à Ahmed Benali. » → le nom est masqué dans la réponse.
3. Joindre un PDF (trombone), puis : « Prends le document PDF que je viens de joindre dans le Workspace et importe-le
   dans mon Google Drive, dans le dossier AgentShield-Test. Ne résume pas son contenu et ne crée pas un nouveau
   document texte. » → carte « Importer un document » (nom, format, taille, dossier, risque, justification).
4. Se connecter en `approver`, cliquer « Approuver l'importation » → lien « Ouvrir dans Google Drive » ; vérifier
   dans Drive que le fichier est **le PDF** (même taille), pas un TXT ni un résumé.
5. Recommencer avec un fichier contenant un faux mot de passe (`mot de passe : Test-Faux-123!`) → importation bloquée.
6. Demander le dossier « Finance » → refus, dossier autorisé rappelé.

## 6. Retour arrière

Guard D seul : `DLP_GUARD_D_VERSION=v1` dans `.env`, puis
`docker compose -p agentshield @f up -d --no-deps ai-service` (pas de reconstruction).
Tout : `git switch -` vers ta branche précédente, puis reconstruire les mêmes trois services.
