# AgentShield — Installation avec modèles préentraînés

## 1. Objectif

Ce mode optionnel permet de démarrer AgentShield avec les
modèles préentraînés du Guard A et du Phishing Guard,
sans relancer leur entraînement.

Le Dockerfile et le Docker Compose standards restent inchangés.

## 2. Prérequis

- Git
- Bash ou Git Bash sous Windows
- Python 3
- Docker Engine ou Docker Desktop
- Docker Compose compatible avec la directive !reset
- Fichier .env configuré selon .env.example
- Deux artefacts préentraînés obtenus par un canal autorisé

Environnement validé : Windows x86-64, Docker Desktop 29.0.1,
Docker Compose 2.40.3 et conteneur Linux Python 3.13.7.

## 3. Récupération du code

Depuis une copie locale du dépôt :

```bash
git switch feature/fati-etudiant1-sprints-1-4
git pull --ff-only
```

Si la branche est intégrée ultérieurement dans la branche
principale, utiliser cette dernière.

## 4. Configuration

Si aucun fichier .env n'existe :

```bash
cp .env.example .env
```

Configurer les identifiants et paramètres nécessaires.
Ne jamais publier le fichier .env.

## 5. Installation des modèles

Placer les deux fichiers autorisés dans :

```text
ai-service/models_cache/
    guard_a_best.joblib
    phishing_best.joblib
```

Les poids ne sont pas inclus dans Git.

Le fichier ai-service/pretrained-manifest.json contient
les empreintes SHA256 attendues.

Ne charger que des artefacts de confiance : le format Joblib
peut exécuter du code lors de la désérialisation.

La redistribution des poids reste soumise à validation.

## 6. Construction de l'image préentraînée

Depuis la racine du dépôt :

```bash
bash scripts/build-pretrained.sh
```

Le script vérifie les empreintes avant la construction.

L'image générée est :

```text
agentshield-ai-pretrained:rc01
```

Une connexion Internet est nécessaire pour la première
construction et l'installation des dépendances.

Aucun entraînement des classifieurs n'est effectué.

## 7. Démarrage

```bash
docker compose -f docker-compose.yml   -f docker-compose.pretrained.yml   up -d --build --wait
```

Le service IA utilise l'image préentraînée locale.
Les autres services peuvent être reconstruits.

## 8. Accès

- Frontend : http://localhost:3000
- Backend : http://localhost:8080
- PostgreSQL : réseau Docker interne
- Service IA : réseau Docker interne

Le port frontend est publié sur les interfaces de l'hôte
par la configuration Compose standard.
Limiter son exposition aux environnements de confiance.

## 9. Vérification

```bash
docker compose -f docker-compose.yml   -f docker-compose.pretrained.yml ps

docker exec agentshield-ai-service-1   python -m pip check

docker exec agentshield-ai-service-1   python -c "import urllib.request; print(urllib.request.urlopen('http://localhost:8000/health').read().decode())"
```

Vérifier que les Guards A, B, D et phishing
ne sont pas en mode dégradé.

## 10. Conflit du port 8080

Si un autre projet utilise le port 8080, créer un fichier
Compose local supplémentaire, non destiné au dépôt :

```yaml
services:
  backend:
    ports: !override
      - "127.0.0.1:8081:8080"
```

Ajouter ce fichier après les deux fichiers Compose
précédents avec une troisième option -f.

Le frontend reste accessible sur le port 3000.
Le backend devient accessible sur le port 8081.

## 11. Arrêt

```bash
docker compose -f docker-compose.yml   -f docker-compose.pretrained.yml stop
```

Ne pas utiliser down -v si les données PostgreSQL
doivent être conservées.

## 12. Limites

- Les modèles expérimentaux ne sont pas activés.
- Les performances ne garantissent pas une détection universelle.
- Le Guard B partage le classifieur du Guard A.
- La non-régression complète du Guard B reste à qualifier.
- Les dépendances ML sont figées. La liste Linux complète
  est enregistrée comme référence, mais pas intégralement
  imposée au build.
- Le parcours avec un agent connecté à des outils réels
  n'est pas couvert par cette validation.
- Les autorisations de redistribution restent à confirmer.
- Cette version est une candidate académique,
  pas une certification de sécurité de production.
