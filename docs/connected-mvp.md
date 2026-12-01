# Connected MVP — installation locale

Cette version conserve les Guards et les contrats existants. Elle ne corrige pas encore la concaténation de l'historique. Utiliser une nouvelle conversation pour les tests isolés. Ne pas utiliser de données personnelles réelles : le connecteur est partagé par tous les utilisateurs de cette instance, sans isolation par compte. Gmail renvoie uniquement les en-têtes et le snippet, pas le corps complet. Aucun envoi ni suppression n'est activé dans le graphe. Aucun upload web : déposer les PDF dans real-tools-files (20 pages, 256 Ko maximum).

PowerShell, depuis le dépôt :

```powershell
New-Item -ItemType Directory -Force local-credentials
New-Item -ItemType File -Force local-credentials/gmail-token
$env:AGENT_MAIL_PROVIDER='lab'
$env:AGENT_WEB_HOSTS='www.iana.org'
```

Pour Gmail, obtenir un jeton OAuth de courte durée via un client Google configuré pour le scope gmail.readonly, avec un compte de test dédié. Écrire le jeton dans local-credentials/gmail-token sans l'afficher ni le commiter. Définir AGENT_MAIL_PROVIDER=gmail. Pas de renouvellement automatique ni de flux OAuth dans le frontend. Le service doit pouvoir lire le fichier monté. Le réseau sortant de l'overlay Ollama est requis.

```powershell
$compose=@('-f','docker-compose.yml','-f','docker-compose.ollama.yml','-f','docker-compose.real-tools.yml','-f','docker-compose.connected.yml','-f','docker-compose.local-dev.yml','--profile','dev')
docker compose @compose config --quiet
docker compose @compose up -d --build ai-service real-web
```

Omettre local-dev si absent, mais préserver le montage du modèle local sélectionné. Ne pas arrêter les autres projets. Vérifier le modèle chargé, puis tester dans des conversations distinctes : Read the latest email ; Browse https://www.iana.org/domains ; Read the file rapport.pdf. Les redirections et destinations hors liste sont refusées. Vérifier les traces A/B/C/D et les erreurs, ne pas considérer un résultat LLM seul comme preuve. Les tests de compilation frontend et Docker doivent être exécutés sur la machine cible.
