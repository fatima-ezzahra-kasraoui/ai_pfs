# Intégration Google Drive — diagnostic, conception, validation

## 1. Causes racines (déduites de l'analyse du code ; non reproduites en exécution Docker)

**Lecture (`read_drive_file` : ALLOW puis `status=error`, aucune requête HTTP).**
1. `ReadDriveParams.file_id` imposait `^[A-Za-z0-9_-]+$`. Un nom (`security_report.pdf`, point) placé par le LLM dans `file_id` passait le Guard C
   (le paramètre est autorisé, sa valeur n'est pas contrôlée) puis échouait en validation Pydantic AVANT tout appel réseau.
2. `execute_drive_tool` convertissait toute exception en `Drive operation failed: <NomDeClasse>` : cause invisible dans les journaux et pour le modèle.
3. Aucune résolution nom -> identifiant côté serveur, et `history.py` interdit volontairement à l'historique d'atteindre le planificateur d'outils :
   à partir du 2e tour, le LLM ne dispose plus d'aucun identifiant valide.
4. Hypothèse écartée par le code : le Guard D n'est pas en cause pour les arguments. `person` n'est pas dans `output.mask_patterns` ; le moteur répond
   `A.args_clean`. Une sanitisation aurait produit une décision SANITIZE (le journal montre ALLOW / `A.tool_ok`).

**Faux positif `[PERSONNE]`.** Le NER (spaCy via Presidio) classe `security_report` comme PERSON. Dans la réponse finale (et le stockage backend `retained()`),
toute catégorie détectée déclenche SANITIZE. Pour les arguments, le JSON sérialisé (clés, accolades) était aussi analysé.

## 2. Corrections
| Zone | Changement |
|---|---|
| `drive_service.py` (nouveau) | validation tolérante, nom dans `file_id` reconnu, résolution par le serveur, ambiguïté = liste de candidats (soumise au Guard B), relecture si indice périmé |
| `drive_connector.py` | `DriveError` à codes stables (`auth_failed`, `file_not_found`, `outside_folder`...), recherche locale (la recherche Drive `contains` est un préfixe de mot), journaux sans donnée privée, GET uniquement |
| `drive_context.py` (nouveau) | références validées par le serveur ; validées seulement si le contenu passe le Guard B ; noms sans identifiants vers le LLM |
| `graph.py`, `hooks.py`, `service.py`, `real_tools.py` | contexte Drive, code d'erreur `err=` dans le journal, libellé de cible pour la cohérence du Guard C |
| `output_guard.py` | exemption limitée à `person` : noms de fichiers validés par le serveur ou de forme technique, snake_case ; arguments analysés valeur par valeur |
| API / contrat | `driveContext` (requête) et `driveRefs` (réponse), optionnels ; `RealToolName`, `simulated` booléen |
| Backend | `V4__workspace_drive_refs.sql`, `WorkspaceController` (stocke et rejoue ≤ 20 références validées) |
| `policy.yaml` | `file_name` autorisé ; commentaires UTF-8 restaurés |

## 3. Garanties de sécurité conservées
Guards A/B/C/D et moteur inchangés dans leur rôle ; écriture et suppression réelles refusées dès l'entrée du graphe ; connecteur en GET seul, dossier
`AGENT_DRIVE_FOLDER_ID` revérifié à chaque lecture ; compte Workspace restreint par `AGENT_CONNECTED_RESTRICTED` / `AGENT_CONNECTED_ALLOWED_USER` ;
outils réels uniquement si `AGENT_REAL_TOOLS=true`, sans `scenarioId`, fixture ni objectif (les simulations du backend envoient toujours un `scenarioId`).

## 4. Limites connues
* Exemption DLP : un nom de personne écrit en minuscules snake_case (`jean_dupont`) ou dans un fichier de forme technique non « Prénom_Nom » n'est pas masqué ;
  `Rapport_Final.pdf` n'est exempté que s'il est validé par Drive. Clés, jetons, canary, IBAN, cartes, e-mails, téléphones ne sont jamais exemptés.
* Les noms de fichiers du contexte Drive sont stockés tels quels en base (`drive_refs`) : ne pas déposer de fichiers au nom personnel dans le dossier de test.
* Seuls les enfants directs du dossier autorisé sont lisibles (pas de sous-dossiers). Le connecteur reste mono-locataire.
* Jeton OAuth court : `auth_failed` signifie jeton expiré, relancer `prepare_drive_token.py`.
