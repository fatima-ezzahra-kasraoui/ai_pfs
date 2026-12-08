-- Contexte Google Drive structure par conversation : references (fileId, name, mimeType) VALIDEES par le service IA
-- (reponses de l'API Drive dans le dossier autorise). JSON texte, borne a 20 elements par le backend. Jamais expose au frontend.
ALTER TABLE workspace_conversations ADD COLUMN drive_refs TEXT;
