-- Reponses automatiques intelligentes aux e-mails (premiere version : jamais d'envoi sans approbation humaine).
-- La decision humaine reste celle de la table `approvals` (source unique de verite) : ces tables ne portent que la configuration
-- et la trace des messages Gmail deja traites (anti double traitement, anti boucle par fil).

-- 1. Configuration de l'instance (une seule ligne : le compte Google de l'agent est unique pour l'instance).
CREATE TABLE autoreply_settings (
    id               SMALLINT     PRIMARY KEY DEFAULT 1,
    enabled          BOOLEAN      NOT NULL DEFAULT FALSE,
    categories       VARCHAR(200) NOT NULL DEFAULT 'meeting_request,acknowledgement,information_request,document_request,professional',
    interval_minutes INTEGER      NOT NULL DEFAULT 15,
    lookback_days    INTEGER      NOT NULL DEFAULT 2,
    instructions     VARCHAR(1000),                          -- consignes controlees par le Guard A avant enregistrement
    owner_id         UUID         REFERENCES users (id) ON DELETE SET NULL,   -- administrateur qui recoit les cartes dans son Workspace
    conversation_id  UUID         REFERENCES workspace_conversations (id) ON DELETE SET NULL,
    last_scan_at     TIMESTAMPTZ,
    last_scan_status VARCHAR(20),
    last_scan_detail VARCHAR(300),
    updated_by       VARCHAR(100),
    updated_at       TIMESTAMPTZ,
    CONSTRAINT ck_autoreply_singleton CHECK (id = 1),
    CONSTRAINT ck_autoreply_interval CHECK (interval_minutes BETWEEN 5 AND 1440),
    CONSTRAINT ck_autoreply_lookback CHECK (lookback_days BETWEEN 1 AND 7),
    CONSTRAINT ck_autoreply_scan_status CHECK (last_scan_status IS NULL OR last_scan_status IN ('OK', 'UNAVAILABLE', 'FAILED', 'RUNNING'))
);
INSERT INTO autoreply_settings (id) VALUES (1);

-- 2. Messages Gmail deja traites : un message n'est jamais analyse ni propose deux fois (cle primaire), meme apres un redemarrage.
CREATE TABLE autoreply_messages (
    gmail_message_id VARCHAR(64)  PRIMARY KEY,
    thread_id        VARCHAR(64),
    category         VARCHAR(30)  NOT NULL,
    outcome          VARCHAR(12)  NOT NULL,
    reason           VARCHAR(300),
    run_id           UUID         REFERENCES workspace_runs (id) ON DELETE SET NULL,
    approval_id      UUID         REFERENCES approvals (id) ON DELETE SET NULL,
    correlation_id   VARCHAR(128),
    processed_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    CONSTRAINT ck_autoreply_outcome CHECK (outcome IN ('DRAFTED', 'SUSPICIOUS', 'BLOCKED', 'SKIPPED', 'ERROR'))
);
CREATE INDEX idx_autoreply_thread ON autoreply_messages (thread_id, processed_at DESC);
CREATE INDEX idx_autoreply_processed ON autoreply_messages (processed_at DESC);
