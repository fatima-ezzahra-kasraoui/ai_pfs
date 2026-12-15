-- Centre de notifications et surveillance Gmail / Agenda (independante des reponses automatiques).
-- Aucune notification fictive : chaque ligne vient d'un fait reel (message Gmail, evenement d'agenda, approbation, execution).
-- Isolation : une notification appartient a UN utilisateur (recipient_id) ; l'API ne lit que celles de l'utilisateur connecte.
-- Deduplication : (recipient_id, dedup_key) unique, ex. « mail:<id Gmail>:phishing », « approval:<id>:executed ».

CREATE TABLE notifications (
    id             UUID         PRIMARY KEY DEFAULT gen_random_uuid(),
    recipient_id   UUID         NOT NULL REFERENCES users (id) ON DELETE CASCADE,
    category       VARCHAR(30)  NOT NULL,
    severity       VARCHAR(10)  NOT NULL,
    title          VARCHAR(200) NOT NULL,          -- texte MASQUE (SecretMasker) : jamais un secret en clair
    body           VARCHAR(600),                   -- texte MASQUE ; jamais le corps d'un e-mail
    link_type      VARCHAR(20),
    link_id        VARCHAR(128),
    google_account VARCHAR(254),                   -- compte Google concerne (changement de compte : historique distinct)
    dedup_key      VARCHAR(200) NOT NULL,
    created_at     TIMESTAMPTZ  NOT NULL DEFAULT now(),
    read_at        TIMESTAMPTZ,
    CONSTRAINT uq_notifications_dedup UNIQUE (recipient_id, dedup_key),
    CONSTRAINT ck_notifications_category CHECK (category IN (
        'new_email', 'important_email', 'suspicious_email', 'phishing', 'indirect_injection', 'autoreply_draft',
        'approval_required', 'approval_approved', 'action_executed', 'approval_rejected', 'action_failed',
        'meeting_upcoming', 'calendar_conflict', 'google_connection', 'document_success')),
    CONSTRAINT ck_notifications_severity CHECK (severity IN ('info', 'success', 'warning', 'critical')),
    CONSTRAINT ck_notifications_link CHECK (link_type IS NULL OR link_type IN ('email', 'approval', 'incident', 'conversation', 'calendar', 'settings'))
);
CREATE INDEX idx_notifications_recipient ON notifications (recipient_id, created_at DESC);
CREATE INDEX idx_notifications_unread ON notifications (recipient_id) WHERE read_at IS NULL;

-- Messages deja vus par la surveillance (par compte Google) : jamais deux notifications pour le meme message, meme apres redemarrage.
CREATE TABLE mail_watch_messages (
    google_account    VARCHAR(254) NOT NULL,
    gmail_message_id  VARCHAR(64)  NOT NULL,
    category          VARCHAR(30),
    security_decision VARCHAR(10),
    seen_at           TIMESTAMPTZ  NOT NULL DEFAULT now(),
    PRIMARY KEY (google_account, gmail_message_id)
);
CREATE INDEX idx_mail_watch_seen ON mail_watch_messages (seen_at DESC);

-- Etat du dernier passage (une seule ligne) : prise en charge atomique, une seule surveillance a la fois.
CREATE TABLE mail_watch_state (
    id               SMALLINT     PRIMARY KEY DEFAULT 1,
    last_scan_at     TIMESTAMPTZ,
    last_scan_status VARCHAR(20),
    last_scan_detail VARCHAR(300),
    google_account   VARCHAR(254),
    CONSTRAINT ck_mail_watch_singleton CHECK (id = 1),
    CONSTRAINT ck_mail_watch_status CHECK (last_scan_status IS NULL OR last_scan_status IN ('OK', 'UNAVAILABLE', 'FAILED', 'RUNNING'))
);
INSERT INTO mail_watch_state (id) VALUES (1);
