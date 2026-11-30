-- AS-S2-028 : au plus une approbation par evenement (la contrainte est aussi verifiee par ApprovalService).
CREATE UNIQUE INDEX uq_approvals_event ON approvals (event_id) WHERE event_id IS NOT NULL;
