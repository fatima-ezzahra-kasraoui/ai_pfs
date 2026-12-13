package ma.agentshield.approvals;

import java.util.List;

/** Page de demandes (contrat : ApprovalPage). */
public record ApprovalPageView(List<ApprovalView> items, int page, int size, long total) {
}
