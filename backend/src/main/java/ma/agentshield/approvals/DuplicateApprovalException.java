package ma.agentshield.approvals;

/** Une approbation existe deja pour cet evenement. */
public class DuplicateApprovalException extends RuntimeException {

    public DuplicateApprovalException(String message) {
        super(message);
    }
}
