package io.github.aryanmadaan.marshal;

/** A person has to approve first. Make the identical call again afterwards. */
public final class PendingApprovalException extends MarshalException {
    private static final long serialVersionUID = 1L;

    private final String approvalId;
    private final String reason;

    PendingApprovalException(String approvalId, String reason) {
        super("waiting for approval " + approvalId + ": " + reason, null, false);
        this.approvalId = approvalId;
        this.reason = reason;
    }

    public String approvalId() {
        return approvalId;
    }

    public String reason() {
        return reason;
    }
}
