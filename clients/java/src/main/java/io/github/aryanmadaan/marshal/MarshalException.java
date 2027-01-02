package io.github.aryanmadaan.marshal;

/**
 * Marshal stopped the call. One of {@link RefusedException},
 * {@link PendingApprovalException} or {@link UnavailableException}.
 */
public abstract sealed class MarshalException extends RuntimeException
        permits RefusedException, PendingApprovalException, UnavailableException {
    private static final long serialVersionUID = 1L;

    private final boolean toolRan;

    MarshalException(String message, Throwable cause, boolean toolRan) {
        super(toolRan ? "the tool already ran and its result is withheld: " + message : message, cause);
        this.toolRan = toolRan;
    }

    /**
     * True when the tool had already run and only its result is withheld. Do
     * not retry the call: that would run the tool again.
     */
    public boolean toolRan() {
        return toolRan;
    }
}
