package io.github.aryanmadaan.marshal;

/** Marshal said no. */
public final class RefusedException extends MarshalException {
    private static final long serialVersionUID = 1L;

    private final String reason;

    RefusedException(String reason, boolean toolRan) {
        super("refused by Marshal: " + reason, null, toolRan);
        this.reason = reason;
    }

    public String reason() {
        return reason;
    }
}
