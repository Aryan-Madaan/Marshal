package io.github.aryanmadaan.marshal;

/**
 * No usable answer: Marshal could not be reached, took too long, or answered
 * with something other than a clear decision. Treat it as no.
 */
public final class UnavailableException extends MarshalException {
    private static final long serialVersionUID = 1L;

    UnavailableException(String message, Throwable cause) {
        super(message, cause, false);
    }

    UnavailableException(String message, Throwable cause, boolean toolRan) {
        super(message, cause, toolRan);
    }
}
