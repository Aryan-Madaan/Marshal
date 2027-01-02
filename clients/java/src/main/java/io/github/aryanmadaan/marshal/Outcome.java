package io.github.aryanmadaan.marshal;

/** What Marshal answered. Only {@link #ALLOW} means go. */
public enum Outcome {
    ALLOW,
    DENY,
    /** Waiting for a person to approve. */
    PENDING
}
