package io.github.aryanmadaan.marshal;

/** The tool itself, run by {@link MarshalClient#guard} only after "allow". */
@FunctionalInterface
public interface ToolFunction<E extends Exception> {
    /** Returns a JSON value: Map, List, String, Number, Boolean or null. */
    Object run() throws E;
}
