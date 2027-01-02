/** Client for the Marshal decision service (`marshal-ai serve`). */
export { Marshal } from "./client.js";
export type { Caller, MarshalOptions, Model, Outcome, Tool, ToolCall, Wrapped } from "./client.js";
export { MarshalDenied, MarshalError, MarshalPending, MarshalResultWithheld, MarshalUnavailable } from "./errors.js";
export { HttpTransport, MAX_REPLY_BYTES } from "./transport.js";
export type { HttpOptions, Reply, Transport } from "./transport.js";
