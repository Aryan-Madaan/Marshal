import { MarshalDenied, MarshalError, MarshalPending, MarshalResultWithheld, MarshalUnavailable } from "./errors.js";
import { isObject, toJson } from "./json.js";
import { HttpTransport, type HttpOptions, type Transport } from "./transport.js";

/** Who is calling. Fields you leave out are not sent. */
export interface Caller {
  principal: string;
  /** The people or agents this call is made for, nearest first. */
  onBehalfOf?: string[];
  runId?: string;
  /** Aborting it cancels the request. */
  signal?: AbortSignal;
}

export interface ToolCall<A extends object = object> extends Caller {
  tool: string;
  /** Plain JSON data. An approval is tied to exactly these values. */
  arguments: A;
  context?: Record<string, unknown>;
}

export interface Outcome {
  success: boolean;
  latencyMs?: number;
  /** The error's type name, never its message. */
  error?: string;
}

export interface Model {
  model: string;
  fallbacks: string[];
  reason: string;
}

export type MarshalOptions = (HttpOptions | { transport: Transport }) & {
  /** Told when a report after a tool call could not be delivered. */
  onReportError?: (error: unknown, tool: string) => void | Promise<void>;
};

type Wire = Record<string, unknown>;
type AnyFunction = (...args: any[]) => unknown;
/** A function, or an object with `execute` such as a Vercel AI SDK tool. */
export type Tool = AnyFunction | { execute?: AnyFunction };
type Async<F> = F extends (...args: infer P) => infer R ? (...args: P) => Promise<Awaited<R>> : never;
export type Wrapped<T> = {
  [K in keyof T]: T[K] extends AnyFunction
    ? Async<T[K]>
    : T[K] extends { execute?: infer E }
      ? Omit<T[K], "execute"> & { execute: Async<NonNullable<E>> }
      : never;
};

/**
 * Asks `marshal-ai serve` for decisions. It has no rules of its own. Every
 * method resolves only when Marshal said yes (or recorded a report); anything
 * else rejects with a {@link MarshalError}.
 */
export class Marshal {
  readonly #transport: Transport;
  readonly #onReportError: MarshalOptions["onReportError"];

  constructor(options: MarshalOptions) {
    this.#transport = "transport" in options ? options.transport : new HttpTransport(options);
    this.#onReportError = options.onReportError;
  }

  /** Resolves only if the tool may run now. */
  async authorize(call: ToolCall): Promise<{ reason: string }> {
    const reply = await this.#decide("/v1/tools/authorize", toolWire(call), call.signal);
    return { reason: text(reply.reason) };
  }

  /** Resolves to what the agent may see of a tool's result. */
  async checkResult(call: ToolCall & { result: unknown }): Promise<unknown> {
    const wire = { ...toolWire(call), result: call.result === undefined ? null : call.result };
    const reply = await this.#decide("/v1/tools/result", wire, call.signal);
    if (!Object.hasOwn(reply, "result")) throw new MarshalUnavailable("the reply has no result");
    return reply.result;
  }

  async reportTool(call: ToolCall & Outcome): Promise<void> {
    await this.#post("/v1/tools/outcome", { ...toolWire(call), ...outcomeWire(call) }, call.signal, false);
  }

  async resolveModel(call: Caller & { logicalName: string; context?: Record<string, unknown> }): Promise<Model> {
    const wire = { ...callerWire(call), logical_name: call.logicalName, context: call.context };
    const reply = await this.#decide("/v1/models/resolve", wire, call.signal);
    const { model, fallbacks = [] } = reply;
    if (typeof model !== "string" || model === "") throw new MarshalUnavailable("the reply names no model");
    if (!Array.isArray(fallbacks) || !fallbacks.every((f) => typeof f === "string")) {
      throw new MarshalUnavailable("the reply's fallbacks are not a list of names");
    }
    return { model, fallbacks, reason: text(reply.reason) };
  }

  async reportUsage(call: Caller & { model: string; promptTokens: number; completionTokens: number }): Promise<void> {
    const wire = {
      ...callerWire(call),
      model: call.model,
      prompt_tokens: call.promptTokens,
      completion_tokens: call.completionTokens,
    };
    await this.#post("/v1/models/usage", wire, call.signal, false);
  }

  async reportModel(call: Caller & Outcome & { model: string }): Promise<void> {
    const wire = { ...callerWire(call), model: call.model, ...outcomeWire(call) };
    await this.#post("/v1/models/outcome", wire, call.signal, false);
  }

  /**
   * Authorize, run `run` only on "allow", report how it went, and return the
   * result as Marshal cleared it. `run` gets a copy of the arguments exactly as
   * they were approved, so later changes to your object can't slip through.
   * An error thrown by `run` reaches you unchanged.
   */
  async guard<A extends object, T>(
    call: ToolCall<A>,
    run: (args: A, signal?: AbortSignal) => T | Promise<T>,
  ): Promise<T> {
    const { signal } = call;
    const snapshot = toJson(toolWire(call));
    const approved = (): ToolCall<A> => {
      const wire = JSON.parse(snapshot) as Wire;
      return {
        principal: wire.principal as string,
        tool: wire.tool as string,
        arguments: wire.arguments as A,
        onBehalfOf: wire.on_behalf_of as string[] | undefined,
        context: wire.context as Record<string, unknown> | undefined,
        runId: wire.run_id as string | undefined,
      };
    };
    await this.authorize({ ...approved(), signal });
    if (signal?.aborted) throw new MarshalUnavailable("cancelled before the tool ran", { cause: signal.reason });

    const started = performance.now();
    // Reports ignore `signal`: the tool ran, whether or not anyone still waits.
    const report = async (success: boolean, error?: string): Promise<void> => {
      const latencyMs = performance.now() - started;
      try {
        await this.reportTool({ ...approved(), success, latencyMs, error });
      } catch (failure) {
        try {
          await this.#onReportError?.(failure, call.tool);
        } catch {
          // A broken callback must not hide what the tool did.
        }
      }
    };

    let result: T;
    try {
      result = await run(approved().arguments, signal);
    } catch (error) {
      await report(false, typeName(error));
      throw error;
    }
    await report(true);

    try {
      const checked = await this.checkResult({ ...approved(), result, signal });
      // A tool that returns nothing keeps returning nothing.
      return (result === undefined && checked === null ? undefined : checked) as T;
    } catch (error) {
      throw new MarshalResultWithheld(error);
    }
  }

  /**
   * Guards every tool in a name-to-function map, or in a Vercel AI SDK tool set.
   * The key is the tool name; the first argument is what gets approved.
   */
  wrapTools<T extends Record<string, Tool>>(
    caller: Omit<ToolCall, "tool" | "arguments" | "signal">,
    tools: T,
  ): Wrapped<T> {
    const wrap = (name: string, fn: AnyFunction, self: unknown) =>
      (input: object, options?: { abortSignal?: AbortSignal }) =>
        this.guard({ ...caller, tool: name, arguments: input, signal: options?.abortSignal }, (args) =>
          fn.call(self, args, options),
        );
    return Object.fromEntries(
      Object.entries(tools).map(([name, tool]) => {
        if (typeof tool === "function") return [name, wrap(name, tool, undefined)];
        // Passing it through would leave it unguarded.
        if (typeof tool.execute !== "function") throw new TypeError(`tool "${name}" has no execute function`);
        return [name, { ...tool, execute: wrap(name, tool.execute, tool) }];
      }),
    ) as Wrapped<T>;
  }

  /** One request. Only HTTP 200 with a JSON object is an answer. */
  async #post(path: string, wire: Wire, signal: AbortSignal | undefined, retryStale: boolean): Promise<Wire> {
    const body = toJson(wire);
    let reply;
    try {
      reply = await this.#transport.post(path, body, { signal, retryStale });
    } catch (error) {
      const why = signal?.aborted ? "cancelled" : error instanceof Error ? error.message : "request failed";
      throw new MarshalUnavailable(why, { cause: error });
    }
    if (reply.status !== 200) throw new MarshalUnavailable(`HTTP ${reply.status}`, { status: reply.status });
    let parsed: unknown;
    try {
      parsed = JSON.parse(reply.body);
    } catch {
      // The parser's message quotes the reply, so it is not kept.
      throw new MarshalUnavailable("the reply is not JSON");
    }
    if (!isObject(parsed)) throw new MarshalUnavailable("the reply is not a JSON object");
    return parsed;
  }

  /** Returns only for the exact string "allow". */
  async #decide(path: string, wire: Wire, signal: AbortSignal | undefined): Promise<Wire> {
    const reply = await this.#post(path, wire, signal, true);
    const { decision, approval_id: approvalId } = reply;
    if (decision === "allow") return reply;
    if (decision === "deny") throw new MarshalDenied(text(reply.reason));
    if (decision === "pending" && typeof approvalId === "string" && approvalId !== "") {
      throw new MarshalPending(approvalId, text(reply.reason));
    }
    throw new MarshalUnavailable("the reply has no known decision");
  }
}

function callerWire(call: Caller): Wire {
  const onBehalfOf = call.onBehalfOf?.length ? call.onBehalfOf : undefined;
  return { principal: call.principal, on_behalf_of: onBehalfOf, run_id: call.runId };
}

function toolWire(call: ToolCall): Wire {
  if (!isObject(call.arguments)) throw new TypeError("arguments must be an object");
  return { ...callerWire(call), tool: call.tool, arguments: call.arguments, context: call.context };
}

function outcomeWire({ success, latencyMs, error }: Outcome): Wire {
  return { success, latency_ms: latencyMs, error };
}

function text(value: unknown): string {
  return typeof value === "string" ? value : "";
}

/** The type of a thrown value, in the characters the service accepts. */
function typeName(error: unknown): string {
  const name = error instanceof Error ? error.constructor.name || error.name : typeof error;
  return /^[A-Za-z0-9_.:-]{1,128}$/.test(name) ? name : "Error";
}
