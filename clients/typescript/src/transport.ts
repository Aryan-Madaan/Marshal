import * as http from "node:http";
import * as https from "node:https";

export const MAX_REPLY_BYTES = 1024 * 1024;

export interface Reply {
  status: number;
  body: string;
}

/**
 * Carries one request to Marshal. Supply your own to test without a server.
 * Reject on any failure. `retryStale` is true only for calls that may be sent
 * again after a pooled connection turns out to have been closed.
 */
export interface Transport {
  post(path: string, body: string, options: { signal?: AbortSignal; retryStale: boolean }): Promise<Reply>;
}

export interface HttpOptions {
  /** Where `marshal-ai serve` listens, e.g. `http://127.0.0.1:8787`. */
  url: string;
  token: string;
  /** Total time allowed for one request. Default 5000. */
  timeoutMs?: number;
  /** Send the token over plain HTTP to a host that isn't this machine. */
  allowPlainHttp?: boolean;
  /** Connections open at once; more requests wait their turn. Default 32 (the service takes 64). */
  maxConnections?: number;
  /**
   * A `node:http` or `node:https` Agent, for a proxy or your own CA. It then
   * owns connection reuse and limits. No proxy is used otherwise.
   */
  agent?: object;
}

/** HTTP over `node:http`: never follows a redirect and reads no proxy settings of its own. */
export class HttpTransport implements Transport {
  readonly #base: string;
  readonly #authorization: string;
  readonly #timeoutMs: number;
  readonly #agent: object;
  readonly #request: typeof http.request;

  constructor(options: HttpOptions) {
    const url = checkUrl(options.url, options.allowPlainHttp === true);
    // The message must not quote the token.
    if (typeof options.token !== "string" || !/^[\x21-\x7e]+$/.test(options.token)) {
      throw new TypeError("token must be a non-empty string without spaces or line breaks");
    }
    const timeoutMs = options.timeoutMs ?? 5000;
    if (!(timeoutMs > 0 && timeoutMs <= 2 ** 31 - 1)) {
      throw new TypeError("timeoutMs must be a positive number of milliseconds");
    }
    const client = url.protocol === "https:" ? https : http;
    this.#base = url.origin + url.pathname.replace(/\/+$/, "");
    this.#authorization = `Bearer ${options.token}`;
    this.#timeoutMs = timeoutMs;
    this.#request = client.request;
    this.#agent = options.agent ?? new client.Agent({ keepAlive: true, maxSockets: options.maxConnections ?? 32 });
  }

  post(path: string, body: string, options: { signal?: AbortSignal; retryStale: boolean }): Promise<Reply> {
    const { signal } = options;
    const url = new URL(this.#base + path);
    const bytes = new TextEncoder().encode(body);
    return new Promise((resolve, reject) => {
      if (signal?.aborted) return reject(signal.reason);
      let current: http.ClientRequest | undefined;
      let settled = false;
      const settle = (): boolean => {
        if (settled) return false;
        settled = true;
        clearTimeout(timer);
        signal?.removeEventListener("abort", abort);
        return true;
      };
      const fail = (error: unknown): void => {
        if (!settle()) return;
        current?.destroy();
        reject(error);
      };
      const abort = (): void => fail(signal?.reason);
      const timer = setTimeout(() => fail(new Error(`no reply within ${this.#timeoutMs} ms`)), this.#timeoutMs);
      signal?.addEventListener("abort", abort);

      const attempt = (mayRetry: boolean): void => {
        let answered = false;
        const headers = {
          Authorization: this.#authorization,
          "Content-Type": "application/json",
          "Content-Length": bytes.length,
        };
        const request = this.#request(url, { method: "POST", agent: this.#agent, headers }, (response) => {
          answered = true;
          const decoder = new TextDecoder("utf-8", { fatal: true });
          let text = "";
          let size = 0;
          response.on("data", (chunk) => {
            if (settled) return;
            size += chunk.length;
            if (size > MAX_REPLY_BYTES) return fail(new Error("reply is larger than 1 MiB"));
            try {
              text += decoder.decode(chunk, { stream: true });
            } catch (error) {
              fail(error);
            }
          });
          response.on("error", fail);
          response.on("aborted", () => fail(new Error("reply was cut off")));
          response.on("end", () => {
            if (!response.complete) return fail(new Error("reply was cut off"));
            try {
              text += decoder.decode();
            } catch (error) {
              return fail(error);
            }
            if (settle()) resolve({ status: response.statusCode ?? 0, body: text });
          });
        });
        current = request;
        request.on("error", (error) => {
          const stale = request.reusedSocket && (error.code === "ECONNRESET" || error.code === "EPIPE");
          if (mayRetry && stale && !answered && !settled) attempt(false);
          else fail(error);
        });
        request.end(bytes);
      };

      try {
        attempt(options.retryStale);
      } catch (error) {
        fail(error);
      }
    });
  }
}

function checkUrl(address: string, allowPlainHttp: boolean): URL {
  let url: URL;
  try {
    url = new URL(address);
  } catch {
    // Not quoted: a pasted address can carry a password.
    throw new TypeError("url is not a valid address");
  }
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new TypeError("url must be http or https");
  if (url.username || url.password) throw new TypeError("url must not carry a user name or password");
  if (url.search || url.hash) throw new TypeError("url must not carry a query or fragment");
  // The URL parser has already normalised forms such as 127.1 and [0:0::1].
  const host = url.hostname;
  const loopback = host === "localhost" || host === "[::1]" || /^127\.\d+\.\d+\.\d+$/.test(host);
  if (url.protocol === "http:" && !loopback && !allowPlainHttp) {
    throw new TypeError("plain http is only for this machine: use https, or set allowPlainHttp");
  }
  return url;
}
