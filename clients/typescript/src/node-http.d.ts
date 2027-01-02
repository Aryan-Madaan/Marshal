// The few parts of node:http this package uses, declared here so that building
// it needs no @types/node. Not published: no public type refers to these.
declare module "node:http" {
  export interface IncomingMessage {
    statusCode?: number;
    complete: boolean;
    on(event: "data", listener: (chunk: Uint8Array) => void): this;
    on(event: "end" | "aborted", listener: () => void): this;
    on(event: "error", listener: (error: Error) => void): this;
  }
  export interface ClientRequest {
    reusedSocket?: boolean;
    on(event: "error", listener: (error: Error & { code?: string }) => void): this;
    end(body: Uint8Array): void;
    destroy(): void;
  }
  export interface RequestOptions {
    method: string;
    agent: object;
    headers: Record<string, string | number>;
  }
  export class Agent {
    constructor(options: { keepAlive: boolean; maxSockets: number });
    destroy(): void;
  }
  export function request(url: URL, options: RequestOptions, onResponse: (r: IncomingMessage) => void): ClientRequest;
}
declare module "node:https" {
  export { Agent, request } from "node:http";
}
