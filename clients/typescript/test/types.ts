// Compiled, never run: the public types as a user without @types/node sees them.
import { Marshal, MarshalPending, type Transport } from "../dist/index.js";

const transport: Transport = { post: async () => ({ status: 200, body: "{}" }) };
const marshal = new Marshal({ transport });

export async function use(): Promise<number> {
  const n: number = await marshal.guard(
    { principal: "a/b", tool: "add", arguments: { x: 1 } },
    ({ x }) => x + 1,
  );
  const tools = marshal.wrapTools(
    { principal: "a/b" },
    {
      plain: async ({ q }: { q: string }) => q.length,
      sdk: { description: "d", execute: async (input: { q: string }) => input.q },
    },
  );
  const length: number = await tools.plain({ q: "x" });
  const text: string = await tools.sdk.execute({ q: "x" });
  const description: string = tools.sdk.description;
  const pending = (error: unknown) => (error instanceof MarshalPending ? error.approvalId : undefined);
  // @ts-expect-error a client needs an address and a token, or a transport
  new Marshal({ url: "https://marshal.example" });
  return n + length + text.length + description.length + String(pending).length;
}
