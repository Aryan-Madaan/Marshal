"""TypeScript and Go: a thin layer over the official clients, which ask
`marshal-ai serve`. The rules stay on the server."""

from __future__ import annotations

import json

from marshal_ai.workflow.export.base import Export, Exporter
from marshal_ai.workflow.export.rules_files import policy_files, to_yaml

_SERVICE_HEADER = """# Settings for `marshal-ai serve`. One client, and one token, for each agent.
# Run `marshal-ai serve-token` once per client and put its digest below.
# The service will not start until every digest is filled in.
#
#   marshal-ai serve policies.yaml --clients service.yaml --audit audit.db --approvals approvals.db
"""


def service_config(data: Export) -> str:
    clients = {}
    for number, agent in enumerate(data.agents or ["agent"], 1):
        entry: dict[str, object] = {"token_sha256": "PUT-THE-DIGEST-HERE", "agent_prefix": f"{agent}/"}
        if agent in data.received:
            entry["may_delegate"] = True
        clients[f"client-{number}"] = entry
    config: dict[str, object] = {"clients": clients, "default_tier": "unlisted", "tool_tiers": data.tiers}
    if any(layer.get("applies_to", {}).get("jurisdictions") for layer in data.rules.get("layers", ())):
        config["context_keys"] = ["jurisdiction"]
    return to_yaml(config, _SERVICE_HEADER)


def _server_files(data: Export) -> dict[str, str]:
    return {**policy_files(data), "service.yaml": service_config(data)}


def go_string(text: str) -> str:
    out = []
    for char in text:
        code = ord(char)
        if char in '"\\':
            out.append("\\" + char)
        elif 32 <= code < 127:
            out.append(char)
        else:
            out.append(f"\\u{code:04x}" if code < 0x10000 else f"\\U{code:08x}")
    return '"' + "".join(out) + '"'


_TYPESCRIPT = '''// Written by `marshal-ai export`. The rules live in `marshal-ai serve`, not here.
// Uses the client in clients/typescript of the Marshal repository.
import { Marshal } from "marshal-ai-client";

export const AGENTS: readonly string[] = @AGENTS@;

/** Each agent has its own token: see service.yaml. */
export function connect(token: string, url = "http://127.0.0.1:8787"): Marshal {
  return new Marshal({ url, token });
}

/**
 * Runs `run` only if Marshal allows it. `cameFrom` names the agents that passed
 * the work on, nearest first.
 */
export async function runTool<A extends object, T>(
  marshal: Marshal,
  agent: string,
  conversationId: string,
  tool: string,
  args: A,
  run: (args: A) => T | Promise<T>,
  cameFrom: string[] = [],
): Promise<T> {
  const onBehalfOf = cameFrom.length ? cameFrom.map((name) => `${name}/${conversationId}`) : undefined;
  return marshal.guard({ principal: `${agent}/${conversationId}`, tool, arguments: args, onBehalfOf }, run);
}
'''

_GO = '''// Written by `marshal-ai export`. The rules live in `marshal-ai serve`, not here.
package marshalrules

import (
\t"context"

\tmarshal "github.com/Aryan-Madaan/marshal/clients/go"
)

// Agents named in the map.
var Agents = []string{@AGENTS@}

// Connect makes a client. Each agent has its own token: see service.yaml.
func Connect(url, token string) (*marshal.Client, error) {
\treturn marshal.New(url, token, nil)
}

// RunTool runs run only if Marshal allows it. cameFrom names the agents that
// passed the work on, nearest first.
func RunTool[A, T any](
\tctx context.Context, client *marshal.Client, agent, conversationID, tool string, args A,
\trun func(context.Context, A) (T, error), cameFrom ...string,
) (T, error) {
\tvar onBehalfOf []string
\tfor _, name := range cameFrom {
\t\tonBehalfOf = append(onBehalfOf, name+"/"+conversationID)
\t}
\tcall := marshal.ToolCall{Principal: agent + "/" + conversationID, Tool: tool, OnBehalfOf: onBehalfOf}
\treturn marshal.Guard(ctx, client, call, args, run)
}
'''


class TypeScriptExporter(Exporter):
    target = "typescript"

    def export(self, data: Export) -> dict[str, str]:
        return {"marshal.ts": _TYPESCRIPT.replace("@AGENTS@", json.dumps(data.agents)), **_server_files(data)}


class GoExporter(Exporter):
    target = "go"

    def export(self, data: Export) -> dict[str, str]:
        agents = ", ".join(go_string(a) for a in data.agents)
        return {"marshalrules/marshalrules.go": _GO.replace("@AGENTS@", agents), **_server_files(data)}
