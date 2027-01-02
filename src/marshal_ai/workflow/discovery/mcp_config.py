"""MCP servers listed in a config file. Which tools a server offers is only
known by running it, so each server is drawn as one tool nobody has described."""

from __future__ import annotations

from marshal_ai import scan
from marshal_ai.workflow.discovery.base import MapBuilder, Reader, SourceFile


class McpConfigReader(Reader):
    def wants(self, rel: str) -> bool:
        name = rel.rsplit("/", 1)[-1].lower()
        return name in scan._MCP_NAMES or name.endswith(".mcp.json")

    def read(self, source: SourceFile, out: MapBuilder) -> None:
        try:
            data = scan._jsonc(source.text)
        except (ValueError, RecursionError):
            out.note(source.rel, 0, "is not valid JSON, so its MCP servers are not on the map")
            return
        servers = scan._map(data).get("mcpServers") or scan._map(data).get("servers")
        for name in scan._map(servers):
            out.node("tool", f"mcp:{name}", name=f"mcp:{name}", label=f"MCP server {name}", traits=("unsure",),
                     source=source.rel)
            out.note(source.rel, 0, f"the tools of the MCP server {out.clean(name)!r} are only known when it runs")
