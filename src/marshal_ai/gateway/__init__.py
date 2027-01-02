"""Put Marshal in front of an agent without changing the agent's code.

    marshal-ai gateway mcp --name files -- npx some-mcp-server ...    # tools
    marshal-ai gateway models                                         # model calls

Both read the project in marshal.yaml and decide with the same policies,
quarantine, approval queue and audit trail as code that imports Marshal:
`_common` loads them, `mcp` and `models` only translate a protocol into those
decisions. See docs/guides/gateway.md, including what a gateway cannot stop.
"""
