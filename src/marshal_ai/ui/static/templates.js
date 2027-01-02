// Starting points for a map drawn by hand.

const base = (name, nodes, edges, groups = []) => ({ version: 1, name, nodes, edges: edges.map(([from, to, kind, label]) =>
  ({ from, to, ...(kind && kind !== "next" ? { kind } : {}), ...(label ? { label } : {}) })), groups, notes: [] });
const start = (label) => ({ id: "start", kind: "start", label });
const end = { id: "end", kind: "end", label: "Done" };
const agent = (id, label) => ({ id, kind: "agent", label, agent: id });
const tool = (id, label, traits) => ({ id, kind: "tool", label, tool: id, traits });
const model = { id: "chat-model", kind: "model", label: "Chat model", model: "chat" };

export const TEMPLATES = {
  empty: { label: "Empty map", map: () => base("agents", [], []) },
  support: { label: "Customer support agent", map: () => base("support",
    [start("Customer writes"), agent("support", "Support agent"), model,
      tool("search_help", "Search help articles", ["none"]), tool("query_customer", "Look up customer", ["reads_private"]),
      tool("send_email", "Send email", ["sends_out"]), tool("issue_refund", "Issue refund", ["irreversible"]), end],
    [["start", "support"], ["support", "chat-model", "uses"], ["support", "search_help", "uses"],
      ["support", "query_customer", "uses"], ["support", "send_email", "uses"], ["support", "issue_refund", "uses"],
      ["support", "end"]]) },
  research: { label: "Research agent", map: () => base("research",
    [start("Question asked"), agent("researcher", "Research agent"), model, tool("web_search", "Search the web", ["reads_outside"]),
      tool("read_files", "Read our documents", ["reads_private"]), tool("post_report", "Post the report", ["sends_out"]),
      { id: "reviewer", kind: "person", label: "Reviewer" }, end],
    [["start", "researcher"], ["researcher", "chat-model", "uses"], ["researcher", "web_search", "uses"],
      ["researcher", "read_files", "uses"], ["researcher", "post_report", "uses"], ["researcher", "reviewer"],
      ["reviewer", "end"]]) },
};
