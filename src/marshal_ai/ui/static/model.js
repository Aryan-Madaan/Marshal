// The map and the rules being edited, with undo, and plain readings of both.

export const KINDS = { agent: "Agent", tool: "Tool", model: "Model", data: "Data", person: "Person",
  decision: "Decision", start: "Start", end: "End" };
export const TRAITS = {
  reads_private: "Reads our private data",
  reads_outside: "Reads things outsiders can write",
  sends_out: "Sends information out",
  changes_things: "Changes things, and it can be undone",
  irreversible: "Does something that cannot be undone",
  none: "None of these",
  unsure: "Nobody is sure",
};
export const OUTCOMES = { allow: "Allowed", require_approval: "Asks a person", deny: "Refused" };
const SEVERITY = { allow: 0, require_approval: 1, deny: 2 };

export const edgeKey = (e) => `${e.from}->${e.to}`;

export class Model {
  constructor(state) {
    this.load(state);
  }

  load(state) {
    this.workflow = structuredClone(state.workflow);
    for (const name of ["nodes", "edges", "groups", "notes"]) this.workflow[name] ||= [];
    this.rules = structuredClone(state.rules || {});
    this.saved = this.snapshot();
    this.past = [];
    this.future = [];
  }

  snapshot() { return JSON.stringify([this.workflow, this.rules]); }
  get dirty() { return this.snapshot() !== this.saved; }
  get mapChanged() { return JSON.stringify(this.workflow) !== JSON.stringify(JSON.parse(this.saved)[0]); }
  get rulesChanged() { return JSON.stringify(this.rules) !== JSON.stringify(JSON.parse(this.saved)[1]); }

  commit(change) {
    const before = this.snapshot();
    change(this);
    if (this.snapshot() === before) return false;
    this.past.push(before);
    if (this.past.length > 100) this.past.shift();
    this.future = [];
    return true;
  }

  step(from, to) {
    if (!from.length) return false;
    to.push(this.snapshot());
    [this.workflow, this.rules] = JSON.parse(from.pop());
    return true;
  }
  undo() { return this.step(this.past, this.future); }
  redo() { return this.step(this.future, this.past); }

  node(id) { return this.workflow.nodes.find((n) => n.id === id); }

  freshId(label) {
    const base = label.toLowerCase().replace(/[^a-z0-9]+/g, "-").replace(/^-|-$/g, "").slice(0, 40) || "step";
    let id = base;
    for (let n = 2; this.node(id); n++) id = `${base}-${n}`;
    return id;
  }

  addNode(kind, label, after) {
    const id = this.freshId(label);
    const node = { id, kind, label };
    if (kind === "agent") node.agent = id;
    if (kind === "tool") { node.tool = id.replace(/-/g, "_"); node.traits = ["unsure"]; }
    if (kind === "model") node.model = id;
    this.workflow.nodes.push(node);
    if (after) {
      this.connect(after, id);
      const group = this.workflow.groups.find((g) => g.nodes?.includes(after));
      group?.nodes.push(id);
    }
    return id;
  }

  connect(from, to) {
    if (from === to || this.workflow.edges.some((e) => e.from === from && e.to === to)) return;
    const kind = ["tool", "model", "data"].includes(this.node(to)?.kind) ? "uses"
      : this.node(from)?.kind === "agent" && this.node(to)?.kind === "agent" ? "hands_over" : "next";
    this.workflow.edges.push(kind === "next" ? { from, to } : { from, to, kind });
  }

  disconnect(from, to) {
    this.workflow.edges = this.workflow.edges.filter((e) => e.from !== from || e.to !== to);
  }

  remove(id) {
    const w = this.workflow;
    w.nodes = w.nodes.filter((n) => n.id !== id);
    w.edges = w.edges.filter((e) => e.from !== id && e.to !== id);
    for (const g of w.groups) if (g.nodes) g.nodes = g.nodes.filter((n) => n !== id);
  }

  // The groups a step is in, outermost first.
  groupPath(id) {
    const groups = this.workflow.groups;
    const path = [];
    let group = groups.find((g) => g.nodes?.includes(id));
    while (group && !path.includes(group)) {
      path.unshift(group);
      group = groups.find((g) => g.id === group.parent);
    }
    return path;
  }

  members(groupId) {
    return this.workflow.nodes.filter((n) => this.groupPath(n.id).some((g) => g.id === groupId)).map((n) => n.id);
  }

  // The agents that call a tool, directly.
  callers(id) {
    return this.workflow.edges.filter((e) => e.to === id).map((e) => this.node(e.from)).filter((n) => n?.kind === "agent");
  }

  agents() {
    const names = new Map();
    for (const n of this.workflow.nodes) if (n.kind === "agent") names.set(n.agent || n.id, n);
    return names;
  }
}

export function toolName(node) { return node.tool || node.id; }

// --- rules -------------------------------------------------------------------

export function layersOf(rules) {
  if (Array.isArray(rules?.layers)) return rules.layers.map((l) => ({ ...l, policy: l.policy || {} }));
  return rules && Object.keys(rules).length ? [{ name: "", policy: rules }] : [];
}

export function scopeWords(scope) {
  if (!scope) return "Everyone, always";
  const words = [];
  if (scope.agents) words.push(`agents ${scope.agents.join(", ")}`);
  if (scope.attributes) words.push(`people or agents with ${scope.attributes.join(", ")}`);
  if (scope.jurisdictions) words.push(`calls under ${scope.jurisdictions.join(", ")} law`);
  if (scope.tools) words.push(`the tools ${scope.tools.join(", ")}`);
  return `Only ${words.join(", and ")}`;
}

export function exceptionState(item, today = new Date()) {
  const ends = String(item.expires);
  const end = new Date(ends.length === 10 ? `${ends}T23:59:59Z` : ends);
  const days = Math.ceil((end - today) / 86400000);
  if (Number.isNaN(days)) return { over: false, words: `ends ${ends}` };
  const date = end.toLocaleDateString("en-GB", { day: "numeric", month: "long", year: "numeric", timeZone: "UTC" });
  if (end < today) return { over: true, words: `Ended ${date}, so it no longer does anything` };
  return { over: false, soon: days <= 14, words: `Ends ${date}, in ${days} day${days === 1 ? "" : "s"}` };
}

export function jurisdictionsIn(rules) {
  const found = new Set(["EU", "IN", "US", "GB"]);
  for (const layer of layersOf(rules)) {
    for (const j of layer.applies_to?.jurisdictions || []) found.add(j);
  }
  return [...found];
}

// --- answers -----------------------------------------------------------------

export function readAnswer(raw) {
  if (!raw) return null;
  const layers = Array.isArray(raw) ? raw : raw.layers || raw.answers || [];
  let outcome = Array.isArray(raw) ? undefined : raw.outcome;
  if (outcome === undefined) {
    for (const a of layers) {
      if (a.applies !== false && a.outcome && (outcome === undefined || SEVERITY[a.outcome] > SEVERITY[outcome])) outcome = a.outcome;
    }
  }
  return { outcome: outcome || null, layers };
}

export function worst(outcomes) {
  let found = null;
  for (const o of outcomes) if (o && (found === null || SEVERITY[o] > SEVERITY[found])) found = o;
  return found;
}
