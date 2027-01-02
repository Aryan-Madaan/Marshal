// The guardrails a person can add, and the change each one sends to the server.
// This is the only file that knows the change format.

import { layersOf, toolName } from "./model.js";

const list = (text) => String(text || "").split(/[\s,]+/).filter(Boolean);
const number = (text, what) => {
  const n = Number(text);
  if (!(n > 0)) throw new Error(`${what} must be a number above zero.`);
  return n;
};
const need = (text, what) => {
  if (!String(text || "").trim()) throw new Error(`Fill in ${what}.`);
  return String(text).trim();
};
const inDays = (n) => new Date(Date.now() + n * 86400000).toISOString().slice(0, 10);

// field: {name, label, type, value, hint, options}
const counts = (all) => ({ name: "reach", label: all, type: "select", options: [["tool", "This tool only"], ["every", "Every tool"]] });
// Put a guardrail that isn't tied to one tool on this tool only, unless every tool was chosen.
const reach = (change, v, node) => (v.reach === "every" ? change : { ...change, scope: { tools: [toolName(node)] } });

export const GUARDRAILS = [
  { id: "require_approval", label: "Ask a person first", on: ["tool"], fields: [],
    change: (v, node) => ({ kind: "require_approval", tool: toolName(node) }) },
  { id: "block_tool", label: "Refuse it", on: ["tool"], fields: [],
    change: (v, node) => ({ kind: "block_tool", tool: toolName(node) }) },
  { id: "limit_calls", label: "Limit how often", on: ["tool"],
    fields: [{ name: "calls", label: "At most this many calls", type: "number", value: "10" },
      { name: "minutes", label: "In this many minutes", type: "number", value: "60" }, counts("Counts calls to")],
    change: (v, node) => reach({ kind: "limit_calls", max_calls: Math.round(number(v.calls, "Calls")), window_seconds: number(v.minutes, "Minutes") * 60 }, v, node) },
  { id: "limit_websites", label: "Limit websites", on: ["tool"],
    fields: [{ name: "hosts", label: "Websites that may be contacted", type: "text",
      hint: "For example api.yourshop.com, *.yourshop.com. Left empty, any web address is refused. This adds to any limit already there." }, counts("Limit applies to")],
    change: (v, node) => reach({ kind: "limit_websites", hosts: list(v.hosts) }, v, node) },
  { id: "hide_secrets", label: "Hide secrets", on: ["tool"], fields: [counts("Check")],
    change: (v, node) => reach({ kind: "hide_secrets" }, v, node) },
  { id: "add_model_allowlist", label: "Only approved models", on: ["model"], fields: [],
    change: (v, node) => ({ kind: "add_model_allowlist", model: node.model || node.id }) },
  { id: "add_budget", label: "Set a daily budget", on: ["model"],
    fields: [{ name: "limit", label: "Most to spend in a day, in US dollars", type: "number", value: "5" },
      { name: "input", label: "Price per million tokens in, in dollars", type: "number", hint: "Use your provider's current price." },
      { name: "output", label: "Price per million tokens out, in dollars", type: "number" }],
    change: (v, node) => ({ kind: "add_budget", model: node.model || node.id, limit_usd: number(v.limit, "The budget"),
      input_per_million: number(v.input, "The price in"), output_per_million: number(v.output, "The price out") }) },
  { id: "add_exception", label: "Make a temporary exception", on: ["tool"], needsLayers: true,
    fields: (ctx) => [
      { name: "layer", label: "Loosen which set of rules", type: "select", options: ctx.exceptionLayers },
      { name: "agent", label: "For which agent", type: "select", options: ctx.agents },
      { name: "outcome", label: "Instead, it should", type: "select", options: [["require_approval", "Ask a person"], ["allow", "Be allowed"]] },
      { name: "approved_by", label: "Who agreed", type: "text" },
      { name: "reason", label: "Why", type: "text" },
      { name: "expires", label: "Ends on", type: "date", value: inDays(30) }],
    change: (v, node) => ({ kind: "add_exception", id: `${toolName(node)}-${Date.now().toString(36)}`.slice(0, 80), tool: toolName(node),
      layer: need(v.layer, "the set of rules"), agent: need(v.agent, "the agent"), outcome: v.outcome,
      approved_by: need(v.approved_by, "who agreed"), reason: need(v.reason, "why"), expires: need(v.expires, "the end date") }) },
];

// Who a new guardrail is for: everyone, or only some.
export function targetFields(rules) {
  const layers = layersOf(rules).filter((l) => l.name).map((l) => [l.name, l.name]);
  return [
    { name: "where", label: "Applies to", type: "select",
      options: [["", "Everyone"], ["agents", "Only one agent"], ["attributes", "Only one team"], ["jurisdictions", "Only one country"], ...(layers.length ? [["layer", "An existing set of rules"]] : [])] },
    { name: "who", label: "Which agent, team or country", type: "text", when: ["agents", "attributes", "jurisdictions"],
      hint: "An agent's name, a team such as team:payments, or a country such as EU." },
    { name: "layer", label: "Set of rules", type: "select", options: layers, when: ["layer"] },
  ];
}

export function withTarget(change, values) {
  if (values.where === "layer") {
    const { scope, ...rest } = change;
    return { ...rest, layer: values.layer };
  }
  if (!values.where) return change;
  return { ...change, scope: { ...change.scope, [values.where]: [need(values.who, "which one")] } };
}
