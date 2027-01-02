// The two quiet columns beside the map: risks, rules, steps and notes on the
// left, one step's details on the right.

import { h, block } from "./dom.js";
import { GUARDRAILS, targetFields, withTarget } from "./guardrails.js";
import { KINDS, TRAITS, OUTCOMES, layersOf, scopeWords, exceptionState, toolName, readAnswer } from "./model.js";

const SEVERITY_WORDS = { critical: "Critical", high: "High", medium: "Medium", low: "Low" };

// --- left column ---------------------------------------------------------------

export function renderSide(app) {
  const { ui, model } = app;
  const notes = model.workflow.notes.length + app.state.problems.length;
  const tabs = [["risks", "Risks", app.risks.length], ["rules", "Rules", 0], ["steps", "Steps", 0], ["notes", "Notes", notes]];
  const bar = h("div", { role: "tablist", "aria-label": "About this system" }, tabs.map(([id, label, count]) =>
    h("button", { role: "tab", id: `tab-${id}`, "aria-selected": String(ui.tab === id), "aria-controls": "tabpanel",
      tabindex: ui.tab === id ? "0" : "-1", onclick: () => app.showTab(id),
      onkeydown: (e) => {
        const step = { ArrowRight: 1, ArrowLeft: -1 }[e.key];
        if (!step) return;
        const next = tabs[(tabs.findIndex((t) => t[0] === id) + step + tabs.length) % tabs.length][0];
        app.showTab(next);
        document.getElementById(`tab-${next}`).focus();
      } }, label, count ? h("span", { class: "count" }, ` ${count}`) : null)));
  const body = { risks: risksTab, rules: rulesTab, steps: stepsTab, notes: notesTab }[ui.tab](app);
  return [bar, h("div", { role: "tabpanel", id: "tabpanel", "aria-labelledby": `tab-${ui.tab}`, class: "scrolls" }, body)];
}

function risksTab(app) {
  if (app.riskError) return h("p", { class: "problem" }, app.riskError);
  if (!app.risks.length) {
    return h("div", {},
      h("p", {}, app.model.workflow.nodes.length ? "Marshal found no risks it knows how to look for." : "There is nothing to check yet."),
      h("p", { class: "quiet" }, "This is not proof the system is safe. Try “Who is asking?” and click steps to see their rules."));
  }
  return h("ul", { class: "risks" }, app.risks.map((risk) => {
    const open = app.ui.risk?.id === risk.id;
    return h("li", { class: `risk ${risk.severity}${open ? " open" : ""}` },
      h("button", { class: "risk-title", "aria-expanded": String(open), onclick: () => app.showRisk(open ? null : risk) },
        h("span", { class: "severity" }, SEVERITY_WORDS[risk.severity] || risk.severity), h("span", {}, risk.title)),
      open ? h("div", { class: "risk-body" }, h("p", {}, risk.why), fixButton(app, risk)) : null);
  }));
}

function fixButton(app, risk) {
  if (!risk.fix) return h("p", { class: "quiet" }, "Marshal has no ready-made guardrail for this one.");
  return h("button", { class: "action", onclick: () => app.applyFix(risk) }, app.fixLabel(risk.fix));
}

function rulesTab(app) {
  const rules = app.model.rules;
  const layers = layersOf(rules);
  if (!layers.length) {
    return h("div", {}, h("p", {}, "There are no rules yet."),
      h("p", { class: "quiet" }, "Click a tool on the map, or a risk, and add a guardrail. Saving creates the rules file."));
  }
  const many = Array.isArray(rules.layers);
  const exceptions = rules.exceptions || [];
  return h("div", {},
    h("p", { class: "quiet" }, many
      ? "Every set of rules that applies must agree, so the strictest answer wins. An exception is the only way to loosen one."
      : "One set of rules for everyone. Adding a rule for one team, country or agent creates a second set."),
    h("ul", { class: "layers" }, layers.map((layer) => h("li", {},
      h("h3", {}, layer.name || "Rules for everyone"),
      h("p", {}, many ? scopeWords(layer.applies_to) : app.state.rules_file),
      app.state.layer_files[layer.name] ? h("p", { class: "quiet" }, app.state.layer_files[layer.name]) : null,
      many && layer.exceptions_allowed ? h("p", { class: "quiet" }, "Exceptions can be made to these.") : null,
      h("details", {}, h("summary", {}, "Raw rules"), block(JSON.stringify(layer.policy, null, 2)))))),
    many ? h("div", {}, h("h2", {}, "Exceptions"),
      exceptions.length ? h("ul", { class: "layers" }, exceptions.map((x) => exceptionItem(app, x)))
        : h("p", { class: "quiet" }, "None. To make one, click a tool.")) : null);
}

function exceptionItem(app, item) {
  const state = exceptionState(item);
  return h("li", { class: `exception${state.over ? " over" : ""}` },
    h("p", {}, h("strong", {}, item.agent), " may use ", h("strong", {}, item.tool), " with ",
      item.outcome === "allow" ? "no approval" : "a person's approval", `, loosening the ${item.layer} rules.`),
    h("p", { class: state.soon || state.over ? "warn" : "quiet" }, state.words),
    h("p", { class: "quiet" }, `Agreed by ${item.approved_by}: ${item.reason}`),
    h("button", { class: "quiet-button", onclick: () => app.removeException(item.id) }, "Remove exception"));
}

function stepsTab(app) {
  const { model } = app;
  const byTeam = new Map();
  for (const node of model.workflow.nodes) {
    const team = model.groupPath(node.id).map((g) => g.label || g.id).join(" / ");
    (byTeam.get(team) || byTeam.set(team, []).get(team)).push(node);
  }
  return h("div", {},
    h("div", { class: "row" }, h("button", { class: "quiet-button", onclick: () => app.addStep() }, "Add step"),
      h("button", { class: "quiet-button", onclick: () => app.chooseTemplate() }, "Start from a template")),
    [...byTeam].map(([team, nodes]) => h("section", {},
      team || byTeam.size > 1 ? h("h3", {}, team || "Not in a team") : null,
      h("ul", { class: "steps" }, nodes.map((n) => {
        const outcome = app.outcomeOfNode(n.id);
        return h("li", {}, h("button", { onclick: () => app.select(n.id, true), "aria-current": app.ui.selected === n.id ? "true" : false },
          h("span", {}, n.label || n.id),
          h("span", { class: `quiet${outcome ? ` is-${outcome}` : ""}` }, KINDS[n.kind], outcome ? `, ${OUTCOMES[outcome].toLowerCase()}` : "")));
      })))));
}

function notesTab(app) {
  const notes = app.model.workflow.notes;
  const problems = app.state.problems;
  if (!notes.length && !problems.length) {
    return h("p", {}, "Nothing to report. Reading code can still miss things, so check the map against what you know.");
  }
  return h("div", {},
    problems.map((p) => h("p", { class: "problem" }, p)),
    notes.length ? h("p", {}, "Marshal could not read these parts of the project, so the map may be missing steps. Add them by hand if they matter.") : null,
    h("ul", { class: "notes" }, notes.map((n) => h("li", {}, n))));
}

// --- right column --------------------------------------------------------------

export function renderStep(app, node) {
  const { model } = app;
  const out = [
    h("div", { class: "panel-head" },
      h("p", { class: "quiet" }, KINDS[node.kind]),
      h("button", { class: "quiet-button", onclick: () => app.select(null) }, "Close")),
    h("input", { class: "name", "aria-label": "Name", value: node.label || node.id,
      onchange: (e) => app.edit(() => { model.node(node.id).label = e.target.value.slice(0, 500); }) }),
    node.tool && node.tool !== node.label ? h("p", { class: "quiet" }, "Called ", h("code", {}, node.tool), " in the code") : null,
    node.source ? h("p", { class: "quiet" }, "Found in ", h("code", {}, node.source)) : null,
  ];
  if (node.kind === "tool") out.push(traits(app, node));
  if (node.kind === "agent") out.push(h("button", { class: "quiet-button", onclick: () => app.focusAgent(node.agent || node.id) }, "Show only this agent's paths"));
  if (["tool", "model", "agent"].includes(node.kind)) out.push(applying(app, node));
  if (node.kind === "tool" || node.kind === "model") {
    out.push(adding(app, node), raw(app, node));
  }
  out.push(connections(app, node),
    h("div", { class: "row end" }, h("button", { class: "danger", onclick: () => app.deleteStep(node.id) }, "Delete step")));
  return out;
}

function traits(app, node) {
  const held = new Set(node.traits || []);
  const set = (trait, on) => app.edit((model) => {
    const now = model.node(node.id);
    let next = new Set(now.traits || []);
    if (on) next = trait === "none" || trait === "unsure" ? new Set([trait]) : next.add(trait);
    else next.delete(trait);
    if (on && trait !== "none" && trait !== "unsure") { next.delete("none"); next.delete("unsure"); }
    now.traits = Object.keys(TRAITS).filter((t) => next.has(t));
  });
  return h("fieldset", {}, h("legend", {}, "What it does"),
    Object.entries(TRAITS).map(([id, words]) => h("label", { class: "check" },
      h("input", { type: "checkbox", checked: held.has(id), onchange: (e) => set(id, e.target.checked) }), words)),
    !held.size ? h("p", { class: "warn" }, "Nothing is ticked, so nobody has said what this can do.") : null);
}

function layerLine(a) {
  if (a.applies === false) return h("li", { class: "off" }, h("strong", {}, a.layer || "Rules"), ": doesn't apply, ", a.why);
  return h("li", {}, h("strong", {}, a.layer || "Rules"), ": ",
    h("span", { class: `verdict is-${a.outcome}` }, (OUTCOMES[a.outcome] || a.outcome || "no answer").toLowerCase()),
    a.reason ? h("span", { class: "quiet" }, `. ${a.reason}`) : null,
    a.why ? h("span", { class: "why" }, `Applies because: ${a.why}`) : null);
}

function applying(app, node) {
  const edges = app.model.workflow.edges.filter((e) => (node.kind === "agent" ? e.from === node.id : e.to === node.id));
  const answered = edges.map((e) => [e, app.answer(e)]).filter(([, a]) => a);
  // Reached through other steps, not straight from an agent.
  const own = app.answers[node.id];
  if (own) answered.push([{ from: own.from, to: node.id, agent: own.agent }, readAnswer(own)]);
  const name = (id) => app.model.node(id)?.label || id;
  const exceptions = (app.model.rules.exceptions || []).filter((x) =>
    (node.kind === "tool" && x.tool === toolName(node)) || (node.kind === "agent" && x.agent === (node.agent || node.id)));
  return h("section", {}, h("h2", {}, "Rules that apply"),
    app.answerError ? h("p", { class: "problem" }, app.answerError) : null,
    !answered.length && !app.answerError ? h("p", { class: "quiet" }, layersOf(app.model.rules).length
      ? "No agent calls this on the map, so there is nothing to ask the rules." : "There are no rules yet.") : null,
    answered.map(([e, a]) => h("div", { class: "answer" },
      h("p", {}, node.kind === "agent" ? `When it uses ${name(e.to)}: ` : `When ${e.agent || name(e.from)} uses it: `,
        h("span", { class: `verdict is-${a.outcome}` }, (OUTCOMES[a.outcome] || "no answer").toLowerCase())),
      h("ul", {}, a.layers.map(layerLine)))),
    answered.length && !app.ui.jurisdiction && (app.model.rules.layers || []).some((l) => l.applies_to?.jurisdictions)
      ? h("p", { class: "quiet" }, "No country is chosen. Pick one under “Who is asking?” to see the answer there.") : null,
    exceptions.length ? h("div", {}, h("h3", {}, "Exceptions in place"), h("ul", { class: "layers" }, exceptions.map((x) => exceptionItem(app, x)))) : null);
}

function field(spec, form) {
  const id = `f-${spec.name}`;
  const input = spec.type === "select"
    ? h("select", { id, name: spec.name }, spec.options.map(([value, label]) => h("option", { value }, label)))
    : h("input", { id, name: spec.name, type: spec.type, value: spec.value || "", step: spec.type === "number" ? "any" : false });
  const wrap = h("div", { class: "field", "data-when": spec.when ? spec.when.join(" ") : false }, h("label", { for: id }, spec.label), input,
    spec.hint ? h("p", { class: "quiet" }, spec.hint) : null);
  if (spec.when) wrap.hidden = true;
  return wrap;
}

function adding(app, node) {
  const rules = app.model.rules;
  const exceptionLayers = layersOf(rules).filter((l) => l.name && l.exceptions_allowed).map((l) => [l.name, l.name]);
  const agents = [...app.model.agents()].map(([name, n]) => [name, n.label || name]);
  const callers = [...app.model.callers(node.id).map((n) => n.agent || n.id), app.answers[node.id]?.agent];
  agents.sort((a, b) => callers.includes(b[0]) - callers.includes(a[0]));
  const listed = layersOf(rules).some((l) => l.policy.model_policy);
  const mine = GUARDRAILS.filter((g) => g.on.includes(node.kind) && !(g.id === "add_model_allowlist" && listed) && !(g.id === "add_budget" && !listed));
  const form = h("div", { class: "guard-form" });
  const open = (guard) => {
    app.ui.guard = guard.id;
    const ctx = { exceptionLayers, agents };
    const specs = typeof guard.fields === "function" ? guard.fields(ctx) : guard.fields;
    for (const b of buttons.children) b.setAttribute("aria-expanded", String(b.dataset.guard === guard.id));
    if (guard.needsLayers && !exceptionLayers.length) {
      form.replaceChildren(h("p", {}, "No set of rules allows exceptions. A developer can turn this on for one set with ",
        h("code", {}, "exceptions_allowed: true"), "."));
      return;
    }
    const targets = guard.needsLayers ? [] : targetFields(rules);
    const el = h("form", { onsubmit: (e) => {
      e.preventDefault();
      const values = Object.fromEntries(new FormData(e.target));
      try {
        let change = guard.change(values, node);
        if (!guard.needsLayers) change = withTarget(change, values);
        app.applyChange(change, `${guard.label}: ${node.label || node.id}`);
      } catch (error) { problem.textContent = error.message; }
    } }, specs.map((s) => field(s)), targets.map((s) => field(s)));
    const problem = h("p", { class: "problem", role: "alert" });
    el.append(problem, h("button", { class: "action", type: "submit" }, guard.label));
    el.addEventListener("change", (e) => {
      if (e.target.name !== "where") return;
      for (const wrap of el.querySelectorAll("[data-when]")) wrap.hidden = !wrap.dataset.when.split(" ").includes(e.target.value);
    });
    form.replaceChildren(el);
    el.querySelector("input, select, button")?.focus();
  };
  const buttons = h("div", { class: "chips" }, mine.map((g) =>
    h("button", { class: "chip", "data-guard": g.id, "aria-expanded": "false", onclick: () => open(g) }, g.label)));
  const note = node.kind !== "model" ? null : listed
    ? "The rules already list the approved models. To change that list, edit the rules file." : "List the approved models first, then a budget can be set.";
  return h("section", {}, h("h2", {}, "Add a guardrail"), note ? h("p", { class: "quiet" }, note) : null, buttons, form);
}

// The parts of each set of rules that could bear on this step.
function raw(app, node) {
  const surface = node.kind === "model" ? "model_policy" : "tool_policy";
  const text = layersOf(app.model.rules).map((l) => `# ${l.name || app.state.rules_file}\n${JSON.stringify({ [surface]: l.policy[surface] }, null, 2)}`).join("\n\n");
  return h("details", {}, h("summary", {}, "Raw rule"), text ? block(text) : h("p", { class: "quiet" }, "No rules yet."));
}

function connections(app, node) {
  const { model } = app;
  const name = (id) => model.node(id)?.label || id;
  const rows = model.workflow.edges.filter((e) => e.from === node.id || e.to === node.id).map((e) => {
    const other = e.from === node.id ? e.to : e.from;
    const words = e.from === node.id ? (e.kind === "uses" ? "Uses" : e.kind === "hands_over" ? "Hands over to" : "Then")
      : (e.kind === "uses" ? "Used by" : e.kind === "hands_over" ? "Takes over from" : "After");
    return h("li", {}, h("span", { class: "quiet" }, words), h("button", { class: "link", onclick: () => app.select(other, true) }, name(other)),
      h("button", { class: "quiet-button", "aria-label": `Disconnect ${name(other)}`,
        onclick: () => app.edit((m) => m.disconnect(e.from, e.to)) }, "Remove"));
  });
  const select = h("select", { id: "connect-to" }, h("option", { value: "" }, "Choose a step"),
    model.workflow.nodes.filter((n) => n.id !== node.id).map((n) => h("option", { value: n.id }, `${n.label || n.id} (${KINDS[n.kind].toLowerCase()})`)));
  return h("section", {}, h("h2", {}, "Connections"), rows.length ? h("ul", { class: "links" }, rows) : h("p", { class: "quiet" }, "Not connected to anything."),
    h("div", { class: "field" }, h("label", { for: "connect-to" }, "Connect from here to"), h("div", { class: "row" }, select,
      h("button", { class: "quiet-button", onclick: () => select.value && app.edit((m) => m.connect(node.id, select.value)) }, "Connect"))));
}
