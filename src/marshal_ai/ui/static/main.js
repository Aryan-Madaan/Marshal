// Holds the state and keeps the map and the columns in step with it.

import { api } from "./api.js";
import { h } from "./dom.js";
import { MapView, clean } from "./map.js";
import { Model, OUTCOMES, edgeKey, readAnswer, worst, jurisdictionsIn, layersOf } from "./model.js";
import { renderSide, renderStep } from "./panels.js";
import { GUARDRAILS } from "./guardrails.js";
import { reviewAndSave, exportDialog, copyForAssistant, addStepDialog, templateDialog } from "./dialogs.js";

const $ = (id) => document.getElementById(id);

const app = {
  state: null,
  model: null,
  risks: [],
  answers: {},
  ui: { selected: null, tab: "risks", risk: null, collapsed: new Set(), agent: "", attributes: [], jurisdiction: "", search: "" },

  payload() { return { workflow: this.model.workflow, rules: this.model.rules }; },

  async reload() {
    this.state = await api.state();
    this.model = new Model(this.state);
    this.ui.risk = null;
    if (!this.model.node(this.ui.selected)) this.ui.selected = null;
    await this.check();
  },

  // Ask the server what the rules now say, then draw.
  async check() {
    const turn = (this.turn = (this.turn || 0) + 1);
    const body = this.payload();
    const [review, answered] = await Promise.allSettled([
      api.review(body),
      api.answers({ ...body, attributes: this.ui.attributes, jurisdiction: this.ui.jurisdiction || null }),
    ]);
    if (turn !== this.turn) return;
    this.risks = review.value?.risks || [];
    this.riskError = review.reason?.message || "";
    this.answers = answered.value?.answers || {};
    this.answerError = answered.reason?.message || "";
    if (this.ui.risk) this.ui.risk = this.risks.find((r) => r.id === this.ui.risk.id) || null;
    this.render();
  },

  answer(edge) { return readAnswer(this.answers[edgeKey(edge)]); },

  // The agent picked in "Who is asking?", or all of them.
  asking(edge) {
    if (!this.ui.agent) return true;
    const from = this.model.node(edge.from);
    return from?.kind !== "agent" || (from.agent || from.id) === this.ui.agent;
  },
  outcomeOfEdge(edge) { return this.asking(edge) ? this.answer(edge)?.outcome || null : null; },
  outcomeOfNode(id) {
    const node = this.model.node(id);
    if (node?.kind === "agent") return null;
    // Reached through other steps rather than straight from an agent: answered under the step's own id.
    const own = !this.ui.agent || this.answers[id]?.agent === this.ui.agent ? readAnswer(this.answers[id])?.outcome : null;
    return worst([own, ...this.model.workflow.edges.filter((e) => e.to === id).map((e) => this.outcomeOfEdge(e))]);
  },

  // Everything the chosen agent touches, and what leads to it.
  focused() {
    if (!this.ui.agent) return null;
    const edges = this.model.workflow.edges;
    const mine = this.model.workflow.nodes.filter((n) => n.kind === "agent" && (n.agent || n.id) === this.ui.agent).map((n) => n.id);
    const seen = new Set(mine);
    for (const e of edges) {
      if (mine.includes(e.from)) seen.add(e.to);
      if (mine.includes(e.to)) seen.add(e.from);
    }
    return seen;
  },

  matches() {
    const words = this.ui.search.trim().toLowerCase();
    if (!words) return null;
    return new Set(this.model.workflow.nodes.filter((n) => [n.label, n.id, n.tool, n.agent, n.model].some((v) => v?.toLowerCase().includes(words))).map((n) => n.id));
  },

  render() {
    const { model, ui, state } = this;
    const match = this.matches();
    this.map.render({ model, risks: this.risks, collapsed: ui.collapsed, selected: ui.selected, risk: ui.risk, focus: match || this.focused(), match,
      outcomeOfNode: (id) => this.outcomeOfNode(id), outcomeOfEdge: (e) => this.outcomeOfEdge(e) });
    $("side").replaceChildren(...renderSide(this));
    const node = model.node(ui.selected);
    const panel = $("panel");
    const scroll = panel.dataset.node === ui.selected ? panel.scrollTop : 0;
    panel.hidden = !node;
    panel.dataset.node = ui.selected || "";
    panel.replaceChildren(...(node ? renderStep(this, node).filter(Boolean) : []));
    panel.scrollTop = scroll;
    document.body.classList.toggle("has-panel", Boolean(node));

    $("project").textContent = clean(state.folder);
    $("undo").disabled = !model.past.length;
    $("redo").disabled = !model.future.length;
    $("save").classList.toggle("pending", model.dirty);
    $("save-state").textContent = state.readonly ? "Reading only" : model.dirty ? "Not saved yet" : "";
    this.renderAsk();
    this.renderBanner();
    this.renderCover();
  },

  renderAsk() {
    const agents = [...this.model.agents()];
    if (this.ui.agent && !agents.some(([name]) => name === this.ui.agent)) this.ui.agent = "";
    $("ask-agent").replaceChildren(h("option", { value: "" }, "Any agent"),
      ...agents.map(([name, n]) => h("option", { value: name, selected: name === this.ui.agent }, n.label || name)));
    $("countries").replaceChildren(...jurisdictionsIn(this.model.rules).map((j) => h("option", { value: j })));
    const attributes = new Set(layersOf(this.model.rules).flatMap((l) => l.applies_to?.attributes || []));
    $("attributes").replaceChildren(...[...attributes].map((a) => h("option", { value: a })));
    const asked = this.ui.agent || this.ui.attributes.length || this.ui.jurisdiction;
    $("ask-clear").hidden = !asked;
  },

  renderBanner() {
    const banner = $("banner");
    const risk = this.ui.risk;
    const unread = this.model.workflow.notes.length + this.state.problems.length;
    const parts = [];
    if (risk) {
      // The words and the button are in the list on the left; the map only says what is lit.
      parts.push(h("div", { class: `showing ${risk.severity}`, role: "status" }, h("span", {}, "Showing how: ", h("strong", {}, risk.title)),
        h("button", { class: "quiet-button", onclick: () => this.showRisk(null) }, "Stop")));
    }
    if (unread && !risk) {
      parts.push(h("button", { class: "unread", onclick: () => this.showTab("notes") },
        this.state.problems.length ? `${unread} problem${unread === 1 ? "" : "s"} reading this project. See notes`
          : `${unread} part${unread === 1 ? "" : "s"} of the code could not be read. See notes`));
    }
    banner.replaceChildren(...parts);
  },

  renderCover() {
    const cover = $("empty");
    cover.hidden = Boolean(this.model.workflow.nodes.length);
    if (cover.hidden) return;
    cover.replaceChildren(h("h2", {}, "No agents on the map yet"),
      h("p", {}, "Marshal found none in this folder. Add the steps yourself, or start from a template."),
      h("div", { class: "row wraps" }, h("button", { class: "action", onclick: () => this.addStep() }, "Add a step"),
        h("button", { class: "quiet-button", onclick: () => this.chooseTemplate() }, "Start from a template")));
  },

  // --- what people do --------------------------------------------------------

  edit(change) {
    return this.model.commit(change) ? this.check() : Promise.resolve();
  },
  undo() { if (this.model.undo()) this.check(); },
  redo() { if (this.model.redo()) this.check(); },

  async applyChange(change, said) {
    const first = !layersOf(this.model.rules).length;
    try {
      const { rules } = await api.change({ rules: this.model.rules, change });
      if (this.model.commit((m) => { m.rules = rules; })) {
        await this.check();
        const asks = first && change.kind !== "add_model_allowlist" ? " These are your first rules: a tool with no rule now asks a person." : "";
        this.toast(`${said}. Not saved yet.${asks}`);
      } else this.toast("The rules already say that.");
    } catch (error) {
      this.toast(error.message, true);
    }
  },

  fixLabel(fix) {
    if (fix.kind === "remove_exception") return "Remove this exception";
    if (fix.kind === "limit_calls") return `Limit to ${fix.max_calls} calls every ${fix.window_seconds} seconds`;
    const guard = GUARDRAILS.find((g) => g.id === fix.kind);
    const on = fix.tool || fix.model ? ` for ${fix.tool || fix.model}` : "";
    return `${guard ? guard.label : "Add the suggested guardrail"}${on}`;
  },
  applyFix(risk) { return this.applyChange(risk.fix, this.fixLabel(risk.fix)); },

  removeException(id) { return this.applyChange({ kind: "remove_exception", id }, "Remove exception"); },

  select(id, bring) {
    this.ui.selected = id;
    if (id) {
      for (const group of this.model.groupPath(id)) this.ui.collapsed.delete(group.id);
    }
    this.render();
    if (id) bring ? this.map.center([id]) : this.map.reveal(id);
  },

  showTab(tab) { this.ui.tab = tab; this.render(); },

  showRisk(risk) {
    this.ui.risk = risk;
    if (risk) {
      this.ui.tab = "risks";
      for (const id of risk.nodes) for (const g of this.model.groupPath(id)) this.ui.collapsed.delete(g.id);
    }
    this.render();
    if (risk) {
      this.map.center(risk.nodes);
      document.querySelector(".risks .open")?.scrollIntoView({ block: "nearest" });
    }
  },

  focusAgent(agent) {
    this.ui.agent = agent;
    this.check().then(() => this.map.center([...(this.focused() || [])]));
  },

  toggleGroup(id) {
    if (!this.ui.collapsed.delete(id)) this.ui.collapsed.add(id);
    this.render();
    this.map.svg.querySelector(`[data-group="${CSS.escape(id)}"], .node[data-id="${CSS.escape(`group:${id}`)}"]`)?.focus({ preventScroll: true });
  },

  deleteStep(id) {
    if (!this.model.node(id)) return;
    const name = this.model.node(id).label || id;
    this.ui.selected = null;
    this.edit((m) => m.remove(id));
    this.toast(`Deleted ${name}. Undo brings it back.`);
  },

  addStep() { addStepDialog(this); },
  chooseTemplate() { templateDialog(this); },

  toast(text, bad) {
    const toast = $("toast");
    toast.textContent = clean(text);
    toast.classList.toggle("bad", Boolean(bad));
    toast.classList.add("shown");
    clearTimeout(this.toastTimer);
    this.toastTimer = setTimeout(() => toast.classList.remove("shown"), bad ? 12000 : 6000);
  },
};

function wire() {
  app.map = new MapView($("map"), {
    onSelect: (id) => { if (id !== app.ui.selected) app.select(id); },
    onToggleGroup: (id) => app.toggleGroup(id),
    onDelete: (id) => app.deleteStep(id),
  });
  $("undo").addEventListener("click", () => app.undo());
  $("redo").addEventListener("click", () => app.redo());
  $("save").addEventListener("click", () => reviewAndSave(app));
  $("export").addEventListener("click", () => exportDialog(app));
  $("assistant").addEventListener("click", () => copyForAssistant(app));
  $("add-step").addEventListener("click", () => app.addStep());
  $("zoom-in").addEventListener("click", () => app.map.zoom(1.25));
  $("zoom-out").addEventListener("click", () => app.map.zoom(0.8));
  $("fit").addEventListener("click", () => app.map.fit());
  $("close-groups").addEventListener("click", () => {
    const top = app.model.workflow.groups.filter((g) => !g.parent).map((g) => g.id);
    const all = top.every((id) => app.ui.collapsed.has(id));
    app.ui.collapsed = new Set(all ? [] : top);
    app.render();
    app.map.fit(0.5);
  });

  $("ask-agent").addEventListener("change", (e) => app.focusAgent(e.target.value));
  $("ask-attributes").addEventListener("change", (e) => {
    app.ui.attributes = e.target.value.split(/[\s,]+/).filter(Boolean);
    app.check();
  });
  $("ask-country").addEventListener("change", (e) => { app.ui.jurisdiction = e.target.value.trim(); app.check(); });
  $("ask-clear").addEventListener("click", () => {
    app.ui.agent = app.ui.jurisdiction = "";
    app.ui.attributes = [];
    $("ask-attributes").value = $("ask-country").value = "";
    app.check();
  });
  $("ask").addEventListener("submit", (e) => e.preventDefault());

  const search = $("search");
  search.addEventListener("input", () => { app.ui.search = search.value; app.render(); });
  search.addEventListener("keydown", (e) => {
    if (e.key !== "Enter") return;
    const found = [...(app.matches() || [])];
    if (!found.length) return app.toast("No step has that name.");
    app.found = ((app.found ?? -1) + 1) % found.length;
    const id = found[app.found];
    app.select(id);
    app.map.center([id]);
    app.map.boxOf(id)?.focus({ preventScroll: true });
  });

  document.addEventListener("keydown", (e) => {
    const typing = e.target.closest("input, textarea, select, dialog");
    const meta = e.metaKey || e.ctrlKey;
    if (meta && e.key.toLowerCase() === "s") { e.preventDefault(); reviewAndSave(app); return; }
    if (typing) {
      if (e.key === "Escape" && e.target === search) { search.value = ""; app.ui.search = ""; app.render(); }
      return;
    }
    if (meta && e.key.toLowerCase() === "z") { e.preventDefault(); e.shiftKey ? app.redo() : app.undo(); }
    else if (meta && e.key.toLowerCase() === "y") { e.preventDefault(); app.redo(); }
    else if (meta) return;
    else if (e.key === "/") { e.preventDefault(); search.focus(); }
    else if (e.key === "f") app.map.fit();
    else if (e.key === "+" || e.key === "=") app.map.zoom(1.25);
    else if (e.key === "-") app.map.zoom(0.8);
    else if (e.key === "Escape") { if (app.ui.risk) app.showRisk(null); else if (app.ui.selected) app.select(null); }
  });
  window.addEventListener("beforeunload", (e) => { if (app.model?.dirty) e.preventDefault(); });
  window.addEventListener("resize", () => app.map.apply());
}

async function start() {
  wire();
  try {
    await app.reload();
    // A big system opens as its teams, so the whole loop is readable at once.
    const teams = app.model.workflow.groups.filter((g) => !g.parent);
    if (app.model.workflow.nodes.length > 30 && teams.length > 2) {
      app.ui.collapsed = new Set(teams.map((g) => g.id));
      app.render();
      app.toast("Teams are closed. Click one to open it.");
    }
    app.map.fit(0.78);
    document.body.classList.add("ready");
  } catch (error) {
    $("empty").hidden = false;
    $("empty").replaceChildren(h("h2", {}, "Marshal can't load this page"), h("p", {}, error.message));
  }
}

start();
