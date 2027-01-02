// Draws the map as SVG. All words from the project go in with textContent.

import { layout, NODE_W, NODE_H } from "./layout.js";
import { KINDS, OUTCOMES, edgeKey, worst } from "./model.js";

const SVG = "http://www.w3.org/2000/svg";

export function el(name, attrs = {}, ...children) {
  const node = document.createElementNS(SVG, name);
  for (const [k, v] of Object.entries(attrs)) if (v !== undefined && v !== null && v !== false) node.setAttribute(k, v);
  for (const child of children) if (child !== null && child !== undefined) node.append(child);
  return node;
}

// Characters that could make a label read as something else are shown as a space.
export const clean = (text) => String(text ?? "").replace(/[\u0000-\u001f\u007f-\u009f\u200b-\u200f\u2028-\u202e\u2060-\u2069\ufeff]|\p{Cf}/gu, " ");
const short = (text, n) => { const chars = [...clean(text)]; return chars.length > n ? `${chars.slice(0, n - 1).join("")}…` : chars.join(""); };

export class MapView {
  constructor(svg, { onSelect, onToggleGroup, onDelete }) {
    this.svg = svg;
    this.handlers = { onSelect, onToggleGroup, onDelete };
    this.root = el("g");
    svg.append(this.root);
    this.scale = 1; this.x = 0; this.y = 0;
    this.current = null;
    this.bindPointer();
    svg.addEventListener("keydown", (e) => this.key(e));
  }

  // What is actually drawn: a closed group stands in for everything in it.
  static visible(model, collapsed) {
    const shownAs = new Map();
    const nodes = [], seen = new Map();
    for (const n of model.workflow.nodes) {
      const path = model.groupPath(n.id);
      const closed = path.findIndex((g) => collapsed.has(g.id));
      if (closed >= 0) {
        const group = path[closed];
        const id = `group:${group.id}`;
        if (!seen.has(id)) {
          const node = { id, kind: "group", label: group.label || group.id, group: group.id, members: [],
            // A closed team needs no lane of its own, so closed teams sit in a row.
            lane: closed ? path[0].id : "", sub: closed ? path[closed - 1].id : "" };
          seen.set(id, node);
          nodes.push(node);
        }
        seen.get(id).members.push(n.id);
        shownAs.set(n.id, id);
      } else {
        nodes.push({ id: n.id, kind: n.kind, label: clean(n.label).trim() ? n.label : n.id, node: n,
          lane: path[0]?.id || "", sub: path.slice(1).map((g) => g.id).join("/") });
        shownAs.set(n.id, n.id);
      }
    }
    const edges = new Map();
    for (const e of model.workflow.edges) {
      const from = shownAs.get(e.from), to = shownAs.get(e.to);
      if (!from || !to || (from === to && e.from !== e.to)) continue;
      const key = `${from}->${to}`;
      if (!edges.has(key)) edges.set(key, { key, from, to, kind: e.kind || "next", label: e.label || "", real: [] });
      edges.get(key).real.push(e);
    }
    return { nodes, edges: [...edges.values()], shownAs };
  }

  // view: {model, collapsed, selected, outcomeOfNode, outcomeOfEdge, risk, focus, match}
  render(view) {
    const { model } = view;
    const shown = MapView.visible(model, view.collapsed);
    const placed = layout(shown.nodes, shown.edges);
    this.current = { ...shown, placed, view };
    const hadFocus = this.svg.contains(document.activeElement) ? document.activeElement.dataset.id : null;
    this.root.replaceChildren();

    const riskNodes = new Set((view.risk?.nodes || []).map((id) => shown.shownAs.get(id)));
    const riskEdges = new Set();
    for (const step of view.risk?.path || []) {
      const [a, b] = Array.isArray(step) ? step : [step.from, step.to];
      riskEdges.add(`${shown.shownAs.get(a)}->${shown.shownAs.get(b)}`);
    }
    const focus = view.focus ? new Set([...view.focus].map((id) => shown.shownAs.get(id))) : null;
    const lit = (id) => (view.risk ? riskNodes.has(id) : !focus || focus.has(id));
    const outcomes = new Map(shown.nodes.map((n) => [n.id,
      n.members ? worst(n.members.map((id) => view.outcomeOfNode(id))) : view.outcomeOfNode(n.id)]));

    const lanes = el("g"), lines = el("g"), marks = el("g"), boxes = el("g");
    this.root.append(lanes, lines, boxes, marks);
    this.drawGroups(lanes, model, shown, placed, view);

    for (const e of shown.edges) {
      const route = placed.routes.get(e.key);
      if (!route) continue;
      const risk = riskEdges.has(e.key);
      const dim = view.risk ? !risk : focus && !(focus.has(e.from) && focus.has(e.to));
      const group = el("g", { class: `edge ${e.kind}${risk ? " risk" : ""}${dim ? " dim" : ""}` });
      group.append(el("path", { d: route.d, class: "line" }));
      const [x, y] = route.end;
      group.append(el("path", { d: "M0 0 L-9 -5 L-9 5 Z", class: "head", transform: `translate(${x} ${y}) rotate(${route.angle})` }));
      if (e.label) {
        const label = el("text", { class: "edge-label" });
        label.textContent = short(e.label, 16);
        const probe = el("path", { d: route.d });
        this.svg.append(probe);
        const mid = probe.getPointAtLength(probe.getTotalLength() / 2);
        probe.remove();
        label.setAttribute("x", mid.x);
        label.setAttribute("y", mid.y - 6);
        group.append(label);
      }
      lines.append(group);
      const outcome = worst(e.real.map((r) => view.outcomeOfEdge(r)));
      if (outcome && outcome !== "allow") {
        const mark = this.mark(outcome);
        mark.setAttribute("transform", `translate(${x} ${y}) rotate(${route.angle}) translate(-19 0)`);
        if (dim) mark.classList.add("dim");
        marks.append(mark);
      }
    }

    const order = [...shown.nodes].sort((a, b) => {
      const p = placed.positions.get(a.id), q = placed.positions.get(b.id);
      return p.x - q.x || p.y - q.y;
    });
    let tabbed = order.some((n) => n.id === view.selected) ? view.selected : order.find((n) => n.kind === "start")?.id || order[0]?.id;
    for (const n of order) {
      const p = placed.positions.get(n.id);
      const box = this.drawNode(n, outcomes.get(n.id));
      box.setAttribute("transform", `translate(${p.x} ${p.y})`);
      if (!lit(n.id)) box.classList.add("dim");
      if (riskNodes.has(n.id)) box.classList.add("risk");
      if (n.id === view.selected) box.classList.add("selected");
      if (view.match && view.match.has(n.id)) box.classList.add("match");
      box.setAttribute("tabindex", n.id === tabbed ? "0" : "-1");
      boxes.append(box);
    }
    if (hadFocus) this.boxOf(hadFocus)?.focus({ preventScroll: true });
  }

  // The hold line a call has to stop at (asks a person), or the stop bar (refused).
  mark(outcome) {
    if (outcome === "require_approval") {
      return el("g", { class: "mark hold" },
        el("rect", { x: -7, y: -13, width: 16, height: 26, class: "backing" }),
        el("path", { d: "M3 -12 V12" }), el("path", { d: "M-3 -12 V12", "stroke-dasharray": "5 4" }));
    }
    return el("g", { class: "mark stop" },
      el("circle", { r: 10, class: "backing" }),
      el("path", { d: "M-4.5 -4.5 L4.5 4.5 M4.5 -4.5 L-4.5 4.5" }));
  }

  drawGroups(layer, model, shown, placed, view) {
    for (const lane of placed.lanes) {
      if (!lane.id) continue;
      const group = model.workflow.groups.find((g) => g.id === lane.id);
      layer.append(el("rect", { class: "lane", x: lane.x, y: lane.y, width: lane.w, height: lane.h, rx: 4 }));
      const closed = view.collapsed.has(lane.id);
      layer.append(this.groupToggle(group, lane.x + 14, lane.y + 24, closed));
    }
    for (const group of model.workflow.groups) {
      if (!group.parent || view.collapsed.has(group.id)) continue;
      const ids = model.members(group.id).map((id) => shown.shownAs.get(id));
      const spots = ids.map((id) => placed.positions.get(id)).filter(Boolean);
      if (!spots.length || ids.some((id) => id.startsWith("group:"))) continue;
      const x = Math.min(...spots.map((s) => s.x)) - 9, y = Math.min(...spots.map((s) => s.y)) - 9;
      const right = Math.max(...spots.map((s) => s.x + s.w)) + 9, bottom = Math.max(...spots.map((s) => s.y + s.h)) + 9;
      layer.append(el("rect", { class: "sublane", x, y, width: right - x, height: bottom - y, rx: 4 }));
      layer.append(this.groupToggle(group, x + 6, y - 4, false));
    }
  }

  groupToggle(group, x, y, closed) {
    const text = el("text", { class: "lane-label", x, y, tabindex: 0, role: "button",
      "aria-expanded": String(!closed), "data-group": group.id });
    text.textContent = `${closed ? "+" : "−"} ${short(group.label || group.id, 40)}`;
    const toggle = (e) => { e.stopPropagation(); this.handlers.onToggleGroup(group.id); };
    text.addEventListener("click", toggle);
    text.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); toggle(e); } });
    return text;
  }

  drawNode(n, outcome) {
    const w = NODE_W, h = NODE_H;
    const kind = n.kind;
    const count = n.members ? (this.current.view.risks || []).filter((r) => r.nodes.some((id) => n.members.includes(id))).length : 0;
    const words = kind === "group" ? `${n.members.length} steps${count ? `, ${count} risk${count === 1 ? "" : "s"}` : ""}` : KINDS[kind] || kind;
    const state = outcome ? OUTCOMES[outcome].toLowerCase() : "";
    const g = el("g", { class: `node ${kind}${outcome ? ` is-${outcome}` : ""}`, role: "button", "data-id": n.id,
      "aria-label": `${clean(n.label)}, ${words}${state ? `, ${state}` : ""}` });
    const title = el("title");
    title.textContent = clean(n.label);
    g.append(title);
    const shapes = {
      person: () => el("rect", { width: w, height: h, rx: h / 2 }),
      start: () => el("rect", { width: w, height: h, rx: h / 2 }),
      end: () => el("rect", { width: w, height: h, rx: h / 2 }),
      decision: () => el("path", { d: `M16 0 H${w - 16} L${w} ${h / 2} L${w - 16} ${h} H16 L0 ${h / 2} Z` }),
      model: () => el("path", { d: `M12 0 H${w - 12} L${w} 12 V${h - 12} L${w - 12} ${h} H12 L0 ${h - 12} V12 Z` }),
      data: () => el("path", { d: `M0 8 C0 -2 ${w} -2 ${w} 8 V${h - 8} C${w} ${h + 2} 0 ${h + 2} 0 ${h - 8} Z M0 8 C0 18 ${w} 18 ${w} 8` }),
      group: () => el("path", { d: `M0 0 H${w} V${h} H0 Z M5 -5 H${w + 5} V${h - 5}` }),
    };
    const shape = (shapes[kind] || (() => el("rect", { width: w, height: h, rx: 3 })))();
    shape.classList.add("shape");
    g.append(shape);
    const round = kind === "person" || kind === "start" || kind === "end";
    const left = round || kind === "decision" ? 26 : 16;
    if (outcome) g.append(el("rect", { class: "stripe", x: left - 12, y: 12, width: 5, height: h - 24, rx: 2 }));
    const label = el("text", { x: left, y: kind === "data" ? 33 : 24, class: "node-label" });
    label.textContent = short(n.label, round ? 19 : 21);
    const sub = el("text", { x: left, y: kind === "data" ? 49 : 43, class: "node-sub" });
    sub.textContent = state ? `${words}, ${state}` : words;
    g.append(label, sub);
    g.addEventListener("click", (e) => { e.stopPropagation(); if (!this.dragged) this.activate(n); });
    g.addEventListener("focus", () => {
      for (const other of this.root.querySelectorAll('.node[tabindex="0"]')) other.setAttribute("tabindex", "-1");
      g.setAttribute("tabindex", "0");
    });
    return g;
  }

  activate(n) {
    if (n.kind === "group") this.handlers.onToggleGroup(n.group);
    else this.handlers.onSelect(n.id);
  }

  boxOf(id) { return [...this.root.querySelectorAll(".node")].find((n) => n.dataset.id === id); }

  key(event) {
    const id = document.activeElement?.dataset?.id;
    if (!id || !this.current) return;
    const { edges, nodes, placed } = this.current;
    const node = nodes.find((n) => n.id === id);
    const at = placed.positions.get(id);
    let target;
    const nearest = (ids) => ids.map((i) => [i, placed.positions.get(i)]).filter(([, p]) => p)
      .sort((a, b) => Math.abs(a[1].y - at.y) - Math.abs(b[1].y - at.y))[0]?.[0];
    if (event.key === "ArrowRight") target = nearest(edges.filter((e) => e.from === id && e.to !== id).map((e) => e.to));
    else if (event.key === "ArrowLeft") target = nearest(edges.filter((e) => e.to === id && e.from !== id).map((e) => e.from));
    else if (event.key === "ArrowDown" || event.key === "ArrowUp") {
      const down = event.key === "ArrowDown" ? 1 : -1;
      target = [...placed.positions].filter(([i, p]) => i !== id && (p.y - at.y) * down > 1)
        .sort((a, b) => Math.abs(a[1].x - at.x) * 4 + Math.abs(a[1].y - at.y) - Math.abs(b[1].x - at.x) * 4 - Math.abs(b[1].y - at.y))[0]?.[0];
    } else if (event.key === "Enter" || event.key === " ") { event.preventDefault(); this.activate(node); return; }
    else if (event.key === "Delete" || event.key === "Backspace") { event.preventDefault(); this.handlers.onDelete(id); return; }
    else return;
    event.preventDefault();
    if (target) { this.reveal(target); this.boxOf(target)?.focus({ preventScroll: true }); }
  }

  // --- moving around ---------------------------------------------------------

  apply() { this.root.setAttribute("transform", `translate(${this.x} ${this.y}) scale(${this.scale})`); }
  size() { const r = this.svg.getBoundingClientRect(); return [r.width || 800, r.height || 600]; }

  fit(atLeast = 0.12) {
    if (!this.current) return;
    const [W, H] = this.size();
    const { width, height } = this.current.placed;
    const pad = 56;
    const scale = Math.min((W - pad) / (width + 40 || 1), (H - pad - 60) / (height || 1), 1.15);
    this.scale = Math.max(scale, atLeast);
    this.x = width * this.scale + pad > W ? 40 : (W - width * this.scale) / 2;
    this.y = height * this.scale + pad + 60 > H ? 52 : (H - 60 - height * this.scale) / 2;
    this.apply();
  }

  zoom(factor, cx, cy) {
    const [W, H] = this.size();
    cx ??= W / 2; cy ??= H / 2;
    const next = Math.min(2.5, Math.max(0.12, this.scale * factor));
    this.x = cx - (cx - this.x) * next / this.scale;
    this.y = cy - (cy - this.y) * next / this.scale;
    this.scale = next;
    this.apply();
  }

  center(ids, readable = true) {
    const spots = ids.map((id) => this.current.placed.positions.get(this.current.shownAs.get(id) || id)).filter(Boolean);
    if (!spots.length) return;
    const [W, H] = this.size();
    const x0 = Math.min(...spots.map((s) => s.x)), x1 = Math.max(...spots.map((s) => s.x + s.w));
    const y0 = Math.min(...spots.map((s) => s.y)), y1 = Math.max(...spots.map((s) => s.y + s.h));
    this.scale = Math.max(readable ? 0.6 : 0.12, Math.min((W - 120) / (x1 - x0), (H - 140) / (y1 - y0), Math.max(this.scale, 0.9), 1));
    this.x = W / 2 - (x0 + x1) / 2 * this.scale;
    this.y = H / 2 - (y0 + y1) / 2 * this.scale + 10;
    this.apply();
  }

  reveal(id) {
    const p = this.current.placed.positions.get(this.current.shownAs.get(id) || id);
    if (!p) return;
    const [W, H] = this.size();
    const sx = p.x * this.scale + this.x, sy = p.y * this.scale + this.y;
    if (sx < 20 || sy < 20 || sx + p.w * this.scale > W - 20 || sy + p.h * this.scale > H - 20) this.center([id]);
  }

  bindPointer() {
    const svg = this.svg;
    const down = new Map();
    let last = null;
    svg.addEventListener("wheel", (e) => {
      e.preventDefault();
      const r = svg.getBoundingClientRect();
      if (e.ctrlKey || e.metaKey) this.zoom(Math.exp(-e.deltaY * 0.01), e.clientX - r.left, e.clientY - r.top);
      else { this.x -= e.deltaX; this.y -= e.deltaY; this.apply(); }
    }, { passive: false });
    svg.addEventListener("pointerdown", (e) => {
      down.set(e.pointerId, [e.clientX, e.clientY]);
      this.dragged = false;
      last = null;
    });
    svg.addEventListener("pointermove", (e) => {
      const from = down.get(e.pointerId);
      if (!from) return;
      const now = [e.clientX, e.clientY];
      if (down.size === 2) {
        down.set(e.pointerId, now);
        const [a, b] = [...down.values()];
        const gap = Math.hypot(a[0] - b[0], a[1] - b[1]);
        const r = svg.getBoundingClientRect();
        if (last) this.zoom(gap / last, (a[0] + b[0]) / 2 - r.left, (a[1] + b[1]) / 2 - r.top);
        last = gap;
        this.dragged = true;
        return;
      }
      if (!this.dragged && Math.hypot(now[0] - from[0], now[1] - from[1]) < 4) return;
      if (!this.dragged) svg.setPointerCapture(e.pointerId);
      this.dragged = true;
      this.x += now[0] - from[0];
      this.y += now[1] - from[1];
      down.set(e.pointerId, now);
      this.apply();
    });
    for (const type of ["pointerup", "pointercancel"]) svg.addEventListener(type, (e) => down.delete(e.pointerId));
    svg.addEventListener("click", () => { if (!this.dragged) this.handlers.onSelect(null); });
  }
}
