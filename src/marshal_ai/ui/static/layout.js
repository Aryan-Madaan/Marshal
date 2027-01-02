// Layered, left to right layout. Each team gets its own horizontal lane, so
// team boxes never overlap and the flow always reads the same way. No DOM here.

export const NODE_W = 184;
export const NODE_H = 58;
const COL_GAP = 52;
const ROW_GAP = 18;
const LANE_PAD = 20;
const LANE_LABEL = 28;
const LANE_GAP = 18;
const DUMMY_H = 14;

// nodes: [{id, lane: ""|groupId, sub: ""|subGroupId}]  edges: [{from, to, key}]
export function layout(nodes, edges) {
  const byId = new Map(nodes.map((n) => [n.id, { ...n, w: NODE_W, h: NODE_H, preds: [], succs: [] }]));
  const real = edges.filter((e) => byId.has(e.from) && byId.has(e.to) && e.from !== e.to);
  const back = findBackEdges(byId, real);
  const dag = real.map((e, i) => (back.has(i) ? { a: e.to, b: e.from, e, reversed: true } : { a: e.from, b: e.to, e }));
  rank(byId, dag);

  // Long links get a placeholder per column, so lines go between boxes, not through them.
  const all = new Map(byId);
  const chains = new Map();
  dag.forEach((d, i) => {
    const a = all.get(d.a), b = all.get(d.b);
    const chain = [d.a];
    for (let r = a.rank + 1; r < b.rank; r++) {
      const id = `\u0000${i}:${r}`;
      const owner = a.lane ? a : b;
      all.set(id, { id, rank: r, lane: owner.lane, sub: owner.sub, dummy: true, w: 0, h: DUMMY_H, preds: [], succs: [] });
      chain.push(id);
    }
    chain.push(d.b);
    for (let k = 1; k < chain.length; k++) {
      all.get(chain[k - 1]).succs.push(chain[k]);
      all.get(chain[k]).preds.push(chain[k - 1]);
    }
    chains.set(d.e.key, d.reversed ? chain.slice().reverse() : chain);
  });

  const lanes = orderLanes(all);
  const columns = [];
  for (const n of all.values()) (columns[n.rank] ||= []).push(n);
  for (let r = 0; r < columns.length; r++) columns[r] ||= [];
  const laneIndex = new Map(lanes.map((l, i) => [l, i]));
  orderColumns(all, columns, laneIndex);
  const boxes = place(all, columns, lanes, laneIndex);

  const positions = new Map();
  for (const n of all.values()) {
    n.x = n.rank * (NODE_W + COL_GAP);
    if (!n.dummy) positions.set(n.id, { x: n.x, y: n.y, w: n.w, h: n.h, rank: n.rank });
  }
  const routes = new Map();
  for (const e of real) {
    const chain = chains.get(e.key).map((id) => all.get(id));
    routes.set(e.key, route(chain));
  }
  for (const e of edges) {
    if (e.from === e.to && byId.has(e.from)) {
      const n = all.get(e.from);
      const x = n.x + NODE_W * 0.65, y = n.y;
      routes.set(e.key, { d: `M${x} ${y} C${x + 40} ${y - 44} ${x - 60} ${y - 44} ${x - 24} ${y - 1}`, end: [x - 24, y - 1], angle: 55 });
    }
  }
  const width = columns.length ? columns.length * (NODE_W + COL_GAP) - COL_GAP : 0;
  const height = boxes.length ? boxes[boxes.length - 1].y + boxes[boxes.length - 1].h : 0;
  for (const b of boxes) { b.x = -LANE_PAD; b.w = width + 2 * LANE_PAD; }
  return { positions, routes, lanes: boxes, width, height };
}

function findBackEdges(byId, edges) {
  const out = new Map([...byId.keys()].map((id) => [id, []]));
  const incoming = new Set();
  edges.forEach((e, i) => { out.get(e.from).push([e.to, i]); incoming.add(e.to); });
  const roots = [...byId.keys()].sort((a, b) =>
    (byId.get(b).kind === "start") - (byId.get(a).kind === "start") || incoming.has(a) - incoming.has(b));
  const state = new Map();
  const back = new Set();
  for (const root of roots) {
    if (state.has(root)) continue;
    const stack = [[root, 0]];
    state.set(root, 1);
    while (stack.length) {
      const top = stack[stack.length - 1];
      const next = out.get(top[0])[top[1]++];
      if (!next) { state.set(top[0], 2); stack.pop(); continue; }
      const [to, i] = next;
      if (state.get(to) === 1) back.add(i);
      else if (!state.has(to)) { state.set(to, 1); stack.push([to, 0]); }
    }
  }
  return back;
}

function rank(byId, dag) {
  const out = new Map([...byId.keys()].map((id) => [id, []]));
  const waiting = new Map([...byId.keys()].map((id) => [id, 0]));
  for (const d of dag) { out.get(d.a).push(d.b); waiting.set(d.b, waiting.get(d.b) + 1); }
  const queue = [...byId.keys()].filter((id) => !waiting.get(id));
  for (const n of byId.values()) n.rank = 0;
  const order = [];
  while (queue.length) {
    const id = queue.shift();
    order.push(id);
    for (const to of out.get(id)) {
      byId.get(to).rank = Math.max(byId.get(to).rank, byId.get(id).rank + 1);
      waiting.set(to, waiting.get(to) - 1);
      if (!waiting.get(to)) queue.push(to);
    }
  }
  // A step nothing leads to sits just before what it leads to, not at the far left.
  const led = new Set(dag.map((d) => d.b));
  for (const id of order.reverse()) {
    if (led.has(id) || !out.get(id).length || byId.get(id).kind === "start") continue;
    byId.get(id).rank = Math.max(0, Math.min(...out.get(id).map((to) => byId.get(to).rank)) - 1);
  }
}

function orderLanes(all) {
  const weight = new Map(), first = new Map();
  for (const n of all.values()) {
    first.set(n.lane, Math.min(first.get(n.lane) ?? Infinity, n.rank));
    for (const s of n.succs) {
      const other = all.get(s).lane;
      if (other === n.lane) continue;
      for (const [a, b] of [[n.lane, other], [other, n.lane]]) {
        const row = weight.get(a) || weight.set(a, new Map()).get(a);
        row.set(b, (row.get(b) || 0) + 1);
      }
    }
  }
  const left = new Set(first.keys());
  const done = [];
  while (left.size) {
    let best = null, score = -1;
    for (const lane of left) {
      let s = 0;
      done.forEach((d, i) => { s += (weight.get(lane)?.get(d) || 0) * (i + 1) / done.length; });
      if (s > score || (s === score && first.get(lane) < first.get(best))) { best = lane; score = s; }
    }
    done.push(best);
    left.delete(best);
  }
  return done;
}

function orderColumns(all, columns, laneIndex) {
  const pos = new Map();
  const key = (n) => laneIndex.get(n.lane);
  const index = (col) => col.forEach((n, i) => pos.set(n.id, laneIndex.get(n.lane) * 1000 + i));
  for (const col of columns) { col.sort((a, b) => key(a) - key(b)); index(col); }
  for (let sweep = 0; sweep < 8; sweep++) {
    const forward = sweep % 2 === 0;
    const order = forward ? columns : [...columns].reverse();
    for (const col of order) {
      for (const n of col) {
        const near = (forward ? n.preds : n.succs).map((id) => pos.get(id));
        n.bary = near.length ? near.reduce((a, b) => a + b, 0) / near.length : pos.get(n.id);
      }
      col.sort((a, b) => key(a) - key(b) || a.sub.localeCompare(b.sub) || a.bary - b.bary);
      index(col);
    }
  }
}

function place(all, columns, lanes, laneIndex) {
  const boxes = [];
  const inner = lanes.map((lane) => {
    let tallest = 0;
    for (const col of columns) {
      const mine = col.filter((n) => n.lane === lane);
      tallest = Math.max(tallest, mine.reduce((sum, n) => sum + n.h + ROW_GAP, -ROW_GAP));
    }
    return tallest;
  });
  let y = 0;
  lanes.forEach((lane, i) => {
    const label = lane ? LANE_LABEL : 0;
    const h = inner[i] + label + 2 * LANE_PAD;
    boxes.push({ id: lane, y, h, top: y + label + LANE_PAD, bottom: y + h - LANE_PAD });
    y += h + LANE_GAP;
  });
  const slices = columns.map((col) => lanes.map((lane) => col.filter((n) => n.lane === lane)));
  slices.forEach((col) => col.forEach((mine, i) => {
    let at = boxes[i].top;
    for (const n of mine) { n.y = at; at += n.h + ROW_GAP; }
  }));
  // Move each box towards what it connects to, keeping the order and the lane.
  for (let sweep = 0; sweep < 10; sweep++) {
    const forward = sweep % 2 === 0;
    const order = forward ? slices : [...slices].reverse();
    for (const col of order) {
      col.forEach((mine, i) => {
        if (!mine.length) return;
        const want = mine.map((n) => {
          let near = (forward ? n.preds : n.succs);
          if (!near.length) near = forward ? n.succs : n.preds;
          if (!near.length) return n.y;
          const centres = near.map((id) => all.get(id).y + all.get(id).h / 2).sort((a, b) => a - b);
          const m = Math.floor(centres.length / 2);
          const mid = centres.length % 2 ? centres[m] : (centres[m - 1] + centres[m]) / 2;
          return mid - n.h / 2;
        });
        let at = boxes[i].top;
        mine.forEach((n, k) => { n.y = Math.max(at, want[k]); at = n.y + n.h + ROW_GAP; });
        let limit = boxes[i].bottom;
        for (let k = mine.length - 1; k >= 0; k--) {
          mine[k].y = Math.min(mine[k].y, limit - mine[k].h);
          limit = mine[k].y - ROW_GAP;
        }
      });
    }
  }
  return boxes;
}

// A smooth line through the placeholders, from one box's side to the next.
function route(chain) {
  const forward = chain[chain.length - 1].x >= chain[0].x;
  const points = [];
  chain.forEach((n, i) => {
    const y = n.y + n.h / 2;
    if (n.dummy) points.push([n.x, y], [n.x + NODE_W, y]);
    else if (i === 0) points.push([forward ? n.x + NODE_W : n.x, y]);
    else points.push([forward ? n.x : n.x + NODE_W, y]);
  });
  if (!forward) {
    for (let i = 1; i < points.length - 2; i += 2) [points[i], points[i + 1]] = [points[i + 1], points[i]];
  }
  let d = `M${points[0][0]} ${points[0][1]}`;
  for (let i = 1; i < points.length; i++) {
    const [ax, ay] = points[i - 1], [bx, by] = points[i];
    if (ay === by) d += ` L${bx} ${by}`;
    else {
      const mid = (ax + bx) / 2;
      d += ` C${mid} ${ay} ${mid} ${by} ${bx} ${by}`;
    }
  }
  return { d, end: points[points.length - 1], angle: forward ? 0 : 180 };
}
