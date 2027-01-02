// Building HTML without ever parsing a string as HTML.

import { clean } from "./map.js";

export function h(tag, attrs = {}, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attrs || {})) {
    if (value === undefined || value === null || value === false) continue;
    if (name.startsWith("on")) node.addEventListener(name.slice(2), value);
    else if (name === "value" || name === "checked" || name === "selected" || name === "disabled") node[name] = value;
    else node.setAttribute(name, value === true ? "" : value);
  }
  for (const child of children.flat(Infinity)) {
    if (child === undefined || child === null || child === false) continue;
    node.append(typeof child === "string" || typeof child === "number" ? clean(child) : child);
  }
  return node;
}

// Text that must keep its line breaks (rules, diffs, code).
export function block(text, attrs = {}) {
  const pre = h("pre", { tabindex: "0", ...attrs });
  pre.textContent = String(text).split("\n").map(clean).join("\n");
  return pre;
}
