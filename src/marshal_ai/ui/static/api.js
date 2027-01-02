// The only place that talks to the server. The key lives in this tab's storage,
// which other ports on this computer can't read.

const fromAddress = new URLSearchParams(location.hash.slice(1)).get("key");
if (fromAddress) {
  sessionStorage.setItem("marshal-key", fromAddress);
  history.replaceState(null, "", location.pathname);
}
const key = sessionStorage.getItem("marshal-key") || "";

async function call(path, body) {
  let response;
  try {
    response = await fetch(path, body === undefined
      ? { headers: { "X-Marshal-Key": key } }
      : { method: "POST", headers: { "X-Marshal-Key": key, "Content-Type": "application/json" }, body: JSON.stringify(body) });
  } catch {
    throw new Error("Marshal is not running any more. Run marshal-ai ui again and use the new address.");
  }
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || `The request failed (${response.status}).`);
  return data;
}

export const api = {
  state: () => call("/api/state"),
  review: (body) => call("/api/review", body),
  answers: (body) => call("/api/answers", body),
  change: (body) => call("/api/change", body),
  export: (body) => call("/api/export", body),
  diff: (body) => call("/api/diff", body),
  save: (body) => call("/api/save", body),
};
