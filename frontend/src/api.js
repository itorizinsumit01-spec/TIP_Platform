export class ApiError extends Error {
  constructor(status, message) { super(message); this.status = status; }
}

export async function api(path, { method = "GET", body, params, raw } = {}) {
  const url = new URL(path, window.location.origin);
  for (const [k, v] of Object.entries(params || {})) {
    if (v === undefined || v === null || v === "" || (Array.isArray(v) && !v.length)) continue;
    url.searchParams.set(k, Array.isArray(v) ? v.join(",") : String(v));
  }
  const res = await fetch(url, {
    method,
    credentials: "same-origin",
    headers: { "X-Requested-With": "tip", ...(body ? { "Content-Type": "application/json" } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 401 && !path.includes("/auth/login")) window.dispatchEvent(new Event("tip:unauth"));
  if (!res.ok) {
    let message = res.statusText;
    try { message = (await res.json()).error || message; } catch { /* not JSON */ }
    throw new ApiError(res.status, message);
  }
  return raw ? res : res.json();
}

export async function download(path, body) {
  const res = await api(path, { method: "POST", body, raw: true });
  const blob = await res.blob();
  const match = /filename="?([^";]+)"?/.exec(res.headers.get("content-disposition") || "");
  const name = match ? match[1] : "tip-export";
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(a.href), 10000);
  return { name, count: res.headers.get("x-export-count"), ms: res.headers.get("x-export-ms") };
}

export function useStore(key, initial) {
  try {
    const saved = JSON.parse(localStorage.getItem(key));
    return saved ?? initial;
  } catch { return initial; }
}
export function saveStore(key, value) {
  try { localStorage.setItem(key, JSON.stringify(value)); } catch { /* storage can be unavailable */ }
}
