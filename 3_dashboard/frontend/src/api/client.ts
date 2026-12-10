let _csrfToken = "";

export function setCsrfToken(tok: string | null | undefined) {
  _csrfToken = tok || "";
}

export function getCsrfToken(): string {
  return _csrfToken;
}

export class ApiError extends Error {
  status: number;
  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

export async function apiFetch<T = any>(
  url: string,
  options: {
    method?: string;
    body?: any;
    isFormData?: boolean;
  } = {}
): Promise<T> {
  const method = (options.method || "GET").toUpperCase();
  const headers: Record<string, string> = {};
  if (method !== "GET" && method !== "HEAD" && _csrfToken) {
    headers["X-CSRF-Token"] = _csrfToken;
  }

  let bodyPayload: BodyInit | undefined;
  if (options.body !== undefined) {
    if (options.isFormData) {
      bodyPayload = options.body as FormData;
    } else {
      headers["Content-Type"] = "application/json";
      bodyPayload = JSON.stringify(options.body);
    }
  }

  const resp = await fetch(url, {
    method,
    headers,
    body: bodyPayload,
    credentials: "same-origin",
  });

  const ct = resp.headers.get("content-type") || "";
  let data: any = null;
  if (ct.includes("application/json")) {
    data = await resp.json().catch(() => null);
  } else {
    const txt = await resp.text().catch(() => "");
    data = txt ? { detail: txt } : null;
  }

  if (!resp.ok) {
    const msg =
      (data && (data.detail || data.error || data.message)) ||
      `Request failed (${resp.status})`;
    throw new ApiError(resp.status, typeof msg === "string" ? msg : JSON.stringify(msg));
  }
  return data as T;
}

export function fmtNum(n: number | null | undefined): string {
  return Number(n || 0).toLocaleString("en-US");
}

export function fmtPct(x: number | null | undefined, d = 2): string {
  if (x === null || x === undefined) return "—";
  return `${(x * 100).toFixed(d)}%`;
}

export function fmtDec(x: number | null | undefined, d = 4): string {
  if (typeof x !== "number") return "—";
  return x.toFixed(d);
}

export function fmtSize(n: number | null | undefined): string {
  let v = Number(n || 0);
  const units = ["B", "KB", "MB", "GB"];
  for (let i = 0; i < units.length; i++) {
    if (v < 1024 || i === units.length - 1) {
      return i === 0 ? `${Math.round(v)} B` : `${v.toFixed(1)} ${units[i]}`;
    }
    v /= 1024;
  }
  return "0 B";
}
