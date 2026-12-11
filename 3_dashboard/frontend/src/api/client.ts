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

export function apiUpload<T = any>(
  url: string,
  body: FormData,
  onProgress?: (pct: number, loaded: number, total: number) => void
): Promise<T> {
  return new Promise((resolve, reject) => {
    const xhr = new XMLHttpRequest();
    xhr.open("POST", url, true);
    xhr.withCredentials = true;
    xhr.timeout = 300_000;
    if (_csrfToken) {
      xhr.setRequestHeader("X-CSRF-Token", _csrfToken);
    }
    xhr.upload.onprogress = (evt) => {
      if (!onProgress) return;
      if (evt.lengthComputable && evt.total > 0) {
        const pct = Math.min(99, Math.max(0, Math.round((evt.loaded / evt.total) * 100)));
        onProgress(pct, evt.loaded, evt.total);
      }
    };
    xhr.onload = () => {
      let parsed: any = null;
      const txt = xhr.responseText || "";
      try {
        parsed = txt ? JSON.parse(txt) : null;
      } catch {
        parsed = txt ? { detail: txt } : null;
      }
      if (xhr.status >= 200 && xhr.status < 300) {
        onProgress?.(100, 1, 1);
        resolve(parsed as T);
        return;
      }
      const msg =
        (parsed && (parsed.detail || parsed.error || parsed.message)) ||
        `Upload failed (HTTP ${xhr.status || 0})`;
      reject(new ApiError(xhr.status, typeof msg === "string" ? msg : JSON.stringify(msg)));
    };
    xhr.onerror = () =>
      reject(new ApiError(0, "Network error during upload. Keep VPN active and retry."));
    xhr.ontimeout = () =>
      reject(new ApiError(0, "Upload timed out. Check your connection and retry."));
    xhr.onabort = () => reject(new ApiError(0, "Upload was cancelled."));
    xhr.send(body);
  });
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
