/**
 * Framework-neutral HTTP shapes. Phase 0 found that AI Router, Recap and 1040
 * are Fastify 5 apps while the rest are Express 4, so the engine handles a
 * neutral request and thin adapters (express.ts, fastify.ts) translate.
 */

export interface HttpRequest {
  method: string;
  /** Path + query, e.g. "/auth/oidc/callback?code=..&state=..". */
  url: string;
  headers: Record<string, string | string[] | undefined>;
  /** Parsed body when the framework parsed it (JSON or urlencoded). */
  body?: unknown;
  ip?: string;
  /** Framework request/response objects, passed through to adapters. */
  raw: { req: unknown; res: unknown };
}

export interface HttpResponse {
  status: number;
  headers: Record<string, string>;
  body?: string | Buffer | Record<string, unknown> | unknown[];
  /**
   * Set-Cookie values the engine adds (1.0.28: the sign-in browser binding). Kept apart from
   * `headers` so a response can carry several, and so they are APPENDED to any cookie a session
   * adapter already wrote on the raw response. `sendHttpResponse` and the Fastify plugin emit them;
   * a product that writes an HttpResponse by hand must too.
   */
  cookies?: string[];
}

export function json(status: number, body: Record<string, unknown> | unknown[], headers: Record<string, string> = {}): HttpResponse {
  return { status, headers: { "content-type": "application/json; charset=utf-8", "cache-control": "no-store", ...headers }, body };
}

export function html(status: number, body: string, headers: Record<string, string> = {}): HttpResponse {
  return {
    status,
    headers: { "content-type": "text/html; charset=utf-8", "cache-control": "no-store", "x-frame-options": "DENY", ...headers },
    body,
  };
}

export function redirect(location: string, status = 302): HttpResponse {
  return { status, headers: { location, "cache-control": "no-store" }, body: "" };
}

export function header(req: HttpRequest, name: string): string | undefined {
  const v = req.headers[name.toLowerCase()];
  return Array.isArray(v) ? v[0] : v;
}

export function parseUrl(req: HttpRequest): { path: string; query: URLSearchParams } {
  const u = new URL(req.url, "http://local");
  return { path: u.pathname, query: u.searchParams };
}

/** Body as a flat string map (JSON object or urlencoded). */
export function formBody(req: HttpRequest): Record<string, string> {
  const b = req.body;
  if (!b) return {};
  if (typeof b === "string") return Object.fromEntries(new URLSearchParams(b));
  if (Buffer.isBuffer(b)) return Object.fromEntries(new URLSearchParams(b.toString("utf8")));
  if (typeof b === "object") {
    const out: Record<string, string> = {};
    for (const [k, v] of Object.entries(b as Record<string, unknown>)) if (v !== undefined && v !== null) out[k] = String(v);
    return out;
  }
  return {};
}

/** Public origin of this request, honouring proxy headers when trusted. */
export function requestOrigin(req: HttpRequest, trustProxy: boolean): string {
  const fwdProto = trustProxy ? header(req, "x-forwarded-proto")?.split(",")[0]?.trim() : undefined;
  const fwdHost = trustProxy ? header(req, "x-forwarded-host")?.split(",")[0]?.trim() : undefined;
  const host = fwdHost ?? header(req, "host") ?? "localhost";
  const proto = fwdProto ?? (host.startsWith("localhost") || host.startsWith("127.") ? "http" : "https");
  return `${proto}://${host}`;
}

/**
 * Is this request on https as far as the server can tell? A trusted X-Forwarded-Proto wins; else
 * the socket's own TLS. Undefined when neither is known (no proxy header and no socket to ask).
 */
export function requestIsHttps(req: HttpRequest, trustProxy: boolean): boolean | undefined {
  const fwdProto = trustProxy ? header(req, "x-forwarded-proto")?.split(",")[0]?.trim().toLowerCase() : undefined;
  if (fwdProto) return fwdProto === "https";
  const r = req.raw?.req as { socket?: { encrypted?: boolean }; raw?: { socket?: { encrypted?: boolean } } } | undefined;
  const sock = r?.socket ?? r?.raw?.socket;
  return sock ? sock.encrypted === true : undefined;
}

/** Only allow same-origin relative paths for post-login redirects. */
export function safeReturnTo(v: string | null | undefined, fallback = "/"): string {
  if (!v) return fallback;
  // Browsers drop tab/CR/LF anywhere in a URL and read "\" as "/", so "/\t/evil.example" or
  // "/\evil.example" would leave the origin: refuse every control character and every backslash.
  // eslint-disable-next-line no-control-regex
  if (/[\u0000-\u001f\u007f\\]/.test(v)) return fallback;
  if (!v.startsWith("/") || v.startsWith("//")) return fallback;
  return v;
}
