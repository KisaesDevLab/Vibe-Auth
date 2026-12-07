import { createHash } from "node:crypto";
import { jwtVerify, type JWTPayload } from "jose";
import { DEFAULT_IDP_TIMEOUT_MS, type ResolvedProvider } from "./discovery.js";
import { base64url } from "./pkce.js";

export interface TokenResponse {
  access_token: string;
  token_type: string;
  id_token?: string;
  refresh_token?: string;
  expires_in?: number;
  scope?: string;
}

export interface IdTokenClaims extends JWTPayload {
  nonce?: string;
  at_hash?: string;
  sid?: string;
  amr?: string[];
  email?: string;
  email_verified?: boolean;
  name?: string;
  preferred_username?: string;
  [k: string]: unknown;
}

export interface ExchangeOptions {
  provider: ResolvedProvider;
  clientId: string;
  clientSecret?: string;
  redirectUri: string;
  code: string;
  codeVerifier: string;
  fetch?: typeof fetch;
  /** Per attempt (1.0.30; default 15000, was 10000). */
  timeoutMs?: number;
  /**
   * Try once more when the token endpoint gave no answer: a connection error or a timeout
   * (1.0.30; default true). Never after an answer, OAuth error or not.
   */
  retry?: boolean;
  /** Wait before the retry, in ms (default 250). */
  retryDelayMs?: number;
}

/**
 * Why a token exchange failed (1.0.30):
 * - `timeout`: no complete answer within the timeout; the request may have reached the IdP.
 * - `network`: the connection failed (refused, reset, DNS) before any answer.
 * - `oauth`: the token endpoint answered with an OAuth error (`oauthError`, e.g. invalid_grant).
 * - `http`: the token endpoint answered with an HTTP error and no OAuth error code (e.g. a proxy 502).
 * - `invalid_response`: a 2xx answer that is not a token response.
 */
export type TokenExchangeFailure = "timeout" | "network" | "oauth" | "http" | "invalid_response";

export class TokenExchangeError extends Error {
  readonly kind: TokenExchangeFailure;
  readonly status?: number;
  readonly oauthError?: string;
  /** A second attempt was made (after a timeout or a connection error). */
  readonly retried: boolean;
  constructor(message: string, o: { kind: TokenExchangeFailure; status?: number; oauthError?: string; retried?: boolean; cause?: unknown }) {
    super(message, o.cause === undefined ? undefined : { cause: o.cause });
    this.name = "TokenExchangeError";
    this.kind = o.kind;
    this.status = o.status;
    this.oauthError = o.oauthError;
    this.retried = o.retried ?? false;
  }
  /** No answer came back from the identity provider (timeout or connection failure). */
  get noAnswer(): boolean {
    return this.kind === "timeout" || this.kind === "network";
  }
}

function errText(err: unknown): string {
  if (!(err instanceof Error)) return String(err);
  const cause = (err as Error & { cause?: unknown }).cause;
  const code = cause && typeof cause === "object" && "code" in cause ? String((cause as { code: unknown }).code) : undefined;
  return code ? `${err.message} (${code})` : err.message;
}

/**
 * Authorization-code exchange. The code is single-use, so a retry is only safe-ish: it is made
 * once, and only when the first request got no answer (connection error or timeout). If that
 * first request did reach the IdP and used the code, the retry is refused with invalid_grant; the
 * error then reports the ORIGINAL failure (the timeout), which is what actually went wrong.
 */
export async function exchangeCode(o: ExchangeOptions): Promise<TokenResponse> {
  try {
    return await exchangeOnce(o);
  } catch (first) {
    if (!(first instanceof TokenExchangeError) || !first.noAnswer || o.retry === false) throw first;
    await new Promise((r) => setTimeout(r, o.retryDelayMs ?? 250));
    try {
      return await exchangeOnce(o);
    } catch (second) {
      if (second instanceof TokenExchangeError && second.kind === "oauth" && second.oauthError === "invalid_grant") {
        throw new TokenExchangeError(
          `${first.message}; a retry was refused with invalid_grant, so the first request probably reached the identity provider and used the code`,
          { kind: first.kind, retried: true, cause: first },
        );
      }
      if (second instanceof TokenExchangeError) {
        throw new TokenExchangeError(second.noAnswer ? `${second.message} (also on a retry after: ${first.message})` : second.message, {
          kind: second.kind,
          status: second.status,
          oauthError: second.oauthError,
          retried: true,
          cause: second,
        });
      }
      throw second;
    }
  }
}

async function exchangeOnce(o: ExchangeOptions): Promise<TokenResponse> {
  const f = o.fetch ?? fetch;
  const timeoutMs = o.timeoutMs ?? DEFAULT_IDP_TIMEOUT_MS;
  const body = new URLSearchParams({
    grant_type: "authorization_code",
    code: o.code,
    redirect_uri: o.redirectUri,
    client_id: o.clientId,
    code_verifier: o.codeVerifier,
  });
  const headers: Record<string, string> = {
    "content-type": "application/x-www-form-urlencoded",
    accept: "application/json",
    ...o.provider.internalHeaders,
  };
  if (o.clientSecret) {
    headers.authorization = "Basic " + Buffer.from(`${encodeURIComponent(o.clientId)}:${encodeURIComponent(o.clientSecret)}`).toString("base64");
  }
  const ctrl = new AbortController();
  const t = setTimeout(() => ctrl.abort(), timeoutMs);
  const timedOut = () => new TokenExchangeError(`token endpoint did not answer within ${timeoutMs} ms`, { kind: "timeout" });
  try {
    let res: Response;
    try {
      res = await f(o.provider.tokenEndpoint, { method: "POST", headers, body, signal: ctrl.signal });
    } catch (err) {
      if (ctrl.signal.aborted) throw timedOut();
      throw new TokenExchangeError(`token endpoint unreachable: ${errText(err)}`, { kind: "network", cause: err });
    }
    let json: Record<string, unknown>;
    try {
      json = (await res.json()) as Record<string, unknown>;
    } catch (err) {
      // The answer started but did not finish in time: the request reached the IdP.
      if (ctrl.signal.aborted) throw timedOut();
      json = {};
      if (res.ok) throw new TokenExchangeError(`token endpoint ${res.status}: response is not JSON`, { kind: "invalid_response", status: res.status, cause: err });
    }
    if (!json || typeof json !== "object") json = {};
    if (!res.ok) {
      const oauthError = typeof json.error === "string" && json.error ? json.error : undefined;
      throw new TokenExchangeError(`token endpoint ${res.status}: ${String(json.error ?? "")} ${String(json.error_description ?? "")}`.trim(), {
        kind: oauthError ? "oauth" : "http",
        status: res.status,
        oauthError,
      });
    }
    if (typeof json.access_token !== "string") throw new TokenExchangeError("token response missing access_token", { kind: "invalid_response", status: res.status });
    return json as unknown as TokenResponse;
  } finally {
    clearTimeout(t);
  }
}

export interface ValidateIdTokenOptions {
  provider: ResolvedProvider;
  clientId: string;
  idToken: string;
  nonce: string;
  accessToken?: string;
  clockTolerance?: number;
}

/** Errors of a signing-key (JWKS) fetch that got no answer: worth one more try (1.0.30). */
const KEY_FETCH_NO_ANSWER = new Set(["ERR_JWKS_TIMEOUT", "ECONNREFUSED", "ECONNRESET", "ENOTFOUND", "EAI_AGAIN", "ETIMEDOUT", "EPIPE"]);

export function isKeyFetchNoAnswer(err: unknown): boolean {
  return !!err && typeof err === "object" && "code" in err && KEY_FETCH_NO_ANSWER.has(String((err as { code: unknown }).code));
}

/**
 * jwtVerify against the provider's remote key set, once more when fetching the keys timed out or
 * the connection failed (1.0.30). Fetching keys is a GET with no side effect, so retrying is safe.
 */
async function verifyWithKeys(token: string, provider: ResolvedProvider, options: Parameters<typeof jwtVerify>[2]) {
  try {
    return await jwtVerify(token, provider.jwks, options);
  } catch (err) {
    if (!isKeyFetchNoAnswer(err)) throw err;
    return await jwtVerify(token, provider.jwks, options);
  }
}

/** Validates iss/aud/exp/nonce/at_hash (Phase 2). Returns verified claims. */
export async function validateIdToken(o: ValidateIdTokenOptions): Promise<IdTokenClaims> {
  const { payload, protectedHeader } = await verifyWithKeys(o.idToken, o.provider, {
    issuer: [o.provider.issuer, o.provider.issuer.replace(/\/$/, "")],
    audience: o.clientId,
    clockTolerance: o.clockTolerance ?? 60,
    // Only asymmetric algorithms; never accept HS* or none.
    algorithms: ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"],
  });
  const claims = payload as IdTokenClaims;
  if (claims.nonce !== o.nonce) throw new Error("id_token nonce mismatch");
  if (!claims.sub) throw new Error("id_token missing sub");
  if (!claims.iat) throw new Error("id_token missing iat");
  if (Array.isArray(payload.aud) && payload.aud.length > 1 && payload.azp !== o.clientId) {
    throw new Error("id_token has multiple audiences but azp is not this client");
  }
  if (o.accessToken && claims.at_hash) {
    const expected = atHash(o.accessToken, protectedHeader.alg);
    if (expected !== claims.at_hash) throw new Error("id_token at_hash mismatch");
  }
  return claims;
}

export function atHash(accessToken: string, alg: string): string {
  const bits = /(\d{3})$/.exec(alg)?.[1] ?? "256";
  const hash = createHash(`sha${bits}`).update(accessToken).digest();
  return base64url(hash.subarray(0, hash.length / 2));
}

export interface UserInfo {
  sub: string;
  email?: string;
  email_verified?: boolean;
  name?: string;
  preferred_username?: string;
  [k: string]: unknown;
}

export async function fetchUserInfo(provider: ResolvedProvider, accessToken: string, f: typeof fetch = fetch, timeoutMs = DEFAULT_IDP_TIMEOUT_MS): Promise<UserInfo | null> {
  if (!provider.userinfoEndpoint) return null;
  // Bounded like the exchange (1.0.30): it used to wait as long as the IdP kept the connection open.
  const res = await f(provider.userinfoEndpoint, { headers: { authorization: `Bearer ${accessToken}`, accept: "application/json", ...provider.internalHeaders }, signal: AbortSignal.timeout(timeoutMs) });
  if (!res.ok) return null;
  return (await res.json()) as UserInfo;
}

/**
 * Back-channel logout token validation (OpenID Connect Back-Channel Logout 1.0 §2.6).
 * Returns { sub?, sid? }. Rejects tokens with a nonce or without the events claim.
 */
export async function validateLogoutToken(provider: ResolvedProvider, clientId: string, token: string, clockTolerance = 60) {
  const { payload } = await verifyWithKeys(token, provider, {
    issuer: [provider.issuer, provider.issuer.replace(/\/$/, "")],
    audience: clientId,
    clockTolerance,
    algorithms: ["RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "PS256", "PS384", "PS512"],
  });
  const p = payload as JWTPayload & { events?: Record<string, unknown>; sid?: string; nonce?: unknown };
  if (p.nonce !== undefined) throw new Error("logout token must not contain nonce");
  if (!p.events || !("http://schemas.openid.net/event/backchannel-logout" in p.events)) {
    throw new Error("logout token missing backchannel-logout event");
  }
  if (!p.sub && !p.sid) throw new Error("logout token must contain sub or sid");
  if (!p.iat) throw new Error("logout token missing iat");
  return { sub: p.sub, sid: p.sid, jti: p.jti };
}
