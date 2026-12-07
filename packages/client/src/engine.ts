import type {
  AuditSink,
  IdentityStore,
  RevocationList,
  SecretWrap,
  SessionAdapter,
  SessionIdentity,
  SettingsStore,
  StoredAuthSettings,
  TenantResolver,
  UserAdapter,
  VibeUser,
} from "./adapters/types.js";
import { SINGLE_TENANT } from "./adapters/types.js";
import { MemoryIdentityStore } from "./adapters/memory.js";
import { consoleAuditSink, makeAudit, type Audit } from "./audit.js";
import { AUTH_MODES, defaultBreakglassEmail, loadEnvConfig, loopbackPortPredicate, unmappedDefaultGroups, type AuthMode, type EffectiveConfig, type EnvConfig, type OidcConfig, type RoleVocabulary } from "./config.js";
import { DEFAULT_IDP_TIMEOUT_MS, discover, discoveryFetchUrl, type ResolvedProvider } from "./discovery.js";
import { createHash, timingSafeEqual } from "node:crypto";
import { formBody, header, html, json, parseUrl, redirect, requestIsHttps, requestOrigin, safeReturnTo, type HttpRequest, type HttpResponse } from "./http.js";
import { linkOrProvision } from "./identity.js";
import { LOGIN_ERROR_IDP_UNREACHABLE, LOGIN_ERROR_PARAM } from "./login-error.js";
import { idpUnavailablePage, loggedOutPage, loginErrorPage, loopbackHandoffPage, testResultPage } from "./pages.js";
import { MemoryExchangeStore, MemoryPendingLoginStore, PENDING_TTL_MS, base64url, codeChallengeS256, newPendingLogin, randomToken, type PendingLogin, type PendingLoginStore } from "./pkce.js";
import { amrSatisfiesMfa, resolveRole } from "./roles.js";
import { MemorySettingsStore, envManaged, ignoredStoredConnection, modeManaged, plaintextSecretWrap, resolveEffectiveConfig } from "./settings.js";
import { TokenExchangeError, exchangeCode, fetchUserInfo, isKeyFetchNoAnswer, validateIdToken, validateLogoutToken, type IdTokenClaims } from "./tokens.js";

export interface Logger {
  info(msg: string, meta?: Record<string, unknown>): void;
  warn(msg: string, meta?: Record<string, unknown>): void;
  error(msg: string, meta?: Record<string, unknown>): void;
}

export interface VibeAuthOptions {
  product: { slug: string; name: string; roles: RoleVocabulary };
  users: UserAdapter;
  session: SessionAdapter;
  identities?: IdentityStore;
  settings?: SettingsStore;
  secretWrap?: SecretWrap;
  audit?: AuditSink;
  revocations?: RevocationList;
  pending?: PendingLoginStore;
  tenants?: TenantResolver;
  env?: NodeJS.ProcessEnv;
  /** Path prefix the product mounts the SPA/API under (e.g. "/tb"); auth routes live at `${basePath}/auth/...`. */
  basePath?: string;
  /** Where the product's login page lives (relative to basePath). */
  loginPath?: string;
  /** Hidden break-glass local login page (relative to basePath). */
  breakglassLoginPath?: string;
  /**
   * The break-glass account's email, for products that sign people in by email. Pass the same
   * constant the UserAdapter uses. Default: VIBE_BREAKGLASS_EMAIL, else `<username>@vibe-auth.local`.
   * `localLoginAllowed` and `afterLocalLogin` accept it exactly as they accept the username, so an
   * email-login product no longer has to map the address back to keep the break-glass audit event.
   */
  breakglassEmail?: string;
  /** Public URL override; otherwise derived from VIBE_OIDC_PUBLIC_URL or the request. */
  publicUrl?: string;
  trustProxy?: boolean;
  /** Returns the current admin's user id or null. Defaults to session.currentUserId + role check. */
  authorizeAdmin?: (req: HttpRequest) => Promise<{ userId: string } | null>;
  /** Re-evaluate role from claims on every login (default true). */
  syncRoles?: boolean;
  /** Post-login redirect when none was requested. */
  defaultReturnTo?: string;
  logger?: Logger;
  fetch?: typeof fetch;
  /** Minutes a successful test login stays valid for the oidc_only guard (default 60). */
  testLoginValidityMinutes?: number;
  /**
   * Step-up re-authentication (1.0.8): how old the ID token's `auth_time` may be, in seconds,
   * for `/auth/oidc/start?reauth=1` to count as a fresh re-authentication (default 120).
   */
  reauthMaxAgeSeconds?: number;
  /**
   * How long a back-channel logout for the session that started a step-up or Test connection is
   * held (1.0.21; default: the pending-login lifetime, 5 minutes). Tests shorten it.
   */
  reauthHoldMs?: number;
  /**
   * Step-up (`reauth=1`) asks for a new sign-in unless the last one was within this many seconds
   * (1.0.21; default 90, minimum 1). Sent to the IdP as `max_age`; the callback refuses a sign-in
   * older than the step-up's start by more than this.
   */
  reauthPromptMaxAgeSeconds?: number;
  /**
   * `Secure` flag of the sign-in cookie (1.0.28, login CSRF). Default: on when the callback URL is
   * https and the start request did not arrive over plain http (a trusted X-Forwarded-Proto, else
   * the socket). Pass the product's own switch (e.g. `cookiesAreSecure()`) to match its cookies.
   */
  loginCookieSecure?: boolean | ((req: HttpRequest) => boolean);
  /**
   * Refuse a sign-in whose ID token resolves to no role, even for a user already linked or found by
   * email (1.0.28; default false). Off, such a user keeps the role stored in the product, which is
   * what products want (owner 2026-12-06). The broker's admin console turns it on, so membership of
   * an admin group is required at every sign-in.
   */
  requireResolvedRole?: boolean;
  /**
   * Milliseconds to wait for the identity provider on the sign-in path: the token exchange and the
   * signing-key (JWKS) fetch (1.0.29). Default: VIBE_OIDC_TIMEOUT_MS, else 15000 (was 10000 for
   * the exchange and 5000 for the keys). The exchange is tried once more when it got no answer.
   */
  idpTimeoutMs?: number;
  /**
   * Reachability probe (1.0.29): `/auth/status` and `/auth/oidc/start` check that the identity
   * provider answers its discovery document, rather than trusting a discovery cached for hours.
   * Timeout of one probe in ms (default 2000).
   */
  idpProbeTimeoutMs?: number;
  /** How long a successful probe is reused, in ms (default 30000; a failed one at most 5000). */
  idpProbeCacheMs?: number;
  /**
   * What `/auth/oidc/start` answers when the identity provider cannot be reached (1.0.29).
   * "redirect" (default): back to the login page with `?vibe_auth_error=idp_unreachable`, which
   * `LoginPanel` shows. "page": the package's own "<IdP> is unavailable" page (503), as before.
   * Step-up, Test connection and desktop (loopback) sign-ins always get a page.
   */
  idpUnavailable?: "redirect" | "page";
}


/** Name prefix of the per-sign-in cookie that binds a callback to the browser that started it (1.0.28). */
export const LOGIN_COOKIE_PREFIX = "vibe_auth_login_";

/**
 * Step-up asks for a new sign-in unless the last one was within this many seconds (owner
 * 2026-11-10: 90): sent as `max_age` with `reauth=1`, and the most a sign-in may predate the
 * step-up's start and still count. Never 0 (authentik reads max_age=0 as unset). 1.0.21.
 */
export const REAUTH_PROMPT_MAX_AGE_SECONDS = 90;

/** A back-channel logout held while the browser that holds `sid` re-signs-in (1.0.21). */
interface ReauthHold {
  state: string;
  sid: string;
  issuer: string;
  subject: string;
  expiresAt: number;
  held?: { sub?: string; sid: string; at: Date };
  timer?: NodeJS.Timeout;
}

export interface AuthStatus {
  mode: AuthMode;
  product: string;
  oidc: { enabled: boolean; idpName: string; reachable: boolean; lastError?: string; issuer?: string; startPath: string };
  localLoginVisible: boolean;
  breakglassPath: string;
}

interface LoopbackSession {
  challenge?: string;
  user: VibeUser;
  identity: SessionIdentity;
}

const DEFAULT_LOGGER: Logger = {
  info: (m, meta) => console.log(JSON.stringify({ level: "info", msg: m, ...meta })),
  warn: (m, meta) => console.warn(JSON.stringify({ level: "warn", msg: m, ...meta })),
  error: (m, meta) => console.error(JSON.stringify({ level: "error", msg: m, ...meta })),
};

export class VibeAuth {
  readonly product: VibeAuthOptions["product"];
  readonly users: UserAdapter;
  readonly session: SessionAdapter;
  readonly identities: IdentityStore;
  readonly settingsStore: SettingsStore;
  readonly secretWrap: SecretWrap;
  readonly revocations?: RevocationList;
  readonly tenants: TenantResolver;
  readonly audit: Audit;
  readonly log: Logger;
  readonly basePath: string;
  readonly loginPath: string;
  readonly breakglassLoginPath: string;

  private env: EnvConfig;
  private cfg: EffectiveConfig;
  private provider: ResolvedProvider | null = null;
  private lastError: string | undefined;
  private discoveryTimer: NodeJS.Timeout | null = null;
  private discovering: Promise<ResolvedProvider | null> | null = null;
  /** Last reachability probe of the discovered provider (1.0.29). */
  private probe: { ok: boolean; at: number; error?: string } | null = null;
  private probing: Promise<void> | null = null;
  private backoffMs = 5000;
  private started = false;
  private pending: PendingLoginStore;
  private loopback = new MemoryExchangeStore<LoopbackSession>();
  private seenJti = new Map<string, number>();
  /** Back-channel logouts held during a re-sign-in, by the OP `sid` they name (1.0.21). */
  private holds = new Map<string, ReauthHold>();
  /** Old OP sids whose product session moved to a new sid: a late logout for them ends nothing else. */
  private superseded = new Map<string, number>();
  private loopbackPortOk: (p: number) => boolean;
  private fetchImpl: typeof fetch;
  private opts: VibeAuthOptions;

  constructor(opts: VibeAuthOptions) {
    this.opts = opts;
    this.product = opts.product;
    this.users = opts.users;
    this.session = opts.session;
    this.identities = opts.identities ?? new MemoryIdentityStore();
    this.settingsStore = opts.settings ?? new MemorySettingsStore();
    this.log = opts.logger ?? DEFAULT_LOGGER;
    this.secretWrap = opts.secretWrap ?? plaintextSecretWrap((m) => this.log.warn(m));
    this.revocations = opts.revocations;
    this.tenants = opts.tenants ?? SINGLE_TENANT;
    this.audit = makeAudit(opts.audit ?? consoleAuditSink);
    this.basePath = (opts.basePath ?? "").replace(/\/+$/, "");
    this.loginPath = this.basePath + (opts.loginPath ?? "/login");
    this.breakglassLoginPath = this.basePath + (opts.breakglassLoginPath ?? "/login/local");
    this.pending = opts.pending ?? new MemoryPendingLoginStore();
    this.env = loadEnvConfig(opts.env ?? process.env);
    this.loopbackPortOk = loopbackPortPredicate(this.env.VIBE_OIDC_LOOPBACK_PORTS);
    this.fetchImpl = opts.fetch ?? fetch;
    this.cfg = {
      mode: this.env.VIBE_AUTH_MODE,
      oidc: null,
      breakglassUsername: this.env.VIBE_BREAKGLASS_USERNAME,
      breakglassEmail: (opts.breakglassEmail ?? this.env.VIBE_BREAKGLASS_EMAIL ?? defaultBreakglassEmail(this.env.VIBE_BREAKGLASS_USERNAME)).toLowerCase(),
    };
  }

  // ---------------------------------------------------------------- lifecycle

  /**
   * Resolve config and begin discovery. Never throws for IdP problems (§2.8);
   * throws only for the startup refusal: oidc_only without a break-glass user.
   */
  async start(): Promise<void> {
    await this.reloadConfig();
    // D35: say so when a value saved on the settings page no longer applies.
    const ignored = ignoredStoredConnection(this.env, await this.settingsStore.get());
    if (ignored.length) {
      const what = ignored.includes("mode") ? "VIBE_OIDC_CLIENT_ID and VIBE_AUTH_MODE" : "VIBE_OIDC_CLIENT_ID";
      this.log.warn(`vibe-auth: the environment sets ${what}, so these values saved on the settings page are ignored (the next settings save removes them)`, { ignored });
    }
    if (this.cfg.mode === "oidc_only") {
      const bg = await this.users.findByUsername(this.cfg.breakglassUsername);
      if (!bg || !bg.active) {
        throw new Error(
          `vibe-auth: VIBE_AUTH_MODE=oidc_only but break-glass user "${this.cfg.breakglassUsername}" does not exist or is inactive. ` +
            `Run "npx vibe-auth breakglass ensure" or set VIBE_AUTH_MODE=both.`,
        );
      }
    }
    // A product that relies on the package's default role map gets no role for a group its
    // vocabulary cannot express (the map no longer guesses). Say so once, at boot.
    const roles = this.product.roles;
    if (!roles.defaultRoleMap && !this.env.VIBE_OIDC_ROLE_MAP) {
      const unmapped = unmappedDefaultGroups(roles.roles, roles.adminRole);
      if (unmapped.length) this.log.warn("vibe-auth: no product role for these Vibe groups; members get no role from them. Pass product.roles.defaultRoleMap or set VIBE_OIDC_ROLE_MAP.", { unmapped, roles: [...roles.roles] });
    }
    this.started = true;
    if (this.cfg.oidc) this.discovery = this.ensureProvider().then(() => undefined, () => undefined);
  }

  private discovery: Promise<void> | null = null;

  /**
   * Resolves once the first discovery attempt has finished (successfully or not); `start()`
   * deliberately does not wait for it. Returns whether the identity provider is reachable. Use it
   * before logging "identity provider reachable/unreachable" at boot, and in tests.
   */
  async ready(): Promise<boolean> {
    if (this.discovery) await this.discovery;
    return !!this.provider;
  }

  stop(): void {
    if (this.discoveryTimer) clearTimeout(this.discoveryTimer);
    this.discoveryTimer = null;
    this.started = false;
  }

  async reloadConfig(): Promise<EffectiveConfig> {
    const stored = await this.settingsStore.get();
    const publicBase = this.publicBase();
    this.cfg = await resolveEffectiveConfig({
      env: this.env,
      stored,
      vocabulary: this.product.roles,
      secretWrap: this.secretWrap,
      publicBase,
      breakglassEmail: this.opts.breakglassEmail,
    });
    // Config changed → drop the cached provider so discovery re-runs against the new issuer.
    if (this.provider && this.cfg.oidc && this.provider.issuer !== this.cfg.oidc.issuer) this.provider = null;
    if (!this.cfg.oidc) this.provider = null;
    if (!this.provider) this.probe = null;
    return this.cfg;
  }

  get config(): EffectiveConfig {
    return this.cfg;
  }

  get mode(): AuthMode {
    return this.cfg.mode;
  }

  /**
   * Discovered, and the last reachability probe (if any) succeeded. Synchronous: the probe itself
   * runs on `/auth/status`, `/auth/oidc/start` and `checkIdpReachable()` (1.0.29).
   */
  get idpReachable(): boolean {
    return this.provider !== null && this.probe?.ok !== false;
  }

  /**
   * Is the identity provider answering right now? Asks its discovery document (through the
   * internal base) with a short timeout, at most once per `idpProbeCacheMs` (1.0.29). Never
   * throws. Before discovery has succeeded it is false without a request: start and the
   * rediscovery timer own that.
   */
  async checkIdpReachable(): Promise<boolean> {
    const oidc = this.cfg.oidc;
    if (!oidc || !this.provider) return false;
    const cacheMs = this.opts.idpProbeCacheMs ?? 30_000;
    // A failure is re-checked sooner, so a recovered IdP is not reported down for long.
    const ttl = this.probe?.ok === false ? Math.min(cacheMs, 5_000) : cacheMs;
    if (this.probe && Date.now() - this.probe.at < ttl) return this.idpReachable;
    if (!this.probing) this.probing = this.runProbe(oidc).finally(() => (this.probing = null));
    await this.probing;
    return this.idpReachable;
  }

  private async runProbe(oidc: OidcConfig): Promise<void> {
    const provider = this.provider;
    if (!provider) return;
    const timeoutMs = this.opts.idpProbeTimeoutMs ?? 2_000;
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), timeoutMs);
    let error: string | undefined;
    try {
      const res = await this.fetchImpl(discoveryFetchUrl(oidc.issuer, oidc.internalBase), {
        signal: ctrl.signal,
        headers: { accept: "application/json", ...provider.internalHeaders },
      });
      await res.body?.cancel().catch(() => undefined);
      if (!res.ok) error = `discovery HTTP ${res.status}`;
    } catch (err) {
      error = ctrl.signal.aborted ? `no answer within ${timeoutMs} ms` : err instanceof Error ? err.message : String(err);
    } finally {
      clearTimeout(t);
    }
    // Config changed while probing: this answer is about another provider.
    if (this.provider !== provider) return;
    const wasOk = this.probe?.ok !== false;
    this.probe = { ok: !error, at: Date.now(), error };
    if (error) {
      this.lastError = `identity provider unreachable: ${error}`;
      if (wasOk) {
        this.log.warn("vibe-auth: identity provider stopped answering", { issuer: oidc.issuer, error });
        await this.audit("vibe.auth.idp.unreachable", { issuer: oidc.issuer, error, via: "probe" });
      }
    } else if (!wasOk) {
      this.lastError = undefined;
      this.log.info("vibe-auth: identity provider answering again", { issuer: oidc.issuer });
    }
  }

  /** Server-to-server wait on the sign-in path (token exchange, JWKS): option, env, default 15 s. */
  private idpTimeoutMs(): number {
    return this.opts.idpTimeoutMs ?? this.env.VIBE_OIDC_TIMEOUT_MS ?? DEFAULT_IDP_TIMEOUT_MS;
  }

  /**
   * The product's public base INCLUDING its path prefix (what the broker registers as
   * baseUrl and builds redirect URIs from), e.g. https://firm.example/tb. Not combined
   * with basePath — VIBE_OIDC_PUBLIC_URL already carries it.
   */
  private publicBase(): string | undefined {
    const base = this.opts.publicUrl ?? this.env.VIBE_OIDC_PUBLIC_URL;
    return base ? base.replace(/\/+$/, "") : undefined;
  }

  /** Discovery with retry/backoff; resolves null when the IdP is unreachable. */
  private ensureProvider(): Promise<ResolvedProvider | null> {
    if (this.provider) return Promise.resolve(this.provider);
    if (!this.cfg.oidc) return Promise.resolve(null);
    if (this.discovering) return this.discovering;
    const oidc = this.cfg.oidc;
    this.discovering = (async () => {
      try {
        const p = await discover({ issuer: oidc.issuer, internalBase: oidc.internalBase, fetch: this.fetchImpl, jwksTimeoutMs: this.idpTimeoutMs() });
        this.provider = p;
        this.probe = { ok: true, at: Date.now() };
        this.lastError = undefined;
        this.backoffMs = 5000;
        this.log.info("vibe-auth: identity provider discovered", { issuer: p.issuer });
        // Refresh discovery periodically (keys/endpoints may rotate).
        this.scheduleRediscovery(6 * 60 * 60_000);
        return p;
      } catch (err) {
        const message = err instanceof Error ? err.message : String(err);
        this.lastError = message;
        this.log.warn("vibe-auth: identity provider unreachable", { issuer: oidc.issuer, error: message, retryInMs: this.backoffMs });
        await this.audit("vibe.auth.idp.unreachable", { issuer: oidc.issuer, error: message });
        this.scheduleRediscovery(this.backoffMs);
        this.backoffMs = Math.min(this.backoffMs * 2, 5 * 60_000);
        return null;
      } finally {
        this.discovering = null;
      }
    })();
    return this.discovering;
  }

  private scheduleRediscovery(ms: number) {
    if (!this.started) return;
    if (this.discoveryTimer) clearTimeout(this.discoveryTimer);
    this.discoveryTimer = setTimeout(() => {
      this.provider = null;
      void this.ensureProvider();
    }, ms);
    this.discoveryTimer.unref?.();
  }

  // ---------------------------------------------------------------- product helpers

  /** Is this login identifier the break-glass account? Matches the username or its email, case-insensitively. */
  isBreakglassIdentifier(identifier: string | undefined | null): boolean {
    const id = (identifier ?? "").trim().toLowerCase();
    return !!id && (id === this.cfg.breakglassUsername.toLowerCase() || id === this.cfg.breakglassEmail);
  }

  /** Products call this from their local login route. */
  localLoginAllowed(identifier: string): { allowed: boolean; reason?: string } {
    if (this.cfg.mode !== "oidc_only") return { allowed: true };
    if (this.isBreakglassIdentifier(identifier)) return { allowed: true };
    return { allowed: false, reason: "oidc_only" };
  }

  /**
   * Products call this after a successful local login so break-glass use is audited. Either field
   * may identify the account: an email-login product that passes only `email` used to lose the
   * event, because only the username was compared.
   */
  async afterLocalLogin(i: { userId: string; username?: string; email?: string; ip?: string }): Promise<void> {
    if (this.isBreakglassIdentifier(i.username) || this.isBreakglassIdentifier(i.email)) {
      await this.audit("vibe.auth.breakglass.used", { user_id: i.userId, ip: i.ip });
    }
  }

  /** For stateless-JWT products: call from the token-verify middleware (D16). */
  async isRevoked(key: { userId?: string; sid?: string }, issuedAtMs: number): Promise<boolean> {
    if (!this.revocations) return false;
    return this.revocations.isRevoked(key, issuedAtMs);
  }

  status(): AuthStatus {
    return {
      mode: this.cfg.mode,
      product: this.product.slug,
      oidc: {
        enabled: !!this.cfg.oidc && this.cfg.mode !== "local",
        idpName: this.cfg.oidc?.idpName ?? this.env.VIBE_OIDC_IDP_NAME,
        reachable: this.idpReachable,
        lastError: this.lastError,
        issuer: this.cfg.oidc?.issuer,
        startPath: `${this.basePath}/auth/oidc/start`,
      },
      localLoginVisible: this.cfg.mode !== "oidc_only",
      breakglassPath: this.breakglassLoginPath,
    };
  }

  // ---------------------------------------------------------------- routing

  /** Returns null when the request is not an auth route (adapters call next()). */
  async handle(req: HttpRequest): Promise<HttpResponse | null> {
    const { path, query } = parseUrl(req);
    const prefix = this.basePath + "/auth";
    if (path !== prefix && !path.startsWith(prefix + "/")) return null;
    const sub = path.slice(prefix.length) || "/";
    const m = req.method.toUpperCase();
    try {
      if (sub === "/status" && m === "GET") {
        // A real answer, not "discovered at some point in the last 6 hours" (1.0.29).
        if (this.cfg.oidc && this.cfg.mode !== "local") await this.checkIdpReachable();
        return json(200, this.status() as unknown as Record<string, unknown>);
      }
      if (sub === "/me" && m === "GET") return await this.handleMe(req);
      if (sub === "/oidc/start" && m === "GET") return await this.handleStart(req, query);
      if (sub === "/oidc/callback" && m === "GET") return await this.handleCallback(req, query);
      if (sub === "/oidc/backchannel" && m === "POST") return await this.handleBackchannel(req);
      if (sub === "/oidc/logout" && (m === "GET" || m === "POST")) return await this.handleLogout(req, query);
      if (sub === "/oidc/logged-out" && m === "GET") return html(200, loggedOutPage({ loginPath: this.loginPath, idpName: this.status().oidc.idpName }));
      if (sub === "/oidc/exchange" && m === "POST") return await this.handleExchange(req);
      if (sub === "/settings" && m === "GET") return await this.handleGetSettings(req);
      if (sub === "/settings" && m === "PUT") return await this.handlePutSettings(req);
      if (sub === "/settings/test" && m === "POST") return await this.handleTestStart(req);
      return json(404, { error: "not_found" });
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      this.log.error("vibe-auth: unhandled error", { path, error: message });
      return json(500, { error: "internal_error" });
    }
  }

  private redirectUriFor(req: HttpRequest): string {
    if (this.cfg.oidc && this.publicBase()) return this.cfg.oidc.redirectUri;
    return requestOrigin(req, this.opts.trustProxy ?? true) + this.basePath + "/auth/oidc/callback";
  }

  private postLogoutUriFor(req: HttpRequest): string {
    if (this.cfg.oidc && this.publicBase()) return this.cfg.oidc.postLogoutRedirectUri;
    return requestOrigin(req, this.opts.trustProxy ?? true) + this.basePath + "/auth/oidc/logged-out";
  }

  private async handleMe(req: HttpRequest): Promise<HttpResponse> {
    const userId = await this.session.currentUserId(req.raw.req as never);
    if (!userId) return json(401, { error: "unauthenticated" });
    const user = await this.users.findById(userId);
    if (!user) return json(401, { error: "unauthenticated" });
    const identities = await this.identities.listForUser(userId);
    return json(200, {
      user: { id: user.id, email: user.email, name: user.name, role: user.role },
      identities: identities.map((i) => ({ issuer: i.issuer, subject: i.subject, lastLoginAt: i.lastLoginAt })),
    });
  }

  // ---------------------------------------------------------------- OIDC start

  private async handleStart(req: HttpRequest, query: URLSearchParams): Promise<HttpResponse> {
    if (!this.cfg.oidc || this.cfg.mode === "local") return json(409, { error: "oidc_disabled", mode: this.cfg.mode });

    const test = query.get("test") === "1";
    let actorId: string | undefined;
    if (test) {
      const admin = await this.authorizeAdmin(req);
      if (!admin) return json(403, { error: "forbidden" });
      actorId = admin.userId;
    }

    // Step-up re-authentication: the browser must already hold a product session, and the
    // product must know how to refresh its step-up marker. The callback never creates a
    // session on this path; it only proves that THIS user re-authenticated just now.
    const reauth = query.get("reauth") === "1";
    let reauthUserId: string | undefined;
    if (reauth) {
      if (!this.session.markStepUp) return json(409, { error: "reauth_unsupported" });
      const userId = await this.session.currentUserId(req.raw.req as never);
      if (!userId) return json(401, { error: "unauthenticated" });
      reauthUserId = userId;
    }

    let loopbackPort: number | undefined;
    const lp = query.get("loopback_port");
    if (lp) {
      const port = Number(lp);
      if (!this.loopbackPortOk(port)) return json(400, { error: "invalid_loopback_port" });
      loopbackPort = port;
    }
    const loopbackChallenge = loopbackPort ? (query.get("code_challenge") ?? undefined) : undefined;
    if (loopbackChallenge !== undefined && !/^[A-Za-z0-9_-]{43}$/.test(loopbackChallenge)) {
      return json(400, { error: "invalid_code_challenge" });
    }

    // Discovered AND answering now: a discovery cached for hours says nothing about whether the
    // IdP is up, and sending the browser to a stopped one ends on a blank proxy 502 (1.0.29).
    const provider = await this.ensureProvider();
    if (!provider || !(await this.checkIdpReachable())) {
      if (test) return html(503, testResultPage({ ok: false, message: `Identity provider unreachable: ${this.lastError ?? "unknown error"}` }));
      // Plain sign-in from the login page: back there with a flag it can show (LoginPanel does).
      // Step-up and desktop (loopback) sign-ins did not start on the login page: they get the page.
      if ((this.opts.idpUnavailable ?? "redirect") === "redirect" && !reauth && loopbackPort === undefined) {
        const sep = this.loginPath.includes("?") ? "&" : "?";
        return redirect(`${this.loginPath}${sep}${LOGIN_ERROR_PARAM}=${LOGIN_ERROR_IDP_UNREACHABLE}`);
      }
      return html(
        503,
        idpUnavailablePage({
          idpName: this.cfg.oidc.idpName,
          mode: this.cfg.mode,
          breakglassPath: this.breakglassLoginPath,
          loginPath: this.loginPath,
          error: this.lastError,
        }),
      );
    }

    // A re-sign-in from a browser that holds an SSO session (step-up, Test connection): hold the
    // OP's back-channel logout for exactly that session while it runs, so the product session
    // survives the OP replacing its own session (1.0.21). Only when the product can move it.
    let holdOn: SessionIdentity | null = null;
    if ((reauth || test) && this.session.rebindIdentity && this.session.currentIdentity) {
      const cur = await this.session.currentIdentity(req.raw.req as never).catch(() => null);
      if (cur?.sid && cur.issuer === provider.issuer) holdOn = cur;
    }

    // Login CSRF (1.0.28): the callback must come back to the browser that started this sign-in.
    // A random value goes into a cookie scoped to the callback path; the pending login keeps its hash.
    const binding = randomToken(32);
    const pending = newPendingLogin({
      browserBinding: sha256Hex(binding),
      returnTo: safeReturnTo(query.get("return_to"), this.opts.defaultReturnTo ?? this.basePath + "/"),
      test,
      loopbackPort,
      loopbackChallenge,
      actorId,
      reauth: reauth || undefined,
      userId: reauthUserId,
      holdSid: holdOn?.sid,
    });
    await this.pending.put(pending);
    if (holdOn?.sid) this.addHold(pending, holdOn as SessionIdentity & { sid: string });

    const url = new URL(provider.authorizationEndpoint);
    url.searchParams.set("response_type", "code");
    url.searchParams.set("client_id", this.cfg.oidc.clientId);
    url.searchParams.set("redirect_uri", this.redirectUriFor(req));
    url.searchParams.set("scope", this.cfg.oidc.scopes);
    url.searchParams.set("state", pending.state);
    url.searchParams.set("nonce", pending.nonce);
    url.searchParams.set("code_challenge", codeChallengeS256(pending.codeVerifier));
    url.searchParams.set("code_challenge_method", "S256");
    if (test) url.searchParams.set("prompt", "login");
    if (reauth) {
      // Ask for a new sign-in. prompt=login alone is not enough on authentik 2026.8: it honours it
      // only once per authentik session (its "already re-signed-in" marker is never cleared) and
      // reads max_age=0 as unset. max_age makes it ask whenever the last sign-in is older than the
      // product's window; the callback then refuses anything older (1.0.21).
      url.searchParams.set("prompt", "login");
      url.searchParams.set("max_age", String(this.reauthPromptMaxAge()));
    }
    const res = redirect(url.toString());
    res.cookies = [this.loginCookie(req, pending.state, binding, Math.floor(PENDING_TTL_MS / 1000))];
    return res;
  }

  /**
   * The sign-in cookie: HttpOnly, SameSite=Lax (sent on the IdP's top-level redirect back, also
   * from authentik on another port of the same host), scoped to the callback path as the browser
   * sees it (the redirect URI carries any prefix the proxy strips), one per sign-in so tabs do not
   * clash. Secure exactly when the product's cookies can be (see `loginCookieSecure`).
   */
  private loginCookie(req: HttpRequest, state: string, value: string, maxAgeSec: number): string {
    const cb = new URL(this.redirectUriFor(req));
    const opt = this.opts.loginCookieSecure;
    const secure =
      typeof opt === "function" ? opt(req) : typeof opt === "boolean" ? opt : cb.protocol === "https:" && requestIsHttps(req, this.opts.trustProxy ?? true) !== false;
    return `${loginCookieName(state)}=${value}; Path=${cb.pathname}; Max-Age=${maxAgeSec}; HttpOnly; SameSite=Lax${secure ? "; Secure" : ""}`;
  }

  // ---------------------------------------------------------------- OIDC callback

  private async handleCallback(req: HttpRequest, query: URLSearchParams): Promise<HttpResponse> {
    const oidc = this.cfg.oidc;
    if (!oidc) return json(409, { error: "oidc_disabled" });
    const state = query.get("state") ?? "";
    const pending = state ? await this.pending.take(state) : null;
    if (!pending) {
      return html(400, loginErrorPage({ title: "Sign-in expired", message: "This sign-in attempt has expired or was already used. Please try again.", loginPath: this.loginPath }));
    }
    // The state is known to be ours from here on, so it may name a cookie. Whatever happens, the
    // sign-in cookie is spent: clear it on every answer.
    const r = await this.completeCallback(req, query, oidc, pending);
    r.cookies = [...(r.cookies ?? []), this.loginCookie(req, pending.state, "", 0)];
    return r;
  }

  private async completeCallback(req: HttpRequest, query: URLSearchParams, oidc: OidcConfig, pending: PendingLogin): Promise<HttpResponse> {
    // The hold this re-sign-in owns (a newer re-sign-in from the same session takes it over).
    const hold = pending.holdSid ? this.holds.get(pending.holdSid) : undefined;
    const ownHold = hold && hold.state === pending.state ? hold : undefined;
    const fail = async (reason: string, message: string, extra: Record<string, unknown> = {}) => {
      if (ownHold) await this.releaseHold(ownHold.sid, "failed");
      await this.audit("vibe.auth.login.failure", { method: "oidc", reason, issuer: oidc.issuer, ip: req.ip, ...extra });
      if (pending.test) return html(200, testResultPage({ ok: false, reason, message }));
      return html(401, loginErrorPage({ title: "Sign-in failed", message, loginPath: this.loginPath }));
    };

    // Login CSRF (1.0.28): a callback opened in a browser that did not start this sign-in (an
    // attacker's own sign-in, stopped before the callback and sent to a victim) is refused.
    if (!this.browserMatches(req, pending)) {
      return fail("browser_mismatch", "This sign-in was not started in this browser, or it took too long. Start sign-in again.");
    }

    const errParam = query.get("error");
    if (errParam) return fail(errParam, query.get("error_description") ?? `The identity provider returned "${errParam}".`);
    const code = query.get("code");
    if (!code) return fail("missing_code", "The identity provider did not return an authorization code.");

    const provider = await this.ensureProvider();
    if (!provider) return fail("idp_unreachable", "The identity provider could not be reached to complete sign-in.");

    let claims: IdTokenClaims;
    let idToken: string;
    try {
      const tokens = await exchangeCode({
        provider,
        clientId: oidc.clientId,
        clientSecret: oidc.clientSecret,
        redirectUri: this.redirectUriFor(req),
        code,
        codeVerifier: pending.codeVerifier,
        fetch: this.fetchImpl,
        timeoutMs: this.idpTimeoutMs(),
      });
      if (!tokens.id_token) return fail("missing_id_token", "The identity provider did not return an ID token.");
      idToken = tokens.id_token;
      claims = await validateIdToken({
        provider,
        clientId: oidc.clientId,
        idToken: tokens.id_token,
        nonce: pending.nonce,
        accessToken: tokens.access_token,
        clockTolerance: oidc.clockTolerance,
      });
      // Userinfo fallback when the ID token lacks email, email_verified, or role/group claims.
      const needsUserinfo = !claims.email || claims.email_verified === undefined || (!claims[oidc.roleClaim] && !claims[oidc.groupsClaim]);
      if (needsUserinfo) {
        const info = await fetchUserInfo(provider, tokens.access_token, this.fetchImpl, this.idpTimeoutMs()).catch(() => null);
        if (info && info.sub === claims.sub) claims = { ...info, ...claims, email: claims.email ?? info.email, email_verified: claims.email_verified ?? info.email_verified, name: claims.name ?? info.name };
      }
    } catch (err) {
      const message = err instanceof Error ? err.message : String(err);
      this.log.warn("vibe-auth: token exchange/validation failed", { error: message });
      // No answer from the IdP (1.0.29): say so, rather than "could not be validated".
      if ((err instanceof TokenExchangeError && err.noAnswer) || isKeyFetchNoAnswer(err)) {
        const timeout = (err instanceof TokenExchangeError && err.kind === "timeout") || (err as { code?: unknown }).code === "ERR_JWKS_TIMEOUT";
        return fail(
          timeout ? "idp_timeout" : "idp_unreachable",
          timeout ? "The identity provider took too long to complete sign-in. Please start sign-in again." : "The identity provider could not be reached to complete sign-in.",
          { detail: message },
        );
      }
      return fail("token_invalid", "The identity provider's response could not be validated.", { detail: message });
    }

    if (oidc.requireMfaAmr && !amrSatisfiesMfa(claims.amr)) {
      return fail("mfa_required", "Multi-factor authentication is required for this product.", { sub: claims.sub, amr: claims.amr });
    }

    const emailVerified = claims.email_verified === true;
    const identity: SessionIdentity = { issuer: provider.issuer, subject: String(claims.sub), sid: claims.sid, idToken, amr: claims.amr };

    if (pending.reauth) return this.completeReauth(req, pending, claims, identity, fail, ownHold);

    if (pending.test) {
      const resolution = resolveRole({
        claims: claims as Record<string, unknown>,
        roleClaim: oidc.roleClaim,
        groupsClaim: oidc.groupsClaim,
        roleMap: oidc.roleMap,
        defaultRole: oidc.defaultRole,
        vocabulary: this.product.roles,
      });
      const stored = (await this.settingsStore.get()) ?? {};
      await this.settingsStore.set({ ...stored, lastTestOkBy: pending.actorId, lastTestOkAt: new Date().toISOString() });
      // The admin's own SSO session: kept when the test signed in as the same account; a test as
      // another account carries out the OP's logout of the admin's session (the OP ended it).
      if (ownHold) {
        if (identity.issuer === ownHold.issuer && identity.subject === ownHold.subject && (await this.rebind(req, identity))) {
          await this.releaseHold(ownHold.sid, "kept", identity.sid);
        } else {
          await this.releaseHold(ownHold.sid, "failed");
        }
      }
      return html(
        200,
        testResultPage({
          ok: true,
          message: `Signed in as ${claims.email ?? claims.sub}. Resolved role: ${resolution.role ?? "(none — user would be denied)"}.`,
          email: claims.email,
          emailVerified,
          role: resolution.role,
          roleSource: resolution.source,
          matched: resolution.matched,
          amr: claims.amr ?? [],
        }),
      );
    }

    const linked = await linkOrProvision(this.users, this.identities, this.audit, {
      issuer: provider.issuer,
      subject: String(claims.sub),
      email: claims.email,
      emailVerified,
      name: claims.name ?? claims.preferred_username,
      claims: claims as Record<string, unknown>,
      roleClaim: oidc.roleClaim,
      groupsClaim: oidc.groupsClaim,
      roleMap: oidc.roleMap,
      defaultRole: oidc.defaultRole,
      allowJit: oidc.allowJit,
      vocabulary: this.product.roles,
      syncRoles: this.opts.syncRoles ?? true,
      requireResolvedRole: this.opts.requireResolvedRole ?? false,
      ip: req.ip,
    });
    if (!linked.ok) {
      const messages: Record<string, string> = {
        no_role: "Your account is not assigned to any role in this product. Ask your administrator to add you to a group.",
        unverified_email: "Your identity provider did not confirm your email address, so your account cannot be linked.",
        no_email: "Your identity provider did not supply an email address.",
        jit_disabled: "Automatic account creation is disabled. Ask your administrator to create your account.",
        inactive: "Your account is disabled.",
      };
      return fail(linked.reason, messages[linked.reason] ?? "Sign-in was refused.", { sub: claims.sub, email: claims.email });
    }

    const success = () =>
      this.audit("vibe.auth.login.success", {
        user_id: linked.user.id,
        method: "oidc",
        issuer: provider.issuer,
        sub: claims.sub,
        amr: claims.amr ?? [],
        ip: req.ip,
        ua: header(req, "user-agent"),
        how: linked.how,
      });

    if (pending.loopbackPort) {
      await success();
      const code = this.loopback.issue({ user: linked.user, identity, challenge: pending.loopbackChallenge });
      const url = `http://127.0.0.1:${pending.loopbackPort}/callback?code=${encodeURIComponent(code)}`;
      return html(200, loopbackHandoffPage({ url }));
    }

    // The session is the sign-in. A SessionAdapter may legitimately refuse (a product re-checking
    // amr, a unique-constraint race, a store outage): that is a FAILED login with the normal error
    // page, not a success row followed by a bare 500 on a top-level navigation.
    try {
      await this.session.create(req.raw.req as never, req.raw.res as never, linked.user, identity);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      this.log.error("vibe-auth: session.create failed", { user_id: linked.user.id, error: reason });
      return fail("session_failed", "You were identified, but this product could not start your session. Try again, or contact your administrator.", { user_id: linked.user.id, sub: claims.sub, detail: reason.slice(0, 200) });
    }
    await success();
    return redirect(pending.returnTo);
  }

  /** Does this browser bring the sign-in cookie set when this sign-in started? */
  private browserMatches(req: HttpRequest, pending: PendingLogin): boolean {
    if (!pending.browserBinding) return false;
    const got = readCookie(req, loginCookieName(pending.state));
    if (!got) return false;
    const a = Buffer.from(sha256Hex(got), "hex");
    const b = Buffer.from(pending.browserBinding, "hex");
    return a.length === b.length && timingSafeEqual(a, b);
  }

  // ---------------------------------------------------------------- step-up re-authentication

  /**
   * Second half of `/auth/oidc/start?reauth=1`. The ID token must carry a recent `auth_time`
   * and its subject must be the identity already linked to the session's user; then the
   * product refreshes its step-up marker. Any mismatch is a failed login (no session change).
   */
  private async completeReauth(
    req: HttpRequest,
    pending: PendingLogin,
    claims: IdTokenClaims,
    identity: SessionIdentity,
    fail: (reason: string, message: string, extra?: Record<string, unknown>) => Promise<HttpResponse>,
    hold?: ReauthHold,
  ): Promise<HttpResponse> {
    const maxAge = this.opts.reauthMaxAgeSeconds ?? 120;
    const authTime = typeof claims.auth_time === "number" ? claims.auth_time : undefined;
    const nowSec = Math.floor(Date.now() / 1000);
    if (authTime === undefined || nowSec - authTime > maxAge + (this.cfg.oidc?.clockTolerance ?? 60)) {
      return fail("reauth_stale", "The identity provider did not perform a fresh sign-in. Please try again.", { sub: claims.sub, auth_time: authTime });
    }
    // A sign-in older than the window the IdP was given (max_age) before this step-up does not
    // count (1.0.21); 2 s for clocks: the IdP and the product share the appliance.
    if (authTime < Math.floor(pending.createdAt / 1000) - this.reauthPromptMaxAge() - 2) {
      return fail("reauth_stale", "The identity provider did not ask you to sign in again. Please try again.", { sub: claims.sub, auth_time: authTime });
    }
    // The session's user must still be the one who started the re-auth, and the IdP subject
    // must be that user's linked identity. A different account at the IdP does not count.
    const currentUserId = await this.session.currentUserId(req.raw.req as never);
    if (!currentUserId || currentUserId !== pending.userId) {
      return fail("reauth_session_changed", "Your session changed during re-authentication. Please sign in again.", { sub: claims.sub });
    }
    const rec = await this.identities.findByIssuerSubject(identity.issuer, identity.subject);
    if (!rec || rec.userId !== pending.userId) {
      return fail("reauth_subject_mismatch", "You re-authenticated as a different account. Please sign in again with your own account.", { sub: claims.sub, user_id: pending.userId });
    }
    const user = await this.users.findById(pending.userId);
    if (!user || !user.active) return fail("inactive", "Your account is disabled.", { user_id: pending.userId });
    if (!this.session.markStepUp) return json(409, { error: "reauth_unsupported" });
    // Held logout (1.0.21): the session moves to the OP's new session first. Only the same IdP
    // account as the session's own counts (a linked second identity does not).
    if (hold) {
      if (identity.issuer !== hold.issuer || identity.subject !== hold.subject) {
        return fail("reauth_subject_mismatch", "You re-authenticated as a different account. Please sign in again with your own account.", { sub: claims.sub, user_id: pending.userId });
      }
      if (!(await this.rebind(req, identity))) {
        return fail("stepup_failed", "You re-authenticated, but this product could not record it. Try again, or contact your administrator.", { user_id: user.id, detail: "rebindIdentity failed" });
      }
    }
    try {
      await this.session.markStepUp(req.raw.req as never, req.raw.res as never, user, identity);
    } catch (err) {
      const reason = err instanceof Error ? err.message : String(err);
      this.log.error("vibe-auth: session.markStepUp failed", { user_id: user.id, error: reason });
      return fail("stepup_failed", "You re-authenticated, but this product could not record it. Try again, or contact your administrator.", { user_id: user.id, detail: reason.slice(0, 200) });
    }
    if (hold) await this.releaseHold(hold.sid, "kept", identity.sid);
    await this.identities.touch(identity.issuer, identity.subject, new Date());
    await this.audit("vibe.auth.stepup.success", { user_id: user.id, method: "oidc", issuer: identity.issuer, sub: claims.sub, amr: claims.amr ?? [], auth_time: authTime, ip: req.ip });
    return redirect(pending.returnTo);
  }

  // ---------------------------------------------------------------- Tauri loopback exchange

  private async handleExchange(req: HttpRequest): Promise<HttpResponse> {
    const body = formBody(req);
    const code = body.code;
    if (!code) return json(400, { error: "missing_code" });
    const s = this.loopback.redeem(code);
    if (!s) return json(400, { error: "invalid_or_expired_code" });
    // Another program on the PC may have caught the code; only the app that started has the verifier.
    if (s.challenge && codeChallengeS256(String(body.code_verifier ?? "")) !== s.challenge) {
      return json(400, { error: "invalid_code_verifier" });
    }
    if (this.session.issueToken) {
      const t = await this.session.issueToken(s.user, s.identity);
      return json(200, { token: t.token, expiresAt: t.expiresAt, user: { id: s.user.id, email: s.user.email, name: s.user.name, role: s.user.role } });
    }
    await this.session.create(req.raw.req as never, req.raw.res as never, s.user, s.identity);
    return json(200, { ok: true, user: { id: s.user.id, email: s.user.email, name: s.user.name, role: s.user.role } });
  }

  // ---------------------------------------------------------------- logout

  private async handleLogout(req: HttpRequest, query: URLSearchParams): Promise<HttpResponse> {
    const userId = await this.session.currentUserId(req.raw.req as never);
    const identity = (await this.session.currentIdentity?.(req.raw.req as never)) ?? null;
    await this.session.destroy(req.raw.req as never, req.raw.res as never);
    if (userId) await this.audit("vibe.auth.logout", { user_id: userId, method: identity ? "oidc" : "local", initiated_by: "user" });

    const provider = this.provider;
    const oidc = this.cfg.oidc;
    if (identity?.issuer && provider?.endSessionEndpoint && oidc && query.get("local") !== "1") {
      const url = new URL(provider.endSessionEndpoint);
      if (identity.idToken) url.searchParams.set("id_token_hint", identity.idToken);
      url.searchParams.set("client_id", oidc.clientId);
      url.searchParams.set("post_logout_redirect_uri", this.postLogoutUriFor(req));
      return redirect(url.toString());
    }
    return redirect(this.loginPath);
  }

  private async handleBackchannel(req: HttpRequest): Promise<HttpResponse> {
    const oidc = this.cfg.oidc;
    const provider = await this.ensureProvider();
    if (!oidc || !provider) return json(503, { error: "oidc_unavailable" });
    const token = formBody(req).logout_token;
    if (!token) return json(400, { error: "invalid_request", error_description: "logout_token required" });
    let parsed: { sub?: string; sid?: string; jti?: string };
    try {
      parsed = await validateLogoutToken(provider, oidc.clientId, token, oidc.clockTolerance);
    } catch (err) {
      return json(400, { error: "invalid_request", error_description: err instanceof Error ? err.message : "invalid logout token" });
    }
    if (parsed.jti) {
      this.sweepJti();
      if (this.seenJti.has(parsed.jti)) return json(400, { error: "invalid_request", error_description: "replayed logout token" });
      this.seenJti.set(parsed.jti, Date.now());
    }

    const done: HttpResponse = { status: 200, headers: { "cache-control": "no-store" }, body: "" };
    if (parsed.sid) {
      this.sweepHolds();
      // The product session already moved to the OP's new session: end only what is still on
      // the old sid (never by subject or user, which would end the moved session).
      if (this.superseded.has(parsed.sid)) {
        await this.endIdpSessions({ sid: parsed.sid }, new Date(), "superseded");
        return done;
      }
      // A re-sign-in from exactly this OP session is under way: hold the logout until it ends.
      const hold = this.holds.get(parsed.sid);
      if (hold && (!parsed.sub || parsed.sub === hold.subject)) {
        if (!hold.held) {
          hold.held = { sub: parsed.sub, sid: parsed.sid, at: new Date() };
          hold.timer = setTimeout(() => {
            this.releaseHold(hold.sid, "expired").catch((err) =>
              this.log.error("vibe-auth: held logout could not be carried out", { sid: hold.sid, error: err instanceof Error ? err.message : String(err) }),
            );
          },Math.max(0, hold.expiresAt - Date.now()) + 1000);
          hold.timer.unref?.();
        }
        await this.audit("vibe.auth.logout.held", { method: "oidc", initiated_by: "idp", sid: parsed.sid, until: new Date(hold.expiresAt).toISOString() });
        return done;
      }
    }
    await this.endIdpSessions(parsed, new Date());
    return done;
  }

  /** Carry out an OP back-channel logout: end the product sessions it names, revoke tokens. */
  private async endIdpSessions(parsed: { sub?: string; sid?: string }, revokedAt: Date, how?: "superseded" | "held_failed" | "held_expired"): Promise<void> {
    const provider = this.provider;
    if (!provider) return;
    let userId: string | undefined;
    if (parsed.sub) {
      const rec = await this.identities.findByIssuerSubject(provider.issuer, parsed.sub);
      userId = rec?.userId;
    }
    let ended = 0;
    if (this.session.destroyByIdentity) {
      ended = await this.session.destroyByIdentity({ issuer: provider.issuer, subject: parsed.sub, sid: parsed.sid, userId });
    }
    if (this.revocations && (userId || parsed.sid)) {
      // Reject tokens issued up to the logout (a later login stays valid); the record lives 24 h, longer than any product token.
      await this.revocations.revoke({ userId, sid: parsed.sid }, revokedAt, new Date(Date.now() + 24 * 60 * 60_000));
    }
    await this.audit("vibe.auth.logout", { user_id: userId, method: "oidc", initiated_by: "idp", sid: parsed.sid, sessions_ended: ended, ...(how ? { how } : {}) });
  }

  // ---------------------------------------------------------------- held logout during re-sign-in (1.0.21)

  private reauthPromptMaxAge(): number {
    return Math.max(1, Math.floor(this.opts.reauthPromptMaxAgeSeconds ?? REAUTH_PROMPT_MAX_AGE_SECONDS));
  }

  private holdMs(): number {
    return this.opts.reauthHoldMs ?? PENDING_TTL_MS;
  }

  private addHold(pending: PendingLogin, cur: SessionIdentity & { sid: string }) {
    this.sweepHolds();
    const prev = this.holds.get(cur.sid);
    const expiresAt = pending.createdAt + this.holdMs();
    if (prev) {
      // A newer re-sign-in from the same session takes the hold over (and any logout already held).
      prev.state = pending.state;
      // Once a logout is held its deadline is fixed (D34: held at most the pending-login lifetime):
      // restarting step-up must not put a sign-out off for ever.
      if (!prev.held) prev.expiresAt = expiresAt;
      return;
    }
    if (this.holds.size >= 5000) return; // never unbounded; past this a re-sign-in simply is not protected
    this.holds.set(cur.sid, { state: pending.state, sid: cur.sid, issuer: cur.issuer, subject: cur.subject, expiresAt });
  }

  /** End a hold: "kept" drops the held logout (the session moved); otherwise it is carried out. */
  private async releaseHold(sid: string, outcome: "kept" | "failed" | "expired", newSid?: string): Promise<void> {
    const hold = this.holds.get(sid);
    if (!hold) return;
    this.holds.delete(sid);
    if (hold.timer) clearTimeout(hold.timer);
    if (outcome === "kept") {
      if (newSid !== sid) this.superseded.set(sid, Date.now() + this.holdMs());
      await this.audit("vibe.auth.session.rebound", { method: "oidc", from_sid: sid, to_sid: newSid, logout_was_held: !!hold.held });
      return;
    }
    if (hold.held) await this.endIdpSessions({ sub: hold.held.sub, sid: hold.held.sid }, hold.held.at, outcome === "expired" ? "held_expired" : "held_failed");
  }

  private sweepHolds() {
    const now = Date.now();
    for (const [sid, hold] of this.holds) if (!hold.held && hold.expiresAt < now) this.holds.delete(sid);
    for (const [sid, until] of this.superseded) if (until < now) this.superseded.delete(sid);
  }

  /** Move the current product session to the OP's new session; false if the product refused. */
  private async rebind(req: HttpRequest, identity: SessionIdentity): Promise<boolean> {
    try {
      await this.session.rebindIdentity!(req.raw.req as never, req.raw.res as never, identity);
      return true;
    } catch (err) {
      this.log.error("vibe-auth: session.rebindIdentity failed", { error: err instanceof Error ? err.message : String(err) });
      return false;
    }
  }

  private sweepJti() {
    const cutoff = Date.now() - 10 * 60_000;
    for (const [k, t] of this.seenJti) if (t < cutoff) this.seenJti.delete(k);
  }

  // ---------------------------------------------------------------- settings API

  private async authorizeAdmin(req: HttpRequest): Promise<{ userId: string } | null> {
    if (this.opts.authorizeAdmin) return this.opts.authorizeAdmin(req);
    const userId = await this.session.currentUserId(req.raw.req as never);
    if (!userId) return null;
    const user = await this.users.findById(userId);
    if (!user || !user.active || user.role !== this.product.roles.adminRole) return null;
    return { userId };
  }

  private async handleGetSettings(req: HttpRequest): Promise<HttpResponse> {
    const admin = await this.authorizeAdmin(req);
    if (!admin) return json(403, { error: "forbidden" });
    const stored = (await this.settingsStore.get()) ?? {};
    const bg = await this.users.findByUsername(this.cfg.breakglassUsername);
    const testOk = this.testLoginFresh(stored, admin.userId);
    return json(200, {
      mode: this.cfg.mode,
      modes: AUTH_MODES,
      /** D35: the environment owns issuer, internal base, client ID and secret; the page shows them read-only. */
      managed: envManaged(this.env),
      /** D36: the environment sets the sign-in mode; the page shows it read-only. */
      modeManaged: modeManaged(this.env),
      env: {
        issuer: this.env.VIBE_OIDC_ISSUER,
        clientId: this.env.VIBE_OIDC_CLIENT_ID,
        hasSecret: !!this.env.VIBE_OIDC_CLIENT_SECRET,
        internalBase: this.env.VIBE_OIDC_INTERNAL_BASE,
        mode: this.env.VIBE_AUTH_MODE,
      },
      stored: {
        mode: stored.mode,
        issuer: stored.issuer,
        internalBase: stored.internalBase,
        clientId: stored.clientId,
        hasSecret: !!stored.clientSecretWrapped,
        roleMap: stored.roleMap,
        defaultRole: stored.defaultRole,
        requireMfaAmr: stored.requireMfaAmr,
        allowJit: stored.allowJit,
        idpName: stored.idpName,
        updatedBy: stored.updatedBy,
        updatedAt: stored.updatedAt,
      },
      effective: this.cfg.oidc
        ? {
            issuer: this.cfg.oidc.issuer,
            internalBase: this.cfg.oidc.internalBase,
            clientId: this.cfg.oidc.clientId,
            hasSecret: !!this.cfg.oidc.clientSecret,
            redirectUri: this.cfg.oidc.redirectUri,
            scopes: this.cfg.oidc.scopes,
            roleMap: this.cfg.oidc.roleMap,
            defaultRole: this.cfg.oidc.defaultRole,
            requireMfaAmr: this.cfg.oidc.requireMfaAmr,
            allowJit: this.cfg.oidc.allowJit,
            idpName: this.cfg.oidc.idpName,
            roleClaim: this.cfg.oidc.roleClaim,
            groupsClaim: this.cfg.oidc.groupsClaim,
          }
        : null,
      idp: { reachable: this.idpReachable, lastError: this.lastError, discoveredAt: this.provider?.discoveredAt },
      roles: this.product.roles.roles,
      adminRole: this.product.roles.adminRole,
      breakglass: { username: this.cfg.breakglassUsername, exists: !!bg, active: !!bg?.active },
      testLogin: { ok: testOk, at: stored.lastTestOkAt, by: stored.lastTestOkBy },
      guards: { canEnableOidcOnly: !!bg?.active && testOk },
    });
  }

  private testLoginFresh(stored: StoredAuthSettings, actorId: string): boolean {
    if (!stored.lastTestOkAt || stored.lastTestOkBy !== actorId) return false;
    const ageMin = (Date.now() - new Date(stored.lastTestOkAt).getTime()) / 60_000;
    return ageMin <= (this.opts.testLoginValidityMinutes ?? 60);
  }

  private async handlePutSettings(req: HttpRequest): Promise<HttpResponse> {
    const admin = await this.authorizeAdmin(req);
    if (!admin) return json(403, { error: "forbidden" });
    const body = (typeof req.body === "object" && req.body ? req.body : {}) as Record<string, unknown>;
    const prev = (await this.settingsStore.get()) ?? {};
    const next: StoredAuthSettings = { ...prev };
    const errors: string[] = [];

    const str = (k: string) => (typeof body[k] === "string" ? (body[k] as string).trim() : undefined);
    const has = (k: string) => Object.prototype.hasOwnProperty.call(body, k);

    // D35: the environment owns the connection. Every shipped settings page posts these fields on
    // each save (copied from env when the page loaded), so drop them quietly, and any copies saved
    // before, rather than refuse the save.
    const managed = envManaged(this.env);
    if (managed) {
      for (const k of ["issuer", "internalBase", "clientId", "clientSecretWrapped"] as const) delete next[k];
    }
    // D36: the environment sets the mode; a copy saved before is removed.
    const envMode = modeManaged(this.env);
    if (envMode) delete next.mode;
    if (has("issuer") && !managed) {
      const v = str("issuer");
      if (!v) delete next.issuer;
      else if (!/^https?:\/\//.test(v)) errors.push("issuer must be an http(s) URL");
      else next.issuer = v.replace(/\/+$/, "") + "/";
    }
    if (has("internalBase") && !managed) {
      const v = str("internalBase");
      if (!v) delete next.internalBase;
      else if (!/^https?:\/\//.test(v)) errors.push("internalBase must be an http(s) URL");
      else next.internalBase = v.replace(/\/+$/, "");
    }
    if (has("clientId") && !managed) {
      const v = str("clientId");
      if (v) next.clientId = v;
      else delete next.clientId;
    }
    if (has("clientSecret") && !managed) {
      const v = typeof body.clientSecret === "string" ? body.clientSecret : "";
      if (v) next.clientSecretWrapped = await this.secretWrap.wrap(v);
      else if (body.clientSecret === null) delete next.clientSecretWrapped;
    }
    if (has("roleMap")) {
      const rm = body.roleMap;
      if (rm && typeof rm === "object" && !Array.isArray(rm)) {
        const clean: Record<string, string> = {};
        for (const [k, v] of Object.entries(rm as Record<string, unknown>)) {
          if (typeof v !== "string") continue;
          if (!this.product.roles.roles.includes(v)) errors.push(`roleMap: "${v}" is not a ${this.product.name} role`);
          else if (k.trim()) clean[k.trim()] = v;
        }
        next.roleMap = clean;
      } else if (rm === null) delete next.roleMap;
      else errors.push("roleMap must be an object");
    }
    if (has("defaultRole")) {
      const v = str("defaultRole");
      if (!v) delete next.defaultRole;
      else if (!this.product.roles.roles.includes(v)) errors.push(`defaultRole "${v}" is not a ${this.product.name} role`);
      else next.defaultRole = v;
    }
    if (has("allowJit")) next.allowJit = body.allowJit === true;
    if (has("idpName")) {
      const v = str("idpName");
      if (v) next.idpName = v.slice(0, 60);
      else delete next.idpName;
    }
    if (has("requireMfaAmr")) {
      const want = body.requireMfaAmr === true;
      const wasOn = this.cfg.oidc?.requireMfaAmr ?? this.env.VIBE_OIDC_REQUIRE_MFA_AMR;
      if (!want && wasOn) {
        if (body.mfaAck !== true) errors.push("disabling MFA enforcement requires mfaAck: true");
        else {
          next.mfaAckBy = admin.userId;
          next.mfaAckAt = new Date().toISOString();
          await this.audit("vibe.auth.mfa.enforcement.disabled", { actor: admin.userId });
        }
      }
      next.requireMfaAmr = want;
    }

    let modeChange: { from: AuthMode; to: AuthMode } | null = null;
    if (has("mode") && envMode) {
      // The page shows the mode read-only; a change sent anyway is refused with the way to make it.
      const v = str("mode");
      if (v !== this.env.VIBE_AUTH_MODE) errors.push(`the appliance sets the sign-in mode: run sudo vibe identity mode <product> ${v ?? "<mode>"}`);
    } else if (has("mode")) {
      const v = str("mode") as AuthMode | undefined;
      if (!v || !AUTH_MODES.includes(v)) errors.push("mode must be one of local, both, oidc_only");
      else if (v !== this.cfg.mode) {
        const issuer = managed ? this.env.VIBE_OIDC_ISSUER : (next.issuer ?? this.env.VIBE_OIDC_ISSUER);
        const clientId = managed ? this.env.VIBE_OIDC_CLIENT_ID : (next.clientId ?? this.env.VIBE_OIDC_CLIENT_ID);
        if (v !== "local" && (!issuer || !clientId)) errors.push("issuer and clientId are required before enabling single sign-on");
        if (v === "oidc_only") {
          const bg = await this.users.findByUsername(this.cfg.breakglassUsername);
          if (!bg || !bg.active) errors.push(`oidc_only refused: break-glass user "${this.cfg.breakglassUsername}" does not exist (run: npx vibe-auth breakglass ensure)`);
          if (!this.testLoginFresh(prev, admin.userId)) errors.push("oidc_only refused: run a successful Test connection first (in this session)");
        }
        if (!errors.length) {
          modeChange = { from: this.cfg.mode, to: v };
          next.mode = v;
        }
      }
    }

    if (errors.length) return json(400, { error: "validation_failed", errors });

    next.updatedBy = admin.userId;
    next.updatedAt = new Date().toISOString();
    await this.settingsStore.set(next);
    await this.reloadConfig();
    await this.audit("vibe.auth.settings.changed", { actor: admin.userId, keys: Object.keys(body).filter((k) => k !== "clientSecret") });
    if (modeChange) await this.audit("vibe.auth.mode.changed", { from: modeChange.from, to: modeChange.to, actor: admin.userId });
    if (this.cfg.oidc) void this.ensureProvider();
    return this.handleGetSettings(req);
  }

  private async handleTestStart(req: HttpRequest): Promise<HttpResponse> {
    const admin = await this.authorizeAdmin(req);
    if (!admin) return json(403, { error: "forbidden" });
    if (!this.cfg.oidc) return json(409, { error: "oidc_not_configured" });
    // The popup navigates to start?test=1, which re-checks admin authorization on the cookie.
    return json(200, { url: `${this.basePath}/auth/oidc/start?test=1` });
  }
}

function sha256Hex(v: string): string {
  return createHash("sha256").update(v).digest("hex");
}

/** One cookie per sign-in, named from its state (unguessable, already in the callback URL). */
function loginCookieName(state: string): string {
  return LOGIN_COOKIE_PREFIX + base64url(createHash("sha256").update(state).digest()).slice(0, 22);
}

function readCookie(req: HttpRequest, name: string): string | undefined {
  const raw = req.headers.cookie;
  for (const line of Array.isArray(raw) ? raw : [raw ?? ""]) {
    for (const part of line.split(";")) {
      const i = part.indexOf("=");
      if (i > 0 && part.slice(0, i).trim() === name) return part.slice(i + 1).trim() || undefined;
    }
  }
  return undefined;
}

export function createVibeAuth(opts: VibeAuthOptions): VibeAuth {
  return new VibeAuth(opts);
}
