import { z } from "zod";

/**
 * Environment-level configuration (§2.6 + VIBE_AUTH_MODE).
 *
 * The console writes the VIBE_OIDC_* block returned by the broker's
 * registration API into the product's env. A firm may also configure OIDC
 * from the product's own Settings → Authentication page; stored settings
 * override env (see settings.ts → resolveEffectiveConfig).
 */

export const AUTH_MODES = ["local", "both", "oidc_only"] as const;
export type AuthMode = (typeof AUTH_MODES)[number];

const bool = z
  .union([z.boolean(), z.string()])
  .transform((v) => (typeof v === "boolean" ? v : /^(1|true|yes|on)$/i.test(v.trim())));

const issuerUrl = z
  .string()
  .trim()
  .url()
  .transform((u) => u.replace(/\/+$/, "") + "/");

const baseUrl = z
  .string()
  .trim()
  .url()
  .transform((u) => u.replace(/\/+$/, ""));

export const envSchema = z.object({
  VIBE_AUTH_MODE: z.enum(AUTH_MODES).default("local"),
  VIBE_OIDC_ISSUER: issuerUrl.optional(),
  VIBE_OIDC_INTERNAL_BASE: baseUrl.optional(),
  VIBE_OIDC_CLIENT_ID: z.string().trim().min(1).optional(),
  VIBE_OIDC_CLIENT_SECRET: z.string().trim().min(1).optional(),
  /** Public base URL of this product INCLUDING its path prefix (e.g. https://firm.example/tb); redirect/logout URIs are built from it. */
  VIBE_OIDC_PUBLIC_URL: baseUrl.optional(),
  VIBE_OIDC_SCOPES: z.string().trim().default("openid profile email"),
  VIBE_OIDC_REQUIRE_MFA_AMR: bool.default(false),
  VIBE_OIDC_ROLE_CLAIM: z.string().trim().default("roles"),
  VIBE_OIDC_GROUPS_CLAIM: z.string().trim().default("groups"),
  /** JSON object: { "<claim value>": "<product role>" } */
  VIBE_OIDC_ROLE_MAP: z
    .string()
    .trim()
    .optional()
    .transform((s) => (s ? (JSON.parse(s) as Record<string, string>) : undefined)),
  VIBE_OIDC_DEFAULT_ROLE: z.string().trim().optional(),
  VIBE_OIDC_ALLOW_JIT: bool.default(true),
  VIBE_OIDC_IDP_NAME: z.string().trim().default("Vibe Auth"),
  /** Clock skew tolerance in seconds for token validation. */
  VIBE_OIDC_CLOCK_TOLERANCE: z.coerce.number().int().min(0).max(300).default(60),
  /**
   * Milliseconds to wait for the identity provider on a server-to-server call during sign-in: the
   * token exchange and the signing-key (JWKS) fetch (1.0.29; default 15000, was 10000 and 5000).
   * A busy authentik answered after the old limits and the sign-in failed at the callback.
   */
  VIBE_OIDC_TIMEOUT_MS: z.coerce.number().int().min(1000).max(120_000).default(15_000),
  VIBE_BREAKGLASS_USERNAME: z.string().trim().default("vibe-breakglass"),
  VIBE_BREAKGLASS_PASSWORD: z.string().optional(),
  /**
   * Email of the break-glass account, for products that sign people in by email. Must be a
   * dotted address: most login schemas validate with an email regex that rejects "@localhost".
   * Default `<username>@vibe-auth.local`. The engine treats it as equivalent to the username.
   */
  VIBE_BREAKGLASS_EMAIL: z.string().trim().optional(),
  /** Tauri loopback ports allowed for desktop login: comma list and/or ranges ("49152-65535"). */
  VIBE_OIDC_LOOPBACK_PORTS: z.string().trim().default("49152-65535"),
});

export type EnvConfig = z.infer<typeof envSchema> & {
  /** D36: VIBE_AUTH_MODE was in the environment (not the default). */
  modeFromEnv?: boolean;
};

export function loadEnvConfig(env: NodeJS.ProcessEnv = process.env): EnvConfig {
  const picked: Record<string, string | undefined> = {};
  // Empty values count as unset: the Appliance clears keys by writing KEY= (never deleting lines).
  for (const key of Object.keys(envSchema.shape)) picked[key] = env[key] === "" ? undefined : env[key];
  const parsed = envSchema.safeParse(picked);
  if (!parsed.success) {
    const issues = parsed.error.issues.map((i) => `${i.path.join(".")}: ${i.message}`).join("; ");
    throw new Error(`vibe-auth: invalid environment configuration: ${issues}`);
  }
  return { ...parsed.data, modeFromEnv: picked["VIBE_AUTH_MODE"] !== undefined };
}

/** Effective OIDC configuration after merging env + stored settings. */
export interface OidcConfig {
  issuer: string;
  internalBase?: string;
  clientId: string;
  clientSecret?: string;
  redirectUri: string;
  postLogoutRedirectUri: string;
  scopes: string;
  requireMfaAmr: boolean;
  roleClaim: string;
  groupsClaim: string;
  roleMap: Record<string, string>;
  defaultRole?: string;
  allowJit: boolean;
  idpName: string;
  clockTolerance: number;
}

export interface EffectiveConfig {
  mode: AuthMode;
  oidc: OidcConfig | null;
  breakglassUsername: string;
  /** Lower-cased; an identifier equal to this is the break-glass account just as the username is. */
  breakglassEmail: string;
}

/** The default break-glass address: dotted, because "@localhost" fails most email validators. */
export function defaultBreakglassEmail(username: string): string {
  return `${username}@vibe-auth.local`.toLowerCase();
}

/** Product role vocabulary and defaults supplied by the integrating product. */
export interface RoleVocabulary {
  /** Product roles in order of privilege (most privileged first). */
  roles: readonly string[];
  /** The role granted to the break-glass user and required for the settings API. */
  adminRole: string;
  /** Default mapping from Vibe Auth groups / Entra app roles to product roles. */
  defaultRoleMap?: Record<string, string>;
}

export const DEFAULT_VIBE_GROUPS = ["vibe-admin", "vibe-partner", "vibe-manager", "vibe-staff", "vibe-it"] as const;

/**
 * Builds a default role map for a product with the given role vocabulary.
 *
 * Matching is case-insensitive and returns the product's own spelling. A group with no
 * matching role is LEFT UNMAPPED — it used to fall back to the least privileged role (and
 * vibe-partner to the admin role), which silently mis-provisioned people: managers became
 * read-only in three products and every partner became a super administrator in a fourth.
 * An unmapped group grants nothing; a JIT sign-in with only unmapped groups is refused with
 * "no_role". Products whose vocabulary does not match should pass `defaultRoleMap` explicitly;
 * `unmappedDefaultGroups` tells them which groups need it.
 */
export function defaultRoleMapFor(roles: readonly string[], adminRole: string): Record<string, string> {
  const byLower = new Map(roles.map((r) => [r.toLowerCase(), r]));
  const pick = (...candidates: string[]) => candidates.map((c) => byLower.get(c)).find((r): r is string => !!r);
  const map: Record<string, string> = { "vibe-admin": adminRole, "vibe-it": adminRole };
  const partner = pick("partner", "owner", "admin");
  const manager = pick("manager", "reviewer", "editor", "user");
  const staff = pick("staff", "preparer", "member", "user", "viewer");
  if (partner) map["vibe-partner"] = partner;
  if (manager) map["vibe-manager"] = manager;
  if (staff) map["vibe-staff"] = staff;
  return map;
}

/** The standard groups that `defaultRoleMapFor` could not map for this vocabulary. */
export function unmappedDefaultGroups(roles: readonly string[], adminRole: string): string[] {
  const map = defaultRoleMapFor(roles, adminRole);
  return DEFAULT_VIBE_GROUPS.filter((g) => !(g in map));
}

/** Parses "a,b,c-d" into a predicate over ports. */
export function loopbackPortPredicate(spec: string): (port: number) => boolean {
  const ranges: Array<[number, number]> = [];
  for (const part of spec.split(",").map((s) => s.trim()).filter(Boolean)) {
    const m = /^(\d+)(?:-(\d+))?$/.exec(part);
    if (!m) continue;
    const a = Number(m[1]);
    const b = m[2] ? Number(m[2]) : a;
    ranges.push([Math.min(a, b), Math.max(a, b)]);
  }
  return (port) => Number.isInteger(port) && ranges.some(([a, b]) => port >= a && port <= b);
}
