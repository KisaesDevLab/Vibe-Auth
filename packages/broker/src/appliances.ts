import { createHash, randomBytes } from "node:crypto";
import type { Db, Row } from "./db.js";

/**
 * Other appliances that use this Vibe Auth (1.0.32). An administrator makes a one-time connection
 * code here and pastes it on the other appliance, which swaps it for its own permanent token. The
 * token reaches only that appliance's registrations (registration-api.ts): never this appliance's,
 * never another's, never /rebase or the setup token.
 *
 * Only SHA-256 hashes of the code and the token are stored; both are random (192 and 256 bits), so a
 * plain hash is enough. An appliance keeps its id for life: the id is part of every registration's
 * slug, and the "who can sign in" restriction is kept under that slug, so disconnecting and
 * connecting again cannot silently reopen a restricted product.
 */

export const CODE_TTL_MS = 60 * 60_000;
const CODE_PREFIX = "VA1";
const TOKEN_PREFIX = "vba_";

export interface Appliance {
  id: string;
  name: string;
  connected: boolean;
  /** When the current unused code stops working; null when there is none. */
  codeExpiresAt: string | null;
  connectedAt: string | null;
  lastSeenAt: string | null;
  createdAt: string;
  createdBy: string | null;
}

export class ApplianceError extends Error {
  constructor(
    message: string,
    public status = 400,
  ) {
    super(message);
  }
}

export const sha256 = (s: string) => createHash("sha256").update(s).digest("hex");

/** VA1.<base64url of this Vibe Auth's address>.<secret>: the other appliance shows the address before it connects. */
export function makeCode(address: string, secret: string): string {
  return [CODE_PREFIX, Buffer.from(address, "utf8").toString("base64url"), secret].join(".");
}

/** The secret part of a pasted code (spaces and line breaks from copying are dropped), or null. */
export function codeSecret(code: unknown): string | null {
  if (typeof code !== "string" || code.length > 2000) return null;
  const m = /^VA1\.[A-Za-z0-9_-]+\.([A-Za-z0-9_-]{32})$/.exec(code.replace(/\s+/g, ""));
  return m ? m[1]! : null;
}

export function cleanName(name: unknown): string {
  const n = typeof name === "string" ? name.replace(/\s+/g, " ").trim() : "";
  if (!n) throw new ApplianceError("Give the appliance a name.");
  if (n.length > 40) throw new ApplianceError("Use a name of 40 characters or fewer.");
  if (!/^[\p{L}\p{N}][\p{L}\p{N} .,'&()_-]*$/u.test(n)) throw new ApplianceError("Use letters, numbers, spaces and simple punctuation in the name.");
  return n;
}

const iso = (v: unknown) => (v ? new Date(v as string).toISOString() : null);

function rowToAppliance(r: Row): Appliance {
  const expires = iso(r.code_expires_at);
  return {
    id: String(r.id),
    name: String(r.name),
    connected: r.token_hash != null,
    codeExpiresAt: r.code_hash != null && expires && Date.parse(expires) > Date.now() ? expires : null,
    connectedAt: iso(r.connected_at),
    lastSeenAt: iso(r.last_seen_at),
    createdAt: iso(r.created_at)!,
    createdBy: r.created_by == null ? null : String(r.created_by),
  };
}

export class Appliances {
  constructor(private db: Pick<Db, "query">) {}

  async list(): Promise<Appliance[]> {
    return (await this.db.query("SELECT * FROM vibe_broker_appliances ORDER BY lower(name)")).map(rowToAppliance);
  }

  async get(id: string): Promise<Appliance | null> {
    const r = await this.db.query("SELECT * FROM vibe_broker_appliances WHERE id = $1", [id]);
    return r[0] ? rowToAppliance(r[0]) : null;
  }

  /**
   * A code for a new appliance, or for the one that already has this name and is not connected
   * (it keeps its id, so its products and restrictions carry on).
   */
  async createCode(rawName: unknown, address: string, actor: string): Promise<{ appliance: Appliance; code: string }> {
    const name = cleanName(rawName);
    const r = await this.db.query("SELECT * FROM vibe_broker_appliances WHERE lower(name) = lower($1)", [name]);
    if (r[0]) {
      const found = rowToAppliance(r[0]);
      if (found.connected) throw new ApplianceError(`${found.name} is already connected. Pick another name, or use New code next to it to connect it again.`, 409);
      return this.renewCode(found.id, address);
    }
    const id = randomBytes(3).toString("hex");
    await this.db.query("INSERT INTO vibe_broker_appliances (id, name, created_by) VALUES ($1, $2, $3)", [id, name, actor]);
    return this.renewCode(id, address);
  }

  /** A fresh code for a known appliance. The old code stops working; its token works until the new code is used. */
  async renewCode(id: string, address: string): Promise<{ appliance: Appliance; code: string }> {
    const secret = randomBytes(24).toString("base64url");
    const r = await this.db.query("UPDATE vibe_broker_appliances SET code_hash = $2, code_expires_at = $3 WHERE id = $1 RETURNING *", [id, sha256(secret), new Date(Date.now() + CODE_TTL_MS)]);
    if (!r[0]) throw new ApplianceError("That appliance is no longer in the list.", 404);
    return { appliance: rowToAppliance(r[0]), code: makeCode(address, secret) };
  }

  /** Swap a code for the permanent token. One statement, so two callers can never both use one code. */
  async connect(code: unknown): Promise<{ appliance: Appliance; token: string } | null> {
    const secret = codeSecret(code);
    if (!secret) return null;
    const token = TOKEN_PREFIX + randomBytes(32).toString("base64url");
    const r = await this.db.query(
      "UPDATE vibe_broker_appliances SET code_hash = NULL, code_expires_at = NULL, token_hash = $2, connected_at = now(), last_seen_at = now() WHERE code_hash = $1 AND code_expires_at > now() RETURNING *",
      [sha256(secret), sha256(token)],
    );
    return r[0] ? { appliance: rowToAppliance(r[0]), token } : null;
  }

  async byToken(token: string): Promise<Appliance | null> {
    if (!token.startsWith(TOKEN_PREFIX)) return null;
    const r = await this.db.query("SELECT * FROM vibe_broker_appliances WHERE token_hash = $1", [sha256(token)]);
    if (!r[0]) return null;
    const a = rowToAppliance(r[0]);
    if (!a.lastSeenAt || Date.now() - Date.parse(a.lastSeenAt) > 60_000) await this.db.query("UPDATE vibe_broker_appliances SET last_seen_at = now() WHERE id = $1", [a.id]);
    return a;
  }

  /** The token and any unused code stop working now; the appliance stays in the list. */
  async revoke(id: string): Promise<void> {
    await this.db.query("UPDATE vibe_broker_appliances SET token_hash = NULL, code_hash = NULL, code_expires_at = NULL WHERE id = $1", [id]);
  }

  async delete(id: string): Promise<void> {
    await this.db.query("DELETE FROM vibe_broker_appliances WHERE id = $1", [id]);
  }
}
