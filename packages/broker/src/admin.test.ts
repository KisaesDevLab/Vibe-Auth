import { describe, expect, it } from "vitest";
import { linkOrProvision, makeAudit, MemoryIdentityStore, type AuditEvent, type UserAdapter, type VibeUser } from "@kisaesdevlab/vibe-auth";
import { adminSignIn } from "./admin.js";

/**
 * Broker 1.0.28 (owner 2026-12-06): the admin console requires an admin group at EVERY sign-in.
 * Runs the client package's linking with exactly the options buildAdmin passes to the engine.
 */

const ISSUER = "https://auth.firm.test/application/o/vibe-auth-admin/";

function world() {
  const rows = new Map<string, VibeUser>();
  const users: UserAdapter = {
    findById: async (id) => rows.get(id) ?? null,
    findByEmail: async (e) => [...rows.values()].find((u) => u.email.toLowerCase() === e.toLowerCase()) ?? null,
    findByUsername: async () => null,
    create: async (i) => {
      const u = { id: String(rows.size + 1), email: i.email, name: i.name, role: i.role, active: true };
      rows.set(u.id, u);
      return u;
    },
    setRole: async (id, role) => void (rows.get(id)!.role = role),
    createLocalUser: async () => {
      throw new Error("no local accounts");
    },
    setLocalPassword: async () => undefined,
  };
  const identities = new MemoryIdentityStore();
  const events: AuditEvent[] = [];
  const audit = makeAudit({ emit: (e) => void events.push(e) });
  const opts = adminSignIn(true);
  const signIn = (groups: string[]) =>
    linkOrProvision(users, identities, audit, {
      issuer: ISSUER,
      subject: "ak-7",
      email: "pat@firm.test",
      emailVerified: true,
      name: "Pat",
      claims: { sub: "ak-7", groups },
      roleClaim: "vibe_role",
      groupsClaim: "groups",
      roleMap: opts.product.roles.defaultRoleMap,
      allowJit: true,
      vocabulary: opts.product.roles,
      syncRoles: true,
      requireResolvedRole: opts.requireResolvedRole,
    });
  return { rows, signIn, events };
}

describe("admin console sign-in policy", () => {
  it("turns on requireResolvedRole and matches the console cookie's Secure flag", () => {
    expect(adminSignIn(true)).toMatchObject({ requireResolvedRole: true, loginCookieSecure: true });
    expect(adminSignIn(false).loginCookieSecure).toBe(false);
  });

  it("a member of vibe-admin signs in as admin", async () => {
    const w = world();
    const r = await w.signIn(["vibe-admin"]);
    expect(r.ok && r.user.role).toBe("admin");
  });

  it("an admin removed from every admin group is refused at the next sign-in", async () => {
    const w = world();
    expect((await w.signIn(["vibe-admin"])).ok).toBe(true);
    const again = await w.signIn([]);
    expect(again).toEqual({ ok: false, reason: "no_role" });
    // Moved to a non-admin group: refused too.
    expect(await w.signIn(["vibe-staff"])).toEqual({ ok: false, reason: "no_role" });
    // Back in vibe-admin: signs in again.
    expect((await w.signIn(["vibe-admin"])).ok).toBe(true);
  });

  it("a stored admin row found by email is refused without an admin group, and not linked", async () => {
    const w = world();
    w.rows.set("1", { id: "1", email: "pat@firm.test", role: "admin", active: true });
    expect(await w.signIn(["vibe-staff"])).toEqual({ ok: false, reason: "no_role" });
    expect(w.events.some((e) => e.type === "vibe.auth.user.linked")).toBe(false);
  });
});
