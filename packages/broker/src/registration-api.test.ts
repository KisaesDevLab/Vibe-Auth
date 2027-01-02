import type { Server } from "node:http";
import type { AddressInfo } from "node:net";
import express from "express";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { AppAccess } from "./access.js";
import type { Appliance } from "./appliances.js";
import { jsonErrors } from "./async-routes.js";
import { registrationApi } from "./registration-api.js";
import { Registrations } from "./registrations.js";
import type { Row } from "./db.js";

/**
 * The real Registrations and AppAccess over an in-memory authentik and database: this appliance and
 * two others each register vibe-mybooks, and none can see or change another's.
 */
const CONSOLE = "console-token-0123456789";
const TOKENS: Record<string, Appliance> = Object.fromEntries(
  [["tok-front", "aaaaaa", "Front office"], ["tok-back", "bbbbbb", "Back office"]].map(([t, id, name]) => [t, { id, name, connected: true, codeExpiresAt: null, connectedAt: null, lastSeenAt: null, createdAt: "", createdBy: null } as Appliance]),
);

function world() {
  const providers = new Map<number, Row>();
  const apps = new Map<string, Row>();
  const groups = new Map<string, Row>([["vibe-admin", { pk: "g-admin", name: "vibe-admin" }]]);
  const bindings: Row[] = [];
  const rows = new Map<string, Row>();
  const state = new Map<string, unknown>();
  const revoked: string[] = [];
  let seq = 0;
  const ak = {
    provider: async (pk: number) => providers.get(pk),
    providerByName: async (n: string) => [...providers.values()].find((p) => p.name === n) ?? null,
    createProvider: async (b: Row) => (providers.set(++seq, { ...b, pk: seq }), providers.get(seq)!),
    patchProvider: async (pk: number, b: Row) => Object.assign(providers.get(pk)!, b),
    deleteProvider: async (pk: number) => void providers.delete(pk),
    applicationBySlug: async (s: string) => apps.get(s) ?? null,
    createApplication: async (b: Row) => void apps.set(String(b.slug), { ...b, pk: `app-${b.slug}` }),
    patchApplication: async (s: string, b: Row) => Object.assign(apps.get(s)!, b),
    deleteApplication: async (s: string) => void apps.delete(s),
    proxyProviderByName: async () => null,
    groupByName: async (n: string) => groups.get(n) ?? null,
    createGroup: async (b: Row) => (groups.set(String(b.name), { ...b, pk: `g-${b.name}` }), groups.get(String(b.name))),
    bindings: async (t: string) => bindings.filter((b) => b.target === t),
    createGroupBinding: async (target: string, group: string, order: number) => bindings.push({ pk: `b${++seq}`, target, group, user: null, policy: null, enabled: true, order }),
    deleteBinding: async (pk: string) => void bindings.splice(bindings.findIndex((b) => b.pk === pk), 1),
    users: async () => [],
  };
  const COLS = ["slug", "display_name", "base_url", "internal_url", "client_id", "client_secret_enc", "redirect_paths", "logout_paths", "public_paths", "edge_gate", "provider_pk", "application_slug", "appliance_id", "product_slug"];
  const db = {
    wrap: (s: string) => "w:" + s,
    unwrap: (s: string) => s.slice(2),
    getState: async (k: string) => state.get(k) ?? null,
    setState: async (k: string, v: unknown) => void state.set(k, v),
    query: async (sql: string, p: unknown[] = []) => {
      if (sql.startsWith("SELECT")) return sql.includes("WHERE slug = $1") ? [rows.get(String(p[0]))].filter((x): x is Row => !!x) : [...rows.values()];
      if (sql.startsWith("DELETE")) return void rows.delete(String(p[0])), [];
      if (sql.startsWith("UPDATE")) return Object.assign(rows.get(String(p[0]))!, { client_secret_enc: p[1] }), [];
      expect(sql).toContain(`(${COLS.join(", ")}, status`);
      const r = Object.fromEntries(COLS.map((c, i) => [c, ["redirect_paths", "logout_paths", "public_paths"].includes(c) ? JSON.parse(String(p[i])) : p[i]]));
      rows.set(String(p[0]), { ...r, status: "active", created_at: new Date(), updated_at: new Date() });
      return [];
    },
  };
  const cfg = { authentikPublicBase: "https://auth.firm.test/auth", authentikInternalBase: "http://ak:9000/auth", VIBE_AUTH_AUTHENTIK_INTERNAL: "http://ak:9000", VIBE_AUTH_BRAND_NAME: "Test Firm" };
  const boot = () => ({ authorizationFlow: "a", invalidationFlow: "i", scopeMappings: [], groups: { "vibe-admin": "g-admin" } });
  const log = { debug() {}, info() {}, warn() {}, error() {} };
  const access = new AppAccess(ak as never, db as never, boot as never, log as never);
  const regs = new Registrations((() => cfg) as never, ak as never, db as never, boot as never, access);
  let ready = true;
  const api = registrationApi({
    consoleToken: () => CONSOLE,
    notReady: () => (ready ? null : { bootError: "starting" }),
    regs,
    access,
    audit: { emit: () => undefined },
    appliances: {
      byToken: async (t) => TOKENS[t] ?? null,
      connect: async (c) => (c === "good" ? { appliance: TOKENS["tok-front"]!, token: "tok-front" } : null),
      revoke: async (id) => void revoked.push(id),
    },
    about: () => ({ address: "https://auth.firm.test/vibe-auth", brand: "Test Firm", version: "1.0.32" }),
  });
  api.router.use(["/rebase", "/setup/token"], api.requireConsole);
  api.router.post("/rebase", (_q, s) => void s.json({ ok: true }));
  api.router.get("/setup/token", (_q, s) => void s.json({ token: "t" }));
  return { api, providers, apps, state, revoked, rows, setReady: (v: boolean) => (ready = v) };
}

let w: ReturnType<typeof world>;
let server: Server;
let base: string;
beforeEach(async () => {
  w = world();
  server = express().use(w.api.router).use(jsonErrors({ debug() {}, info() {}, warn() {}, error() {} } as never)).listen(0);
  await new Promise((r) => server.once("listening", r));
  base = `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
});
afterEach(() => new Promise((r) => server.close(r)));

const call = async (token: string, method: string, path: string, body?: unknown) => {
  const r = await fetch(base + path, { method, headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), "content-type": "application/json" }, body: body === undefined ? undefined : JSON.stringify(body) });
  return { status: r.status, body: await r.json() };
};
const mybooks = (host: string, extra: object = {}) => ({ slug: "vibe-mybooks", displayName: "MyBooks", baseUrl: `https://${host}`, internalUrl: "http://vibe-mybooks-api:3001", ...extra });

describe("registration API with connected appliances", () => {
  it("three appliances run the same product side by side", async () => {
    const local = await call(CONSOLE, "POST", "/registrations", mybooks("books.firm.test"));
    const front = await call("tok-front", "POST", "/registrations", mybooks("front.firm.test"));
    const back = await call("tok-back", "POST", "/registrations", mybooks("back.firm.test"));
    expect([local.status, front.status, back.status]).toEqual([201, 201, 201]);
    for (const r of [local, front, back]) expect(r.body.registration.slug).toBe("vibe-mybooks");
    expect(new Set([local, front, back].map((r) => r.body.env.VIBE_OIDC_CLIENT_ID)).size).toBe(3);

    expect(local.body.env.VIBE_OIDC_ISSUER).toBe("https://auth.firm.test/auth/application/o/vibe-mybooks/");
    expect(local.body.env.VIBE_OIDC_INTERNAL_BASE).toBe("http://ak:9000");
    expect(front.body.env.VIBE_OIDC_ISSUER).toBe("https://auth.firm.test/auth/application/o/vibe-mybooks-aaaaaa/");
    expect(front.body.env.VIBE_OIDC_INTERNAL_BASE).toBe("");
    expect(front.body.envFile).toContain("VIBE_OIDC_INTERNAL_BASE=\n");

    expect(w.apps.get("vibe-mybooks")!.name).toBe("MyBooks");
    expect(w.apps.get("vibe-mybooks-aaaaaa")!.name).toBe("MyBooks (Front office)");
    const logout = (slug: string) => [...w.providers.values()].find((p) => p.name === `vibe:${slug}`)!.logout_uri;
    expect(logout("vibe-mybooks")).toBe("http://vibe-mybooks-api:3001/auth/oidc/backchannel");
    expect(logout("vibe-mybooks-aaaaaa")).toBe("https://front.firm.test/auth/oidc/backchannel");

    for (const [t, host] of [[CONSOLE, "books"], ["tok-front", "front"], ["tok-back", "back"]] as const) {
      const list = await call(t, "GET", "/registrations");
      expect(list.body.map((r: { slug: string; baseUrl: string }) => [r.slug, r.baseUrl])).toEqual([["vibe-mybooks", `https://${host}.firm.test`]]);
    }
  });

  it("registering again keeps the same client", async () => {
    const one = await call("tok-front", "POST", "/registrations", mybooks("front.firm.test"));
    const two = await call("tok-front", "POST", "/registrations", mybooks("moved.firm.test"));
    expect(two.status).toBe(200);
    expect(two.body.env.VIBE_OIDC_CLIENT_ID).toBe(one.body.env.VIBE_OIDC_CLIENT_ID);
    expect(two.body.env.VIBE_OIDC_CLIENT_SECRET).toBe(one.body.env.VIBE_OIDC_CLIENT_SECRET);
    expect(two.body.registration.baseUrl).toBe("https://moved.firm.test");
  });

  it("who can sign in is kept per appliance", async () => {
    await call(CONSOLE, "POST", "/registrations", mybooks("books.firm.test"));
    await call("tok-front", "POST", "/registrations", mybooks("front.firm.test"));
    expect((await call("tok-front", "PUT", "/registrations/vibe-mybooks/access", { restricted: true })).status).toBe(200);
    expect((await call("tok-front", "GET", "/registrations/vibe-mybooks/access")).body.restricted).toBe(true);
    expect((await call(CONSOLE, "GET", "/registrations/vibe-mybooks/access")).body.restricted).toBe(false);
  });

  it("no one reaches another's registration, by plain slug or by full slug", async () => {
    await call(CONSOLE, "POST", "/registrations", mybooks("books.firm.test"));
    await call("tok-front", "POST", "/registrations", mybooks("front.firm.test"));
    const before = JSON.stringify([...w.rows.entries()]);
    for (const [token, slug] of [["tok-back", "vibe-mybooks"], ["tok-back", "vibe-mybooks-aaaaaa"], [CONSOLE, "vibe-mybooks-aaaaaa"]] as const) {
      expect((await call(token, "GET", `/registrations/${slug}?reveal=1`)).status).toBe(404);
      expect((await call(token, "POST", `/registrations/${slug}/rotate`)).status).toBe(404);
      expect((await call(token, "GET", `/registrations/${slug}/access`)).status).toBe(404);
      expect((await call(token, "PUT", `/registrations/${slug}/access`, { restricted: true })).status).toBe(404);
      expect((await call(token, "DELETE", `/registrations/${slug}`)).status).toBe(404);
    }
    // A local product cannot take over a connected appliance's key either.
    expect((await call(CONSOLE, "POST", "/registrations", { ...mybooks("x.firm.test"), slug: "vibe-mybooks-aaaaaa" })).status).toBe(500);
    expect(JSON.stringify([...w.rows.entries()])).toBe(before);
  });

  it("an appliance's token cannot move Vibe Auth, read its setup token or ask for the edge gate", async () => {
    expect((await call("tok-front", "POST", "/rebase", { host: "evil.test" })).status).toBe(403);
    expect((await call("tok-front", "GET", "/setup/token")).status).toBe(403);
    expect((await call(CONSOLE, "GET", "/setup/token")).status).toBe(200);
    expect((await call("tok-front", "POST", "/registrations", mybooks("front.firm.test", { edgeGate: true }))).body.error).toBe("edge_gate_local_only");
  });

  it("refuses a missing, wrong or retired token", async () => {
    for (const t of ["", "nope", "vba_gone"]) expect((await call(t, "GET", "/registrations")).status).toBe(401);
    expect((await call(CONSOLE, "GET", "/appliances/self")).status).toBe(403);
    w.setReady(false);
    expect((await call("tok-front", "GET", "/registrations")).status).toBe(503);
  });

  it("connects with a code and disconnects, taking only its own registrations", async () => {
    expect((await call("", "POST", "/appliances/connect", { code: "bad" })).body).toEqual({ error: "code_invalid" });
    const ok = await call("", "POST", "/appliances/connect", { code: "good" });
    expect(ok.body).toEqual({ appliance: { id: "aaaaaa", name: "Front office" }, token: "tok-front", address: "https://auth.firm.test/vibe-auth", brand: "Test Firm", version: "1.0.32" });
    await call(CONSOLE, "POST", "/registrations", mybooks("books.firm.test"));
    await call("tok-front", "POST", "/registrations", mybooks("front.firm.test"));
    expect((await call("tok-front", "DELETE", "/appliances/self")).body).toEqual({ ok: true });
    expect([...w.rows.keys()]).toEqual(["vibe-mybooks"]);
    expect([...w.apps.keys()]).toEqual(["vibe-mybooks"]);
    expect(w.revoked).toEqual(["aaaaaa"]);
  });
});
