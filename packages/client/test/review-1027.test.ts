import { afterEach, describe, expect, it } from "vitest";
import { createVibeAuth } from "../src/index.js";
import { safeReturnTo } from "../src/http.js";
import { FakeIdp } from "./fake-idp.js";
import { loginViaBrowser, MemorySessions, startHarness, type Harness } from "./harness.js";

/** v1.0.27: defects found by the pre-production review (open redirect, D34 hold, timer crash, handle()). */

let idp: FakeIdp | undefined;
let h: Harness | undefined;
afterEach(async () => {
  await h?.stop();
  await idp?.stop();
  h = undefined;
  idp = undefined;
});
const baseUser = { sub: "u-100", email: "kurt@kisaes.com", email_verified: true, name: "Kurt", groups: ["vibe-partner"], amr: ["pwd", "otp"] };
async function boot(extra: Record<string, unknown> = {}) {
  idp = await new FakeIdp({ clientId: "ref-client", clientSecret: "s3cret", user: { ...baseUser } }).start();
  h = await startHarness({ VIBE_AUTH_MODE: "both", VIBE_OIDC_ISSUER: idp.issuer, VIBE_OIDC_CLIENT_ID: "ref-client", VIBE_OIDC_CLIENT_SECRET: "s3cret" }, extra);
  idp.backchannelUri = h.base + "/auth/oidc/backchannel";
}

describe("return_to never leaves the origin", () => {
  it.each(["/\t/evil.example", "/\\evil.example", "/\t\\evil.example", "/x\\..\\..\\/evil", "/\u0000/evil", "/\r\n/evil", "//evil.example", "https://evil.example", "evil"])(
    "refuses %j",
    (v) => expect(safeReturnTo(v, "/home")).toBe("/home"),
  );
  it.each(["/", "/dash", "/a/b?c=d#e", "/ref/api/me?x=%2F%2Fy"])("keeps %j", (v) => expect(safeReturnTo(v, "/home")).toBe(v));

  it("a tab-smuggled return_to lands on the fallback after sign-in", async () => {
    await boot();
    const r = await loginViaBrowser(h!.base, "/auth/oidc/start?return_to=/%09/evil.example");
    expect(new URL(r.location, h!.base).origin).toBe(new URL(h!.base).origin);
  });
});

describe("D34: a held back-channel logout is not put off by restarting step-up", () => {
  it("is carried out within the hold lifetime even when reauth keeps restarting", async () => {
    await boot({ reauthHoldMs: 300 });
    const r = await loginViaBrowser(h!.base, "/auth/oidc/start?return_to=/dash");
    const sid = r.cookies.find((c) => c.startsWith("sid="))!.slice(4);
    const cookie = r.cookies.join("; ");
    const opSid = h!.sessions.store.get(sid)!.identity.sid!;
    await fetch(h!.base + "/auth/oidc/start?reauth=1", { redirect: "manual", headers: { cookie } });
    expect(await idp!.sendBackchannelLogout(opSid)).toBe(200);
    expect(h!.sessions.store.has(sid)).toBe(true);
    for (let i = 0; i < 8; i++) {
      await new Promise((res) => setTimeout(res, 250));
      await fetch(h!.base + "/auth/oidc/start?reauth=1", { redirect: "manual", headers: { cookie } });
    }
    expect(h!.sessions.store.has(sid)).toBe(false);
  });

  it("a failing session store at hold expiry is logged, not an unhandled rejection", async () => {
    const sessions = new MemorySessions();
    await boot({ session: sessions, reauthHoldMs: 100 });
    const r = await loginViaBrowser(h!.base);
    const sid = r.cookies.find((c) => c.startsWith("sid="))!.slice(4);
    const opSid = h!.sessions.store.get(sid)!.identity.sid!;
    await fetch(h!.base + "/auth/oidc/start?reauth=1", { redirect: "manual", headers: { cookie: r.cookies.join("; ") } });
    (sessions as unknown as { destroyByIdentity: unknown }).destroyByIdentity = async () => {
      throw new Error("session store down");
    };
    const seen: unknown[] = [];
    const on = (e: unknown) => seen.push(e);
    process.on("unhandledRejection", on);
    try {
      expect(await idp!.sendBackchannelLogout(opSid)).toBe(200);
      await new Promise((res) => setTimeout(res, 1500));
    } finally {
      process.off("unhandledRejection", on);
    }
    expect(seen).toHaveLength(0);
  });
});

it("handle() turns a throwing adapter into its JSON 500 without the error text", async () => {
  const boom = async () => {
    throw new Error("db password=hunter2 connection refused");
  };
  const auth = createVibeAuth({
    product: { slug: "x", name: "X", roles: { roles: ["admin"], adminRole: "admin" } },
    users: {} as never,
    session: { currentUserId: boom } as never,
    env: { VIBE_AUTH_MODE: "local" },
    logger: { info() {}, warn() {}, error() {} },
  });
  const r = await auth.handle({ method: "GET", url: "/auth/me", headers: {}, raw: { req: {}, res: {} } } as never);
  expect(r).toMatchObject({ status: 500 });
  expect(JSON.stringify(r)).not.toContain("hunter2");
});
