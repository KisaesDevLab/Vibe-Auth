import { afterEach, describe, expect, it } from "vitest";
import { FakeIdp } from "./fake-idp.js";
import { LOGIN_COOKIE_PREFIX, type HttpResponse } from "../src/index.js";
import { vibeAuthFastify } from "../src/fastify.js";
import { absorbCookies, loginViaBrowser, startHarness, type Harness } from "./harness.js";

/**
 * 1.0.28: login CSRF. The OIDC `state` was checked only against the server-side store, so an
 * attacker could sign in at the IdP in their own browser, stop before the callback and send the
 * callback URL to a victim, whose browser then got a session as the attacker. The callback now
 * requires the cookie set on the browser that started the sign-in.
 */

let idp: FakeIdp | undefined;
let h: Harness | undefined;
afterEach(async () => {
  await h?.stop();
  await idp?.stop();
  h = undefined;
  idp = undefined;
});

const baseUser = { sub: "u-100", email: "kurt@kisaes.com", email_verified: true, name: "Kurt", groups: ["vibe-partner"], amr: ["pwd", "otp"] };

async function boot(extra: Parameters<typeof startHarness>[1] = {}, user: Record<string, unknown> = baseUser) {
  idp = await new FakeIdp({ clientId: "ref-client", clientSecret: "s3cret", user: { ...user } as typeof baseUser }).start();
  h = await startHarness({ VIBE_AUTH_MODE: "both", VIBE_OIDC_ISSUER: idp.issuer, VIBE_OIDC_CLIENT_ID: "ref-client", VIBE_OIDC_CLIENT_SECRET: "s3cret" }, extra);
  idp.backchannelUri = h.base + "/auth/oidc/backchannel";
  return h;
}

/** Start in a browser (jar) and go through the IdP, stopping before the callback. Returns the callback URL. */
async function toCallback(base: string, startPath: string, jar: string[], headers: Record<string, string> = {}) {
  let url = base + startPath;
  for (let i = 0; i < 6; i++) {
    const res = await fetch(url, { redirect: "manual", headers: { ...headers, cookie: jar.join("; ") } });
    absorbCookies(jar, res);
    const loc = res.headers.get("location");
    if (!loc) throw new Error(`no redirect from ${url}: ${res.status}`);
    url = new URL(loc, url).toString();
    if (url.includes("/auth/oidc/callback")) return url;
  }
  throw new Error("never reached the callback");
}

const loginCookies = (jar: string[]) => jar.filter((c) => c.startsWith(LOGIN_COOKIE_PREFIX));

describe("login CSRF: the callback must come back to the browser that started sign-in", () => {
  it("a callback replayed in another (cookie-less) browser is refused and audited", async () => {
    const h = await boot();
    const attacker: string[] = [];
    const cb = await toCallback(h.base, "/auth/oidc/start", attacker);
    expect(loginCookies(attacker)).toHaveLength(1);

    const victim = await fetch(cb, { redirect: "manual" });
    expect(victim.status).toBe(401);
    const page = await victim.text();
    expect(page).toContain("Sign-in failed");
    expect(page).toMatch(/Start sign-in again/);
    expect(victim.headers.getSetCookie().some((c) => c.startsWith("sid="))).toBe(false);
    expect(h.sessions.store.size).toBe(0);
    expect(h.users.rows.size).toBe(0); // not even JIT-provisioned
    expect(h.events.some((e) => e.type === "vibe.auth.login.failure" && e.reason === "browser_mismatch")).toBe(true);

    // The state is spent: the attacker's own browser cannot finish it either.
    const late = await fetch(cb, { redirect: "manual", headers: { cookie: attacker.join("; ") } });
    expect(late.status).toBe(400);
  });

  it("a forged cookie value is refused", async () => {
    const h = await boot();
    const jar: string[] = [];
    const cb = await toCallback(h.base, "/auth/oidc/start", jar);
    const forged = jar.map((c) => (c.startsWith(LOGIN_COOKIE_PREFIX) ? c.replace(/=.*/, "=nope") : c));
    const r = await fetch(cb, { redirect: "manual", headers: { cookie: forged.join("; ") } });
    expect(r.status).toBe(401);
    expect(h.sessions.store.size).toBe(0);
  });

  it("a normal sign-in sets a scoped, HttpOnly, SameSite=Lax cookie and clears it at the callback", async () => {
    const h = await boot();
    const start = await fetch(h.base + "/auth/oidc/start?return_to=/dash", { redirect: "manual" });
    const set = start.headers.getSetCookie();
    expect(set).toHaveLength(1);
    expect(set[0]).toMatch(new RegExp(`^${LOGIN_COOKIE_PREFIX}[A-Za-z0-9_-]+=[A-Za-z0-9_-]{43}; `));
    expect(set[0]).toContain("Path=/auth/oidc/callback");
    expect(set[0]).toContain("Max-Age=300");
    expect(set[0]).toContain("HttpOnly");
    expect(set[0]).toContain("SameSite=Lax");
    expect(set[0]).not.toContain("Secure"); // plain http, as on the LAN appliance

    const r = await loginViaBrowser(h.base, "/auth/oidc/start?return_to=/dash");
    expect(r.location).toBe("/dash");
    expect(r.cookies.some((c) => c.startsWith("sid="))).toBe(true);
    expect(loginCookies(r.cookies)).toHaveLength(0);
  });

  it("Express: the session cookie and the clearing cookie both reach the browser", async () => {
    const h = await boot();
    const jar: string[] = [];
    const cb = await toCallback(h.base, "/auth/oidc/start", jar);
    const r = await fetch(cb, { redirect: "manual", headers: { cookie: jar.join("; ") } });
    expect(r.status).toBe(302);
    const set = r.headers.getSetCookie();
    expect(set.some((c) => c.startsWith("sid="))).toBe(true);
    expect(set.some((c) => c.startsWith(LOGIN_COOKIE_PREFIX) && /Max-Age=0;/.test(c))).toBe(true);
  });

  it("two tabs can sign in at the same time, finishing in either order", async () => {
    const h = await boot();
    const jar: string[] = [];
    const a = await toCallback(h.base, "/auth/oidc/start?return_to=/a", jar);
    const b = await toCallback(h.base, "/auth/oidc/start?return_to=/b", jar);
    expect(loginCookies(jar)).toHaveLength(2);
    const rb = await fetch(b, { redirect: "manual", headers: { cookie: jar.join("; ") } });
    absorbCookies(jar, rb);
    expect(rb.headers.get("location")).toBe("/b");
    const ra = await fetch(a, { redirect: "manual", headers: { cookie: jar.join("; ") } });
    absorbCookies(jar, ra);
    expect(ra.headers.get("location")).toBe("/a");
    expect(loginCookies(jar)).toHaveLength(0);
  });

  it("Secure follows the scheme: https behind the proxy, the prefixed public URL as the Path", async () => {
    const h = await boot({ publicUrl: "https://firm.example/tb", basePath: "" });
    const https = await fetch(h.base + "/auth/oidc/start", { redirect: "manual", headers: { "x-forwarded-proto": "https", "x-forwarded-host": "firm.example" } });
    const c = https.headers.getSetCookie()[0]!;
    expect(c).toContain("Path=/tb/auth/oidc/callback"); // the proxy strips /tb; the browser does not
    expect(c).toContain("; Secure");
    // Browsing over plain http: a Secure cookie would be dropped, so it is not marked Secure.
    const http = await fetch(h.base + "/auth/oidc/start", { redirect: "manual", headers: { "x-forwarded-proto": "http" } });
    expect(http.headers.getSetCookie()[0]).not.toContain("Secure");
  });

  it("an http public URL (LAN appliance) never marks it Secure, and the product can decide", async () => {
    const lan = await boot({ publicUrl: "http://192.168.68.50/ref" });
    const r = await fetch(lan.base + "/auth/oidc/start", { redirect: "manual", headers: { "x-forwarded-proto": "https" } });
    expect(r.headers.getSetCookie()[0]).toContain("Path=/ref/auth/oidc/callback");
    expect(r.headers.getSetCookie()[0]).not.toContain("Secure");
    await lan.stop();
    h = await startHarness({ VIBE_AUTH_MODE: "both", VIBE_OIDC_ISSUER: idp!.issuer, VIBE_OIDC_CLIENT_ID: "ref-client", VIBE_OIDC_CLIENT_SECRET: "s3cret" }, { loginCookieSecure: () => true });
    const forced = await fetch(h.base + "/auth/oidc/start", { redirect: "manual" });
    expect(forced.headers.getSetCookie()[0]).toContain("; Secure");
  });

  it("step-up: works in the same browser, refused when replayed elsewhere", async () => {
    const h = await boot();
    const s = await loginViaBrowser(h.base, "/auth/oidc/start?return_to=/dash");
    const sid = s.cookies.find((c) => c.startsWith("sid="))!.slice(4);
    const ok = await loginViaBrowser(h.base, "/auth/oidc/start?reauth=1&return_to=/adjustments/9", [...s.cookies]);
    expect(ok.location).toBe("/adjustments/9");
    expect(h.sessions.stepUps.has(sid)).toBe(true);

    // The session cookie alone is not enough: the sign-in cookie of THIS step-up must come too.
    h.sessions.stepUps.clear();
    const jar = [...s.cookies];
    const cb = await toCallback(h.base, "/auth/oidc/start?reauth=1", jar);
    const r = await fetch(cb, { redirect: "manual", headers: { cookie: s.cookies.join("; ") } });
    expect(r.status).toBe(401);
    expect(h.sessions.stepUps.size).toBe(0);
  });

  it("Test connection popup: works in the same browser, a replayed callback reports failure", async () => {
    const h = await boot();
    const s = await loginViaBrowser(h.base);
    const uid = h.sessions.store.get(s.cookies.find((c) => c.startsWith("sid="))!.slice(4))!.userId;
    await h.users.setRole(uid, "admin");
    const popup = await loginViaBrowser(h.base, "/auth/oidc/start?test=1", [...s.cookies]);
    expect(popup.status).toBe(200);
    expect(popup.body).toContain("Connection test passed");

    const jar = [...s.cookies];
    const cb = await toCallback(h.base, "/auth/oidc/start?test=1", jar);
    const r = await fetch(cb, { redirect: "manual", headers: { cookie: s.cookies.join("; ") } });
    const body = await r.text();
    expect(body).toContain("Connection test failed");
    expect(body).toContain("browser_mismatch");
  });

  it("Tauri loopback: the system browser that started sign-in gets the hand-off; a replay elsewhere gets nothing", async () => {
    const h = await boot();
    const r = await loginViaBrowser(h.base, "/auth/oidc/start?loopback_port=50123");
    expect(r.status).toBe(200);
    expect(r.body).toMatch(/127\.0\.0\.1:50123\/callback\?code=/);

    const cb = await toCallback(h.base, "/auth/oidc/start?loopback_port=50123", []);
    const replay = await fetch(cb, { redirect: "manual" });
    expect(replay.status).toBe(401);
    expect(await replay.text()).not.toMatch(/127\.0\.0\.1:50123/);
  });
});

describe("Fastify plugin emits every cookie", () => {
  it("calls reply.header('set-cookie', …) once per cookie", async () => {
    let handler: ((req: unknown, reply: unknown) => Promise<unknown>) | undefined;
    const r: HttpResponse = { status: 302, headers: { location: "/x" }, body: "", cookies: ["a=1; Path=/", "b=2; Path=/"] };
    const auth = { basePath: "", handle: async () => r } as unknown as Parameters<typeof vibeAuthFastify>[1]["auth"];
    await vibeAuthFastify({ route: (o: { handler: typeof handler }) => void (handler = o.handler) } as never, { auth });
    const calls: [string, string][] = [];
    const reply = {
      status: () => reply,
      header: (k: string, v: string) => (calls.push([k, v]), reply),
      send: () => undefined,
    };
    await handler!({ method: "GET", url: "/auth/oidc/callback", headers: {} }, reply);
    expect(calls.filter(([k]) => k === "set-cookie").map(([, v]) => v)).toEqual(["a=1; Path=/", "b=2; Path=/"]);
  });
});

describe("requireResolvedRole (1.0.28, opt-in)", () => {
  it("default: a linked user whose groups were all removed keeps the stored role (products unchanged)", async () => {
    const h = await boot();
    await loginViaBrowser(h.base);
    const before = (await h.users.findByEmail("kurt@kisaes.com"))!.role;
    idp!.user = { ...idp!.user, groups: [] };
    const r = await loginViaBrowser(h.base, "/auth/oidc/start?return_to=/dash");
    expect(r.location).toBe("/dash");
    expect((await h.users.findByEmail("kurt@kisaes.com"))?.role).toBe(before);
  });

  it("on: the same user is refused with no_role and gets no session", async () => {
    const h = await boot({ requireResolvedRole: true });
    await loginViaBrowser(h.base);
    expect(h.sessions.store.size).toBe(1);
    idp!.user = { ...idp!.user, groups: [] };
    const r = await loginViaBrowser(h.base, "/auth/oidc/start?return_to=/dash");
    expect(r.status).toBe(401);
    expect(r.body).toContain("not assigned to any role");
    expect(h.sessions.store.size).toBe(1);
    expect(h.events.some((e) => e.type === "vibe.auth.login.failure" && e.reason === "no_role")).toBe(true);
  });

  it("on: an existing local account found by email is refused before it is linked", async () => {
    const h = await boot({ requireResolvedRole: true }, { ...baseUser, groups: [] });
    await h.users.createLocalUser({ username: "kurt", email: "kurt@kisaes.com", name: "K", role: "admin", password: "pw" });
    const r = await loginViaBrowser(h.base);
    expect(r.status).toBe(401);
    expect(h.sessions.store.size).toBe(0);
    expect(await h.auth.identities.listForUser("1")).toHaveLength(0);
  });
});
