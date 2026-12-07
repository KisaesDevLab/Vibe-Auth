import { afterEach, describe, expect, it } from "vitest";
import { exchangeCode, loadEnvConfig, loginErrorFromSearch, TokenExchangeError, type ResolvedProvider } from "../src/index.js";
import { FakeIdp } from "./fake-idp.js";
import { loginViaBrowser, startHarness, type Harness } from "./harness.js";

/**
 * 1.0.29, found by an end-to-end test of MyBooks firm sign-in through a real Vibe Appliance:
 * - `/auth/status` said reachable while authentik was stopped (discovery is cached for 6 hours),
 *   so the login page offered "Sign in with <firm>" and start sent the browser to a blank 502;
 * - a slow authentik turned a sign-in into a failure at the callback (exchange 10 s, keys 5 s).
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
const urlOf = (input: Parameters<typeof fetch>[0]) => (typeof input === "string" ? input : input instanceof URL ? input.href : input.url);

type Status = { oidc: { reachable: boolean; lastError?: string } };
const status = async () => (await (await fetch(h!.base + "/auth/status")).json()) as Status;

async function boot(extra: Parameters<typeof startHarness>[1] = {}, env: Record<string, string> = {}) {
  idp = await new FakeIdp({ clientId: "ref-client", clientSecret: "s3cret", user: { ...baseUser } }).start();
  h = await startHarness({ VIBE_AUTH_MODE: "both", VIBE_OIDC_ISSUER: idp.issuer, VIBE_OIDC_CLIENT_ID: "ref-client", VIBE_OIDC_CLIENT_SECRET: "s3cret", ...env }, extra);
  expect(await h.auth.ready()).toBe(true);
}

/** A fetch the test can take the IdP away from, counting discovery requests. */
function switchableFetch() {
  const s = { down: false, hang: false, wellKnown: 0 };
  const f: typeof fetch = async (input, init) => {
    const url = urlOf(input);
    if (url.includes("/.well-known/openid-configuration")) s.wellKnown++;
    if (s.hang) {
      return await new Promise<Response>((_resolve, reject) => init?.signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError"))));
    }
    if (s.down) throw new TypeError("fetch failed", { cause: { code: "ECONNREFUSED" } });
    return fetch(input, init);
  };
  return { s, f };
}

describe("reachability is checked, not assumed from a cached discovery (1.0.29)", () => {
  it("status turns unreachable when the IdP stops, and start returns to the login page with the flag", async () => {
    await boot({ idpProbeCacheMs: 0 });
    expect((await status()).oidc.reachable).toBe(true);
    await idp!.stop();
    const s = await status();
    expect(s.oidc.reachable).toBe(false);
    expect(s.oidc.lastError).toMatch(/identity provider unreachable/);
    expect(h!.auth.idpReachable).toBe(false);

    const start = await fetch(h!.base + "/auth/oidc/start?return_to=/dash", { redirect: "manual" });
    expect(start.status).toBe(302);
    expect(start.headers.get("location")).toBe("/login?vibe_auth_error=idp_unreachable");
    expect(start.headers.get("set-cookie")).toBeNull();
    // One audit event for going down, not one per status call.
    await status();
    expect(h!.events.filter((e) => e.type === "vibe.auth.idp.unreachable")).toHaveLength(1);
  });

  it("reports the IdP back once it answers again, without waiting for rediscovery", async () => {
    const { s, f } = switchableFetch();
    await boot({ fetch: f, idpProbeCacheMs: 0 });
    s.down = true;
    expect((await status()).oidc.reachable).toBe(false);
    s.down = false;
    const back = await status();
    expect(back.oidc.reachable).toBe(true);
    expect(back.oidc.lastError).toBeUndefined();
    expect((await loginViaBrowser(h!.base, "/auth/oidc/start?return_to=/dash")).location).toBe("/dash");
  });

  it("a probe that gets no answer gives up after idpProbeTimeoutMs", async () => {
    const { s, f } = switchableFetch();
    await boot({ fetch: f, idpProbeCacheMs: 0, idpProbeTimeoutMs: 100 });
    s.hang = true;
    const t0 = Date.now();
    const st = await status();
    expect(Date.now() - t0).toBeLessThan(2000);
    expect(st.oidc.reachable).toBe(false);
    expect(st.oidc.lastError).toMatch(/no answer within 100 ms/);
  });

  it("a successful probe is reused for idpProbeCacheMs (default 30 s)", async () => {
    const { s, f } = switchableFetch();
    await boot({ fetch: f });
    const before = s.wellKnown;
    for (let i = 0; i < 3; i++) expect((await status()).oidc.reachable).toBe(true);
    expect(s.wellKnown).toBe(before);
  });

  it('idpUnavailable: "page" keeps the 503 page; desktop (loopback) sign-ins always get it', async () => {
    const { s, f } = switchableFetch();
    await boot({ fetch: f, idpProbeCacheMs: 0, idpUnavailable: "page" });
    s.down = true;
    const page = await fetch(h!.base + "/auth/oidc/start", { redirect: "manual" });
    expect(page.status).toBe(503);
    expect(await page.text()).toContain("is unavailable");
    await h!.stop();
    await idp!.stop();

    const sw = switchableFetch();
    await boot({ fetch: sw.f, idpProbeCacheMs: 0 });
    sw.s.down = true;
    const loop = await fetch(h!.base + "/auth/oidc/start?loopback_port=50000", { redirect: "manual" });
    expect(loop.status).toBe(503);
  });

  it("loginErrorFromSearch reads the flag", () => {
    expect(loginErrorFromSearch("?vibe_auth_error=idp_unreachable")).toBe("idp_unreachable");
    expect(loginErrorFromSearch("?x=1")).toBeNull();
    expect(loginErrorFromSearch("?vibe_auth_error=%3Cscript%3E")).toBeNull();
  });
});

describe("token exchange: longer timeout, one retry when there was no answer (1.0.29)", () => {
  it("VIBE_OIDC_TIMEOUT_MS defaults to 15000 and is read from the environment", () => {
    expect(loadEnvConfig({}).VIBE_OIDC_TIMEOUT_MS).toBe(15_000);
    expect(loadEnvConfig({ VIBE_OIDC_TIMEOUT_MS: "30000" }).VIBE_OIDC_TIMEOUT_MS).toBe(30_000);
    expect(() => loadEnvConfig({ VIBE_OIDC_TIMEOUT_MS: "10" })).toThrow(/VIBE_OIDC_TIMEOUT_MS/);
  });

  it("a connection error before the request reached the IdP is retried and the sign-in completes", async () => {
    let failed = 0;
    const f: typeof fetch = async (input, init) => {
      if (urlOf(input).endsWith("/token/") && failed === 0) {
        failed++;
        throw new TypeError("fetch failed", { cause: { code: "ECONNREFUSED" } });
      }
      return fetch(input, init);
    };
    await boot({ fetch: f });
    const r = await loginViaBrowser(h!.base, "/auth/oidc/start?return_to=/dash");
    expect(r.location).toBe("/dash");
    expect(failed).toBe(1);
    expect(idp!.tokenRequests).toHaveLength(1);
  });

  it("a timeout after the IdP used the code reports the timeout, not invalid_grant", async () => {
    let first = true;
    const f: typeof fetch = async (input, init) => {
      if (urlOf(input).endsWith("/token/") && first) {
        first = false;
        // The IdP gets the request and spends the code, but the answer comes too late.
        const { signal, ...rest } = init ?? {};
        await (await fetch(input, rest)).text();
        return await new Promise<Response>((_resolve, reject) => {
          if (signal?.aborted) reject(new DOMException("aborted", "AbortError"));
          signal?.addEventListener("abort", () => reject(new DOMException("aborted", "AbortError")));
        });
      }
      return fetch(input, init);
    };
    await boot({ fetch: f, idpTimeoutMs: 300 });
    const r = await loginViaBrowser(h!.base, "/auth/oidc/start?return_to=/dash");
    expect(r.status).toBe(401);
    expect(r.body).toContain("took too long");
    expect(idp!.tokenRequests).toHaveLength(2);
    const failure = h!.events.find((e) => e.type === "vibe.auth.login.failure");
    expect(failure?.reason).toBe("idp_timeout");
    expect(String(failure?.detail)).toMatch(/did not answer within 300 ms.*invalid_grant/);
  });
});

describe("exchangeCode retry rules (1.0.29)", () => {
  const provider = { tokenEndpoint: "http://idp.test/token/", internalHeaders: {} } as unknown as ResolvedProvider;
  const base = { provider, clientId: "c", redirectUri: "http://app.test/cb", code: "abc", codeVerifier: "v", retryDelayMs: 0 };
  const jsonRes = (status: number, body: Record<string, unknown>) => new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
  function scripted(...steps: Array<() => Response | Promise<Response>>) {
    const calls = { n: 0 };
    const f: typeof fetch = async () => {
      const step = steps[calls.n++];
      if (!step) throw new Error("unexpected extra request");
      return step();
    };
    return { calls, f };
  }
  const refused = () => {
    throw new TypeError("fetch failed", { cause: { code: "ECONNREFUSED" } });
  };
  const ok = () => jsonRes(200, { access_token: "at", token_type: "Bearer", id_token: "x.y.z" });

  it("never retries an OAuth error answer", async () => {
    const { calls, f } = scripted(() => jsonRes(400, { error: "invalid_grant", error_description: "used" }));
    const err = await exchangeCode({ ...base, fetch: f }).catch((e: unknown) => e);
    expect(calls.n).toBe(1);
    expect(err).toBeInstanceOf(TokenExchangeError);
    expect(err).toMatchObject({ kind: "oauth", oauthError: "invalid_grant", status: 400, retried: false, message: "token endpoint 400: invalid_grant used" });
  });

  it("never retries an HTTP error answer (e.g. a proxy 502)", async () => {
    const { calls, f } = scripted(() => new Response("bad gateway", { status: 502 }));
    const err = await exchangeCode({ ...base, fetch: f }).catch((e: unknown) => e);
    expect(calls.n).toBe(1);
    expect(err).toMatchObject({ kind: "http", status: 502 });
  });

  it("retries once after a connection error", async () => {
    const { calls, f } = scripted(refused, ok);
    expect((await exchangeCode({ ...base, fetch: f })).access_token).toBe("at");
    expect(calls.n).toBe(2);
  });

  it("gives up after the second failure, saying both", async () => {
    const { calls, f } = scripted(refused, refused);
    const err = await exchangeCode({ ...base, fetch: f }).catch((e: unknown) => e);
    expect(calls.n).toBe(2);
    expect(err).toMatchObject({ kind: "network", retried: true });
    expect((err as Error).message).toMatch(/ECONNREFUSED.*also on a retry/);
  });

  it("retry: false makes one attempt", async () => {
    const { calls, f } = scripted(refused, ok);
    await expect(exchangeCode({ ...base, fetch: f, retry: false })).rejects.toMatchObject({ kind: "network", retried: false });
    expect(calls.n).toBe(1);
  });
});
