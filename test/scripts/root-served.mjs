#!/usr/bin/env node
/**
 * Root-served end-to-end check (the Appliance's subdomain-per-app layout) against
 * test/compose.yml + test/compose.root-served.yml on real authentik:
 *
 *   docker compose -f test/compose.yml -f test/compose.root-served.yml --env-file test/.env up -d --build
 *   node test/scripts/root-served.mjs
 *
 * The broker is served at the ROOT of http://auth.localhost:18080 (VIBE_AUTH_BASE_PATH=/,
 * VIBE_AUTH_APPLIANCE_ORIGIN), next to authentik's /auth/ mount. Its own admin sign-in must
 * therefore live under /broker/auth/oidc/* (config.ts brokerAuthPath), never under /auth/oidc/*
 * (that path belongs to authentik). Proves:
 *   1. /health ok, /version reports the root-served public bases
 *   2. setup wizard completes; its links have no /vibe-auth prefix
 *   3. /, /broker, /broker/, /broker/admin redirect to /admin; the admin API's login hint and the
 *      vibe-auth-admin provider's redirect / back-channel URIs are under /broker/
 *   4. the first admin signs in to the console (MFA enrolment) round-tripping through
 *      /broker/auth/oidc/callback with no hop into /auth/oidc/*, and lands on /admin
 *   5. the overview's signOutUrl signs out through authentik's end-session and back to the broker
 *   6. the ref-app (its own host, ref.localhost) registers, a user signs in to it and out
 *
 * *.localhost is resolved to loopback here the way browsers do (Node's resolver does not).
 * Runs on the host; restarts the ref-app through docker compose with both compose files.
 */
import dns from "node:dns";
import { execSync } from "node:child_process";
import { createHmac } from "node:crypto";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

// VIBE_TEST_LOOPBACK: where *.localhost goes (default "localhost"). On a Windows host where WSL's
// wslrelay also listens on 127.0.0.1:18080 and now and then resets a connection, point it at a
// host address Docker Desktop itself listens on (e.g. a vEthernet IPv4).
const LOOPBACK = process.env.VIBE_TEST_LOOPBACK ?? "localhost";
const lookup = dns.lookup;
dns.lookup = (host, opts, cb) => {
  if (typeof opts === "function") [cb, opts] = [opts, {}];
  return lookup.call(dns, /\.localhost$/i.test(host) ? LOOPBACK : host, opts, cb);
};

// A port forwarder that resets a connection mid-run (see VIBE_TEST_LOOPBACK): retry GETs only. A reset POST
// may already have been processed (a replayed TOTP code is refused), so it fails loudly instead.
const realFetch = globalThis.fetch;
globalThis.fetch = async (url, init) => {
  for (let i = 0; ; i++) {
    try {
      return await realFetch(url, init);
    } catch (e) {
      if (e?.cause?.code === "ECONNRESET") console.log(`(connection reset: ${init?.method ?? "GET"} ${String(url).slice(0, 120)})`);
      if (i >= 3 || e?.cause?.code !== "ECONNRESET" || (init?.method ?? "GET") !== "GET") throw e;
      await new Promise((r) => setTimeout(r, 1000));
    }
  }
};

const here = dirname(fileURLToPath(import.meta.url));
const testDir = join(here, "..");
const env = Object.fromEntries(
  readFileSync(join(testDir, ".env"), "utf8")
    .split("\n")
    .filter((l) => l && !l.startsWith("#"))
    .map((l) => l.split("=").map((s) => s.trim()))
    .map(([k, ...v]) => [k, v.join("=")]),
);
const BROKER = process.env.VIBE_TEST_AUTH_ORIGIN ?? "http://auth.localhost:18080";
const AK = `${BROKER}/auth`;
const APP = `${process.env.VIBE_TEST_APP_ORIGIN ?? "http://ref.localhost:18080"}/ref`;
const consoleHeaders = { authorization: `Bearer ${env.CONSOLE_TOKEN}`, "content-type": "application/json" };
const akHeaders = { authorization: `Bearer ${env.AUTHENTIK_TOKEN}`, "content-type": "application/json", accept: "application/json" };

let failures = 0;
function check(name, ok, detail = "") {
  console.log(`${ok ? "PASS" : "FAIL"}  ${name}${detail ? " — " + String(detail).slice(0, 300) : ""}`);
  if (!ok) failures++;
}
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function json(url, init = {}) {
  const res = await fetch(url, init);
  const text = await res.text();
  let body = text;
  try {
    body = JSON.parse(text);
  } catch {}
  return { status: res.status, body, headers: res.headers };
}
function compose(args) {
  execSync(`docker compose -f "${join(testDir, "compose.yml")}" -f "${join(testDir, "compose.root-served.yml")}" --env-file "${join(testDir, ".env")}" ${args}`, { stdio: "inherit" });
}
const path = (u) => new URL(u).pathname;
const redirectOf = async (url) => {
  const r = await fetch(url, { redirect: "manual" });
  return { status: r.status, location: r.headers.get("location") ?? "" };
};

// ---- TOTP (RFC 6238)
function base32Decode(s) {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const c of s.replace(/=+$/, "").toUpperCase()) {
    const v = alphabet.indexOf(c);
    if (v >= 0) bits += v.toString(2).padStart(5, "0");
  }
  const out = [];
  for (let i = 0; i + 8 <= bits.length; i += 8) out.push(parseInt(bits.slice(i, i + 8), 2));
  return Buffer.from(out);
}
let lastTotpCounter = -1;
async function freshTotpWindow(step = 30) {
  let counter = Math.floor(Date.now() / 1000 / step);
  if (counter === lastTotpCounter) {
    await sleep((counter + 1) * step * 1000 - Date.now() + 500);
    counter = Math.floor(Date.now() / 1000 / step);
  }
  lastTotpCounter = counter;
}
function totp(secretB32, step = 30, digits = 6) {
  const buf = Buffer.alloc(8);
  buf.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 1000 / step)));
  const h = createHmac("sha1", base32Decode(secretB32)).update(buf).digest();
  const off = h[h.length - 1] & 0xf;
  const code = ((h[off] & 0x7f) << 24) | (h[off + 1] << 16) | (h[off + 2] << 8) | h[off + 3];
  return String(code % 10 ** digits).padStart(digits, "0");
}

/** Re-runs: drop a user's TOTP/static devices so the next sign-in enrols afresh (the secret lives only in this process). */
async function clearMfa(username) {
  const u = (await json(`${AK}/api/v3/core/users/?username=${encodeURIComponent(username)}`, { headers: akHeaders })).body.results?.find((x) => x.username === username);
  if (!u) return;
  for (const d of (await json(`${AK}/api/v3/authenticators/admin/all/?user=${u.pk}`, { headers: akHeaders })).body ?? []) {
    const kind = /totp/i.test(d.type) ? "totp" : /static/i.test(d.type) ? "static" : null;
    if (kind) await fetch(`${AK}/api/v3/authenticators/admin/${kind}/${d.pk}/`, { method: "DELETE", headers: akHeaders });
  }
}

// ---- cookie jar + redirect follower that records every hop
class Jar {
  constructor() {
    this.map = new Map();
    this.trail = [];
  }
  absorb(res) {
    for (const c of res.headers.getSetCookie?.() ?? []) {
      const [kv] = c.split(";");
      const [k, ...v] = kv.split("=");
      this.map.set(k.trim(), v.join("="));
    }
  }
  header() {
    return [...this.map].map(([k, v]) => `${k}=${v}`).join("; ");
  }
}
async function follow(url, jar, maxHops = 12) {
  let hops = 0;
  for (;;) {
    jar.trail.push(url);
    const res = await fetch(url, { redirect: "manual", headers: { cookie: jar.header() } });
    jar.absorb(res);
    const loc = res.headers.get("location");
    if (res.status >= 300 && res.status < 400 && loc && hops++ < maxHops) {
      url = new URL(loc, url).toString();
      continue;
    }
    return { res, url, body: await res.text() };
  }
}

/** Drive authentik's flows (identification, password, TOTP enrolment/validation, consent, logout) until the browser leaves authentik. */
async function runThroughAuthentik(startUrl, jar, who) {
  let current = await follow(startUrl, jar);
  for (let round = 0; round < 6; round++) {
    const m = /^\/auth\/if\/flow\/([^/]+)\//.exec(path(current.url));
    if (!m || new URL(current.url).origin !== new URL(AK).origin) return current;
    const slug = m[1];
    const query = new URL(current.url).searchParams.toString();
    // authentik's front answers 503 {"error":"authentik starting"} while a timed-out web worker restarts
    // (seen on a loaded Docker host); that request never reached a flow, so it is safe to send again.
    const execJson = async (body) => {
      for (let i = 0; ; i++) {
        const r = await execOnce(body);
        if (r.body?.error !== "authentik starting" || i >= 20) return r;
        await sleep(3000);
      }
    };
    const execOnce = async (body) => {
      let url = `${AK}/api/v3/flows/executor/${slug}/?query=${encodeURIComponent(query)}`;
      let r;
      for (let hop = 0; hop < 4; hop++) {
        r = await fetch(url, {
          method: body && hop === 0 ? "POST" : "GET",
          headers: { cookie: jar.header(), "content-type": "application/json", accept: "application/json", "x-authentik-csrf": (/(?:^|; )authentik_csrf=([^;]+)/.exec(jar.header()) ?? [])[1] ?? "" },
          body: body && hop === 0 ? JSON.stringify(body) : undefined,
          redirect: "manual",
        });
        jar.absorb(r);
        const loc = r.headers.get("location");
        if (r.status >= 300 && r.status < 400 && loc && /\/flows\/executor\//.test(loc)) {
          url = new URL(loc, AK + "/").toString();
          continue;
        }
        break;
      }
      const text = await r.text();
      try {
        return { status: r.status, body: JSON.parse(text) };
      } catch {
        return { status: r.status, body: { component: "__unparseable__", text: text.slice(0, 300) } };
      }
    };
    let ch = await execJson();
    let to = null;
    for (let step = 0; step < 15; step++) {
      const comp = ch.body.component;
      if (comp === "ak-stage-identification") ch = await execJson({ component: comp, uid_field: who.username, password: who.password });
      else if (comp === "ak-stage-password") ch = await execJson({ component: comp, password: who.password });
      else if (comp === "ak-stage-authenticator-validate") {
        const totpDev = (ch.body.device_challenges ?? []).find((d) => d.device_class === "totp");
        if (totpDev && who.totpSecret) {
          await freshTotpWindow();
          ch = await execJson({ component: comp, code: totp(who.totpSecret), selected_challenge: totpDev });
        } else if ((ch.body.configuration_stages ?? []).length) {
          const cfg = ch.body.configuration_stages.find((s) => /totp/i.test(s.name)) ?? ch.body.configuration_stages[0];
          ch = await execJson({ component: comp, selected_stage: cfg.pk });
        } else {
          check("unexpected validate challenge", false, JSON.stringify(ch.body));
          return current;
        }
      } else if (comp === "ak-stage-authenticator-totp") {
        who.totpSecret = /[?&]secret=([A-Z2-7]+)/i.exec(ch.body.config_url ?? "")?.[1];
        await freshTotpWindow();
        ch = await execJson({ component: comp, code: totp(who.totpSecret) });
      } else if (comp === "ak-stage-consent") ch = await execJson({ component: comp, token: ch.body.token });
      else if (comp === "ak-stage-user-login") ch = await execJson({ component: comp, remember_me: false });
      else if (comp === "xak-flow-redirect") {
        to = ch.body.to;
        break;
      } else {
        check(`unexpected stage ${comp} in flow ${slug}`, false, JSON.stringify(ch.body));
        return current;
      }
      if (ch.body.response_errors && Object.keys(ch.body.response_errors).length) {
        check(`stage ${comp} rejected input`, false, JSON.stringify(ch.body.response_errors));
        return current;
      }
    }
    if (!to) return current;
    current = await follow(new URL(to, AK + "/").toString(), jar);
  }
  return current;
}

async function main() {
  // 1. health / version
  let health;
  for (let i = 0; i < 180; i++) {
    health = await json(`${BROKER}/health`).catch((e) => ({ status: 0, body: String(e.cause ?? e) }));
    if (health.status === 200) break;
    await sleep(5000);
  }
  check("broker /health ok at the root of the auth host", health.status === 200 && health.body.ok === true, JSON.stringify(health.body));
  const version = await json(`${BROKER}/version`);
  check("/version: authentik public base is {origin}/auth (subpath routing from the Appliance origin)", version.body.publicBase === AK && version.body.routing === "subpath", JSON.stringify(version.body));
  const stray = await fetch(`${BROKER}/vibe-auth/version`);
  check("nothing but /health (1.0.31) is served under a /vibe-auth prefix", stray.status === 404, `status ${stray.status}`);

  // 2. setup wizard
  const before = await json(`${BROKER}/setup/token`, { headers: consoleHeaders });
  check("console token protects /setup/token", (await fetch(`${BROKER}/setup/token`)).status === 401);
  if (!before.body.state?.done) {
    const open = await fetch(`${BROKER}/setup?token=${encodeURIComponent(env.SETUP_TOKEN)}`);
    const page = await open.text();
    check("setup wizard opens at /setup with the one-time token", open.status === 200 && /action="\/setup"/.test(page), `status ${open.status} form action ${/action="([^"]*)"/.exec(page)?.[1]}`);
    const form = new URLSearchParams({ token: env.SETUP_TOKEN, firmName: "Root Served CPA", adminName: "Rita", adminEmail: "rita@kisaes.com", password: "Correct-Horse-Battery-2" });
    const done = await fetch(`${BROKER}/setup`, { method: "POST", body: form, headers: { "content-type": "application/x-www-form-urlencoded" } });
    const doneHtml = await done.text();
    const links = [...doneHtml.matchAll(/href="([^"]+)"/g)].map((m) => m[1]);
    check("setup wizard completes", done.status === 200, `status ${done.status}`);
    check("confirmation page links the console at {origin}/admin (no /vibe-auth prefix)", links.includes(`${BROKER}/admin`) && !links.some((l) => /\/vibe-auth\//.test(l)), JSON.stringify(links));
  } else check("setup already done (re-run)", true);
  const after = await json(`${BROKER}/setup/token`, { headers: consoleHeaders });
  check("setup state done, token invalidated", after.body.state?.done === true && after.body.token === null);
  const closed = await redirectOf(`${BROKER}/setup?token=x`);
  check("setup wizard closed: /setup → /admin", closed.status === 302 && closed.location === "/admin", JSON.stringify(closed));

  // 3. routes and the admin app's registration
  for (const p of ["/", "/broker", "/broker/", "/broker/admin"]) {
    const r = await redirectOf(`${BROKER}${p}`);
    check(`${p} redirects to /admin`, r.status === 302 && r.location === "/admin", JSON.stringify(r));
  }
  const ui = await fetch(`${BROKER}/admin`);
  check("/admin serves the console UI", ui.status === 200 && /<html/i.test(await ui.text()), `status ${ui.status}`);
  const unauth = await json(`${BROKER}/api/admin/overview`);
  check("admin API without a session: 401 whose login hint is under /broker/auth/oidc/start", unauth.status === 401 && String(unauth.body.login).startsWith("/broker/auth/oidc/start?return_to=%2Fadmin"), JSON.stringify(unauth.body));
  const prov = (await json(`${AK}/api/v3/providers/oauth2/?search=vibe-auth-admin`, { headers: akHeaders })).body.results?.find((p) => p.client_id && /vibe-auth-admin/.test(p.name + p.client_id + (p.assigned_application_slug ?? "")));
  const uris = (prov?.redirect_uris ?? []).map((u) => `${u.redirect_uri_type ?? "authorization"}:${u.url}`);
  check("vibe-auth-admin provider: callback is {origin}/broker/auth/oidc/callback", uris.includes(`authorization:${BROKER}/broker/auth/oidc/callback`), JSON.stringify(uris));
  check("vibe-auth-admin provider: logged-out URI under /broker", uris.includes(`logout:${BROKER}/broker/auth/oidc/logged-out`), JSON.stringify(uris));
  check("vibe-auth-admin provider: back-channel URI under /broker", prov?.logout_uri === `${BROKER}/broker/auth/oidc/backchannel`, `${prov?.logout_uri} (${prov?.logout_method})`);
  check("no vibe-auth-admin URI points into authentik's /auth/oidc/", !uris.concat(prov?.logout_uri ?? "").some((u) => /\/\/[^/]+\/auth\/oidc\//.test(u)), JSON.stringify(uris));

  // 4. admin console sign-in (first sign-in enrols TOTP: MFA is enforced)
  const rita = { username: "rita@kisaes.com", password: "Correct-Horse-Battery-2", totpSecret: null };
  await clearMfa(rita.username);
  const jar = new Jar();
  const signIn = await runThroughAuthentik(new URL(unauth.body.login, BROKER).toString(), jar, rita);
  const trail = jar.trail.map((u) => `${new URL(u).host}${path(u)}`);
  check("admin sign-in lands on the console (/admin/)", /^\/admin\/?$/.test(path(signIn.url)) && signIn.res.status === 200, `${signIn.res.status} ${signIn.url}`);
  check("admin sign-in passes /broker/auth/oidc/start and /broker/auth/oidc/callback", trail.some((t) => t.endsWith("/broker/auth/oidc/start")) && trail.some((t) => t.endsWith("/broker/auth/oidc/callback")), trail.join(" → "));
  check("no hop of the admin sign-in went to /auth/oidc/* (authentik's mount)", !jar.trail.some((u) => path(u).startsWith("/auth/oidc/")), trail.join(" → "));
  check("TOTP enrolled during the admin's first sign-in", !!rita.totpSecret);
  const overview = await json(`${BROKER}/api/admin/overview`, { headers: { cookie: jar.header(), accept: "application/json" } });
  check("admin overview with the session", overview.status === 200 && overview.body.routing?.publicBase === AK, `${overview.status} ${JSON.stringify(overview.body?.routing)}`);
  check("overview signOutUrl is /broker/auth/oidc/logout", overview.body.broker?.signOutUrl === "/broker/auth/oidc/logout", JSON.stringify(overview.body.broker));

  // 5. sign out through authentik's end-session
  const outJar = jar;
  outJar.trail = [];
  const out = await runThroughAuthentik(new URL(overview.body.broker.signOutUrl, BROKER).toString(), outJar, rita);
  const outTrail = outJar.trail.map((u) => `${new URL(u).host}${path(u)}`);
  check("sign-out goes through authentik's end-session", outTrail.some((t) => /\/auth\/application\/o\/vibe-auth-admin\/end-session\/$/.test(t)), outTrail.join(" → "));
  check("sign-out ends on the broker's signed-out page", path(out.url) === "/broker/auth/oidc/logged-out" && out.res.status === 200 && /signed out/i.test(out.body), `${out.res.status} ${out.url}`);
  const again = /href="([^"]+)"/.exec(out.body)?.[1];
  const againR = again ? await redirectOf(new URL(again, BROKER).toString()) : null;
  check("its 'Sign in again' link leads back to /admin", againR?.status === 302 && againR.location === "/admin", `${again} → ${JSON.stringify(againR)}`);
  const after401 = await json(`${BROKER}/api/admin/overview`, { headers: { cookie: outJar.header() } });
  check("admin session ended", after401.status === 401, after401.status);

  // 6. a product on its own host registers; a user signs in and out
  const reg = await json(`${BROKER}/registrations`, {
    method: "POST",
    headers: consoleHeaders,
    body: JSON.stringify({ slug: "ref-app", displayName: "Ref App", baseUrl: APP, internalUrl: "http://ref-app:3005/ref", redirectPaths: ["/auth/oidc/callback"], logoutPaths: ["/auth/oidc/backchannel"], publicPaths: ["/api/health"] }),
  });
  check("ref-app registers", reg.status === 201 || reg.status === 200, JSON.stringify(reg.body).slice(0, 200));
  check("env block: issuer under {auth origin}/auth/", reg.body.env?.VIBE_OIDC_ISSUER === `${AK}/application/o/ref-app/`, reg.body.env?.VIBE_OIDC_ISSUER);
  writeFileSync(join(testDir, "ref-app.env"), `${reg.body.envFile}\nVIBE_AUTH_MODE=both\n`);
  compose("up -d --force-recreate --no-deps ref-app");
  let st = {};
  for (let i = 0; i < 40; i++) {
    st = await json(`${APP}/auth/status`).catch(() => ({ status: 0, body: {} }));
    if (st.body?.oidc?.reachable) break;
    await sleep(3000);
  }
  check("ref-app reaches the IdP (public issuer validated)", st.body?.oidc?.reachable === true, JSON.stringify(st.body?.oidc ?? st.body).slice(0, 200));

  const partner = (await json(`${AK}/api/v3/core/groups/?name=vibe-partner`, { headers: akHeaders })).body.results?.find((g) => g.name === "vibe-partner");
  let alice = (await json(`${AK}/api/v3/core/users/?username=alice`, { headers: akHeaders })).body.results?.find((u) => u.username === "alice");
  if (!alice) alice = (await json(`${AK}/api/v3/core/users/`, { method: "POST", headers: akHeaders, body: JSON.stringify({ username: "alice", name: "Alice Partner", email: "alice@kisaes.com", is_active: true, groups: [partner.pk], path: "users" }) })).body;
  const aliceWho = { username: "alice", password: "Alice-Password-12345", totpSecret: null };
  await json(`${AK}/api/v3/core/users/${alice.pk}/set_password/`, { method: "POST", headers: akHeaders, body: JSON.stringify({ password: aliceWho.password }) });
  await clearMfa("alice");
  const aJar = new Jar();
  const aIn = await runThroughAuthentik(`${APP}/auth/oidc/start?return_to=/ref/api/me`, aJar, aliceWho);
  check("user signs in to the product through auth.localhost and lands on it", new URL(aIn.url).host === new URL(APP).host && path(aIn.url) === "/ref/api/me" && aIn.res.status === 200, `${aIn.res.status} ${aIn.url}`);
  const me = await json(`${APP}/api/me`, { headers: { cookie: aJar.header() } });
  check("product session: JIT user, vibe-partner → admin", me.status === 200 && me.body.user?.email === "alice@kisaes.com" && me.body.user?.role === "admin", JSON.stringify(me.body).slice(0, 200));
  aJar.trail = [];
  const aOut = await runThroughAuthentik(`${APP}/auth/oidc/logout`, aJar, aliceWho);
  check("product sign-out goes through authentik's end-session and back to the product", aJar.trail.some((u) => /\/auth\/application\/o\/ref-app\/end-session\/$/.test(path(u))) && path(aOut.url) === "/ref/auth/oidc/logged-out" && aOut.res.status === 200, `${aOut.res.status} ${aOut.url}`);
  const meAfter = await json(`${APP}/api/me`, { headers: { cookie: aJar.header() } });
  check("product session ended", meAfter.status === 401, meAfter.status);

  // 7. Vibe Backup's post_restore hook (rebase + verify) inside the root-served broker
  let hookOut = "";
  try {
    hookOut = execSync(`docker compose -f "${join(testDir, "compose.yml")}" -f "${join(testDir, "compose.root-served.yml")}" --env-file "${join(testDir, ".env")}" exec -T -e VIBE_RESTORE=1 vibe-auth sh /app/hooks/post-restore.sh`, { encoding: "utf8", timeout: 120_000 });
  } catch (e) {
    hookOut = `exit ${e.status}: ${e.stderr ?? ""}`;
  }
  let verified = [];
  try {
    verified = JSON.parse(hookOut.trim());
  } catch {}
  check("post-restore hook rebases and verifies on a root-served broker", verified.length >= 2 && verified.every((r) => r.ok), hookOut.trim().slice(0, 300));

  console.log(`\n${failures === 0 ? "ALL PASSED" : failures + " FAILED"}`);
  process.exit(failures === 0 ? 0 : 1);
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
