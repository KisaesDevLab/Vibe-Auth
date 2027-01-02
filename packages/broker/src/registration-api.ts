import { timingSafeEqual } from "node:crypto";
import express, { type Request, type RequestHandler, type Router } from "express";
import type { AppAccess } from "./access.js";
import type { Appliance, Appliances } from "./appliances.js";
import { catchAsync } from "./async-routes.js";
import type { BrokerAudit } from "./audit.js";
import { NotFound, type Registration, registrationInput, type Registrations, registrationSlug } from "./registrations.js";

/**
 * The registration API (§2.3), for two kinds of caller:
 *   - this appliance's console, with VIBE_AUTH_CONSOLE_TOKEN: the products on this appliance;
 *   - another appliance, with the token it got for a connection code (appliances.ts): its own products.
 * Both name a product by its plain slug ("vibe-mybooks"). Each sees and changes only its own
 * registrations; anything else answers 404, as if it did not exist.
 */

export interface RegistrationApiDeps {
  consoleToken: () => string;
  /** null once authentik is bootstrapped, otherwise why not (answered as 503). */
  notReady: () => { bootError: string | null } | null;
  regs: Pick<Registrations, "list" | "get" | "secret" | "upsert" | "rotate" | "remove" | "verify" | "envBlock">;
  appliances: Pick<Appliances, "connect" | "byToken" | "revoke">;
  access: Pick<AppAccess, "get" | "set">;
  audit: Pick<BrokerAudit, "emit">;
  about: () => { address: string; brand: string; version: string };
}

type Scoped = Request & { appliance?: Appliance };
const ownerOf = (req: Request) => (req as Scoped).appliance;
const actorOf = (req: Request) => (ownerOf(req) ? `appliance:${ownerOf(req)!.name}` : "console");

function sameToken(a: string, b: string): boolean {
  const x = Buffer.from(a);
  const y = Buffer.from(b);
  return x.length === y.length && timingSafeEqual(x, y);
}

export function registrationApi(d: RegistrationApiDeps): { router: Router; requireConsole: RequestHandler } {
  const bearer = (req: Request) => {
    const h = req.headers.authorization ?? "";
    return h.startsWith("Bearer ") ? h.slice(7) : "";
  };
  const identify = async (req: Request): Promise<"console" | "appliance" | null> => {
    const token = bearer(req);
    if (!token) return null;
    if (sameToken(token, d.consoleToken())) return "console";
    const a = await d.appliances.byToken(token);
    if (!a) return null;
    (req as Scoped).appliance = a;
    return "appliance";
  };
  const guard =
    (allow: ReadonlyArray<"console" | "appliance">): RequestHandler =>
    async (req, res, next) => {
      const who = await identify(req);
      if (!who) return res.status(401).json({ error: "unauthorized" });
      if (!allow.includes(who)) return res.status(403).json({ error: "forbidden" });
      const wait = d.notReady();
      if (wait) return res.status(503).json({ error: "authentik_not_ready", bootError: wait.bootError });
      next();
    };

  const mine = (req: Request, r: Registration) => r.applianceId === (ownerOf(req)?.id ?? null);
  const find = async (req: Request): Promise<Registration | null> => {
    const r = await d.regs.get(registrationSlug(String(req.params.slug), ownerOf(req)?.id));
    return r && mine(req, r) ? r : null;
  };
  // The caller knows its product by the plain slug, so that is what every answer carries.
  const view = (r: Registration): Registration => ({ ...r, slug: r.productSlug });

  const router = catchAsync(express.Router());
  router.use(express.json());

  // ---- connecting another appliance. No token yet: the one-time code is the proof.
  router.post("/appliances/connect", async (req, res) => {
    const r = await d.appliances.connect((req.body as { code?: unknown } | undefined)?.code);
    if (!r) return res.status(400).json({ error: "code_invalid" });
    d.audit.emit({ type: "vibe.auth.settings.changed", at: new Date().toISOString(), what: "appliance_connected", appliance: r.appliance.name, appliance_id: r.appliance.id, actor: `appliance:${r.appliance.name}` });
    res.json({ appliance: { id: r.appliance.id, name: r.appliance.name }, token: r.token, ...d.about() });
  });
  router.get("/appliances/self", guard(["appliance"]), (req, res) => {
    const a = ownerOf(req)!;
    res.json({ appliance: { id: a.id, name: a.name }, ...d.about() });
  });
  router.delete("/appliances/self", guard(["appliance"]), async (req, res) => {
    const a = ownerOf(req)!;
    // Registrations first: if authentik cannot be reached the token still works and the call can be repeated.
    for (const r of await d.regs.list()) if (r.applianceId === a.id) await d.regs.remove(r.slug);
    await d.appliances.revoke(a.id);
    d.audit.emit({ type: "vibe.auth.settings.changed", at: new Date().toISOString(), what: "appliance_disconnected", appliance: a.name, appliance_id: a.id, actor: actorOf(req) });
    res.json({ ok: true });
  });

  router.use("/registrations", guard(["console", "appliance"]));
  router.get("/registrations", async (req, res) => res.json((await d.regs.list()).filter((r) => mine(req, r)).map(view)));
  router.get("/registrations/verify", async (req, res) => {
    const own = new Map((await d.regs.list()).filter((r) => mine(req, r)).map((r) => [r.slug, r.productSlug]));
    res.json((await d.regs.verify(fetch, (r) => own.has(r.slug))).map((v) => ({ ...v, slug: own.get(v.slug) ?? v.slug })));
  });
  router.post("/registrations", async (req, res) => {
    const parsed = registrationInput.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: "validation_failed", issues: parsed.error.issues });
    const owner = ownerOf(req);
    // The gate is this appliance's own Caddy asking its own authentik; it cannot stand in front of another one.
    if (owner && parsed.data.edgeGate) return res.status(400).json({ error: "edge_gate_local_only" });
    const r = await d.regs.upsert(parsed.data, owner);
    d.audit.emit({ type: `vibe.auth.registration.${r.created ? "created" : "updated"}` as never, at: new Date().toISOString(), slug: r.registration.slug, action: r.created ? "create" : "update", actor: actorOf(req) });
    res.status(r.created ? 201 : 200).json({ registration: view(r.registration), env: r.env, envFile: toEnvFile(r.env) });
  });
  router.get("/registrations/:slug", async (req, res) => {
    const r = await find(req);
    if (!r) return res.status(404).json({ error: "not_found" });
    const reveal = req.query.reveal === "1";
    const env = d.regs.envBlock(r, reveal ? ((await d.regs.secret(r.slug)) ?? undefined) : undefined);
    res.json({ registration: view(r), env, envFile: toEnvFile(env) });
  });
  router.post("/registrations/:slug/rotate", async (req, res) => {
    const found = await find(req);
    if (!found) return res.status(404).json({ error: "not_found" });
    try {
      const r = await d.regs.rotate(found.slug);
      d.audit.emit({ type: "vibe.auth.registration.rotated" as never, at: new Date().toISOString(), slug: r.registration.slug, action: "rotate", actor: actorOf(req) });
      res.json({ registration: view(r.registration), env: r.env, envFile: toEnvFile(r.env) });
    } catch (e) {
      if (e instanceof NotFound) return res.status(404).json({ error: "not_found" });
      throw e;
    }
  });
  // Per-product sign-in restriction (same switch as the admin console's Products page; users are ticked there).
  router.get("/registrations/:slug/access", async (req, res) => {
    const reg = await find(req);
    if (!reg) return res.status(404).json({ error: "not_found" });
    res.json(await d.access.get(reg.slug));
  });
  router.put("/registrations/:slug/access", async (req, res) => {
    const b = req.body as { restricted?: boolean; seed?: "everyone" | "none" };
    const reg = await find(req);
    if (!reg) return res.status(404).json({ error: "not_found" });
    if (typeof b.restricted !== "boolean") return res.status(400).json({ error: "restricted (boolean) required" });
    try {
      const r = await d.access.set(reg, b.restricted, actorOf(req), b.seed === "everyone" ? "everyone" : "none");
      d.audit.emit({ type: "vibe.auth.settings.changed", at: new Date().toISOString(), what: b.restricted ? "app_access_restricted" : "app_access_opened", slug: reg.slug, seeded: r.seeded, actor: actorOf(req) });
      res.json({ ok: true, restricted: b.restricted, seeded: r.seeded });
    } catch (e) {
      res.status(400).json({ error: (e as Error).message });
    }
  });
  router.delete("/registrations/:slug", async (req, res) => {
    const reg = await find(req);
    const ok = reg ? await d.regs.remove(reg.slug) : false;
    if (ok) d.audit.emit({ type: "vibe.auth.registration.deleted" as never, at: new Date().toISOString(), slug: reg!.slug, action: "delete", actor: actorOf(req) });
    res.status(ok ? 200 : 404).json({ ok });
  });

  return { router, requireConsole: guard(["console"]) };
}

export function toEnvFile(env: object): string {
  return Object.entries(env as Record<string, string | undefined>)
    .filter(([, v]) => v !== undefined)
    .map(([k, v]) => `${k}=${v}`)
    .join("\n");
}
