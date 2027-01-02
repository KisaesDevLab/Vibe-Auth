import express, { type Request } from "express";
import { existsSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { AppAccess } from "./access.js";
import { catchAsync, jsonErrors } from "./async-routes.js";
import { buildAdmin } from "./admin.js";
import { Appliances } from "./appliances.js";
import { BrokerAudit, startEventForwarder } from "./audit.js";
import { Authentik } from "./authentik.js";
import { bootstrapAuthentik, type BootstrapResult, ensureBaseUrl } from "./bootstrap.js";
import { loadConfig, rebaseConfig, type BrokerConfig } from "./config.js";
import { Db } from "./db.js";
import { EmailConfig } from "./email.js";
import { healthPaths, healthReport } from "./health.js";
import { createLogger } from "./log.js";
import { MfaMethods } from "./mfa.js";
import { registrationApi, toEnvFile } from "./registration-api.js";
import { Registrations } from "./registrations.js";
import { Setup, setupDonePage, setupPage } from "./setup.js";

const __dirname = dirname(fileURLToPath(import.meta.url));

export async function main(): Promise<void> {
  let cfg: BrokerConfig = loadConfig();
  const log = createLogger(cfg.VIBE_AUTH_LOG_LEVEL);
  // Last resort: a promise rejected outside any request (authentik down or restarting) is logged,
  // never fatal. Routes pass theirs to jsonErrors (catchAsync).
  process.on("unhandledRejection", (reason) => {
    log.error("unhandled rejection (broker kept running)", { error: reason instanceof Error ? reason.message : String(reason) });
  });
  const db = new Db(cfg, log);
  await db.ensureDatabase();
  await db.migrate();

  // A persisted rebase (host/routing change) survives restarts until the env is updated.
  const persisted = await db.getState<{ host?: string; routing?: BrokerConfig["VIBE_AUTH_ROUTING"]; scheme?: BrokerConfig["VIBE_AUTH_SCHEME"]; publicUrl?: string | null }>("rebase");
  if (persisted) cfg = rebaseConfig(cfg, persisted);

  const ak = new Authentik(cfg.authentikInternalBase, cfg.VIBE_AUTH_AUTHENTIK_TOKEN, fetch, () => cfg.authentikPublicBase);
  const audit = new BrokerAudit(cfg, db, log);
  const email = new EmailConfig(() => cfg, db, ak, log);
  const mfa = new MfaMethods(db, ak, email, log);
  const setup = new Setup(cfg, db, ak, log, email);
  let boot: BootstrapResult | null = null;
  let bootError: string | null = null;
  // True once the whole start-up below finished (admin console mounted). `boot` alone is set by its
  // first step and survives a later step failing, which made /health say ok while /admin/* was 404.
  let ready = false;
  const requireBoot = () => {
    if (!boot) throw new Error("authentik not bootstrapped yet");
    return boot;
  };
  const access = new AppAccess(ak, db, requireBoot, log);
  const regs = new Registrations(() => cfg, ak, db, requireBoot, access);
  const appliances = new Appliances(db);

  const app = catchAsync(express());
  app.set("trust proxy", true);
  app.disable("x-powered-by");
  const base = cfg.VIBE_AUTH_BASE_PATH;

  // ---- health / version (unauthenticated; §2.2 healthcheck)
  app.get(healthPaths(base), async (_req, res) => {
    const r = await healthReport({ probeDb: () => db.query("SELECT 1"), setupDone: async () => (await setup.state()).done, boot, ready, bootError, version: cfg.VIBE_AUTH_VERSION });
    res.status(r.status).json(r.body);
  });
  app.get([`${base}/version`, "/version"], (_req, res) => res.json({ version: cfg.VIBE_AUTH_VERSION, authentik: boot?.version ?? null, routing: cfg.VIBE_AUTH_ROUTING, publicBase: cfg.authentikPublicBase }));

  // ---- registration API (§2.3), for this appliance's console and for connected appliances
  const { router: consoleApi, requireConsole } = registrationApi({
    consoleToken: () => cfg.VIBE_AUTH_CONSOLE_TOKEN,
    notReady: () => (boot ? null : { bootError }),
    regs,
    appliances,
    access,
    audit,
    about: () => ({ address: cfg.brokerPublicBase, brand: cfg.VIBE_AUTH_BRAND_NAME, version: cfg.VIBE_AUTH_VERSION }),
  });
  // Moving Vibe Auth and reading its setup token stay with this appliance's console. The setup
  // wizard, health, version and admin console share the same base path and are not covered here.
  consoleApi.use(["/rebase", "/setup/token"], requireConsole);
  consoleApi.post("/rebase", async (req, res) => {
    const b = req.body as { host?: string; routing?: BrokerConfig["VIBE_AUTH_ROUTING"]; scheme?: BrokerConfig["VIBE_AUTH_SCHEME"]; publicUrl?: string | null; products?: Record<string, string> };
    const patch = { host: b.host, routing: b.routing, scheme: b.scheme, publicUrl: b.publicUrl };
    const before = cfg.brokerPublicBase;
    const hasPatch = Object.values(patch).some((v) => v !== undefined);
    if (hasPatch) {
      cfg = rebaseConfig(cfg, patch);
      await db.setState("rebase", { ...(persisted ?? {}), ...Object.fromEntries(Object.entries(patch).filter(([, v]) => v !== undefined)) });
      if (boot) await ensureBaseUrl(cfg, ak, log).catch((err: Error) => log.warn("base URL not updated on rebase", { error: err.message }));
    }
    const out = await regs.rebase(b.products ?? {});
    audit.emit({ type: "vibe.auth.registration.rebased" as never, at: new Date().toISOString(), action: "rebase", actor: "console", host: cfg.VIBE_AUTH_HOST, routing: cfg.VIBE_AUTH_ROUTING, count: out.length });
    // Products on other appliances are not the caller's to re-render. Those appliances still hold the
    // old address after a move; name them so the caller can say they must be connected again.
    const elsewhere = new Set(out.map((o) => o.applianceId).filter(Boolean));
    const reconnect = hasPatch && cfg.brokerPublicBase !== before ? (await appliances.list()).filter((a) => elsewhere.has(a.id)).map((a) => a.name) : [];
    res.json({ publicBase: cfg.authentikPublicBase, internalBase: cfg.authentikInternalBase, reconnect, products: out.filter((o) => !o.applianceId).map((o) => ({ slug: o.slug, env: o.env, envFile: toEnvFile(o.env) })) });
  });
  consoleApi.get("/setup/token", async (_req, res) => res.json({ token: await setup.tokenForConsole(), state: await setup.state() }));
  app.use(base, consoleApi);

  // ---- setup wizard (D13)
  app.get(`${base}/setup`, async (req, res) => {
    const s = await setup.state();
    if (s.done) return res.redirect(`${base}/admin`);
    const token = typeof req.query.token === "string" ? req.query.token : "";
    if (!(await setup.verifyToken(token))) return res.status(403).type("html").send(setupPage({ basePath: base, token: "", brand: cfg.VIBE_AUTH_BRAND_NAME, error: "A valid one-time setup token is required. Find it in the broker log or the Appliance console." }));
    res.type("html").send(setupPage({ basePath: base, token, brand: cfg.VIBE_AUTH_BRAND_NAME }));
  });
  app.post(`${base}/setup`, express.urlencoded({ extended: false }), async (req, res) => {
    if (!boot) return res.status(503).type("html").send(setupPage({ basePath: base, token: String(req.body.token ?? ""), brand: cfg.VIBE_AUTH_BRAND_NAME, error: "Authentik is still starting; try again in a minute." }));
    const b = req.body as Record<string, string>;
    const r = await setup.complete(
      {
        token: b.token ?? "",
        firmName: b.firmName ?? "",
        adminEmail: b.adminEmail ?? "",
        adminName: b.adminName ?? "",
        password: b.password ?? "",
        smtp: { host: b.smtpHost, port: b.smtpPort, security: b.smtpSecurity, username: b.smtpUser, password: b.smtpPass, from: b.smtpFrom },
      },
      boot,
    );
    if (!r.ok) return res.status(400).type("html").send(setupPage({ basePath: base, token: b.token ?? "", brand: cfg.VIBE_AUTH_BRAND_NAME, error: r.error }));
    cfg.VIBE_AUTH_BRAND_NAME = b.firmName!;
    audit.emit({ type: "vibe.auth.setup.completed" as never, at: new Date().toISOString(), admin_email: b.adminEmail, email_configured: !!b.smtpHost });
    res.type("html").send(setupDonePage({ loginUrl: r.loginUrl, adminUrl: `${cfg.brokerPublicBase}/admin`, brand: b.firmName!, emailNote: r.emailNote }));
  });

  // ---- admin console (mounted after bootstrap completes)
  let adminRouter: express.Router | null = null;
  app.use((req, res, next) => (adminRouter ? adminRouter(req, res, next) : next()));
  const ui = join(__dirname, "ui");
  if (existsSync(ui)) {
    app.use(`${base}/admin`, express.static(ui));
    app.get(`${base}/admin/*`, (_req: Request, res) => res.sendFile(join(ui, "index.html")));
  } else {
    app.get(`${base}/admin`, (_req, res) => res.type("html").send("<h1>Vibe Auth</h1><p>Admin UI not built.</p>"));
  }
  app.get([base, `${base}/`], (_req, res) => res.redirect(`${base}/admin`));
  // Any error a route did not answer itself (authentik unreachable → 503), never a crash.
  app.use(jsonErrors(log));

  const server = app.listen(cfg.VIBE_AUTH_PORT, () => log.info("broker listening", { port: cfg.VIBE_AUTH_PORT, base, publicBase: cfg.authentikPublicBase, routing: cfg.VIBE_AUTH_ROUTING }));

  // ---- bootstrap in the background so /health can report progress
  let stopForwarder: () => void = () => undefined;
  (async () => {
    for (;;) {
      try {
        boot = await bootstrapAuthentik(cfg, ak, db, log);
        await setup.init();
        // Providers registered by a broker that started before authentik's default scope mappings
        // existed carry no email claim; give them the full list now.
        await regs.repairScopeMappings().then((r) => r.length && log.warn("repaired scope mappings on registered providers", { slugs: r }), (e: Error) => log.warn("could not check provider scope mappings", { error: e.message }));
        // Re-assert per-product access: bindings deleted by hand in authentik would otherwise leave a restricted product open.
        for (const r of await regs.list()) await access.sync(r).catch((e: Error) => log.warn("could not sync product access", { slug: r.slug, error: e.message }));
        const admin = await buildAdmin({ cfg: () => cfg, db, ak, boot: () => boot!, regs, audit, setup, email, mfa, access, appliances, log });
        adminRouter = admin.router;
        await admin.ready();
        stopForwarder = startEventForwarder(cfg, ak, db, audit, log);
        bootError = null;
        ready = true;
        log.info("bootstrap complete", { groups: Object.keys(boot.groups), mfaRequired: boot.mfaRequired });
        return;
      } catch (err) {
        bootError = (err as Error).message;
        log.error("bootstrap failed; retrying in 15s", { error: bootError });
        await new Promise((r) => setTimeout(r, 15_000));
      }
    }
  })();

  const shutdown = () => {
    stopForwarder();
    server.close(() => void db.close().then(() => process.exit(0)));
    setTimeout(() => process.exit(0), 3000).unref();
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}

const entry = process.argv[1] ? fileURLToPath(import.meta.url) === process.argv[1].replace(/\\/g, "/") || process.argv[1].endsWith("server.js") || process.argv[1].endsWith("server.ts") : false;
if (entry) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
