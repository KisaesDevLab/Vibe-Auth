import { describe, expect, it } from "vitest";
import { healthPaths, healthReport } from "./health.js";

const down = () => Promise.reject(new Error("connect ECONNREFUSED postgres:5432"));
const up = () => Promise.resolve();

describe("healthReport", () => {
  // Runbook R3: "Postgres down (health shows db:false)". The handler read the setup state from the
  // database after the probe, outside any try, so with Postgres down it answered 500 {"error":"internal"}.
  it("Postgres down: 503 with db:false, not an error", async () => {
    const r = await healthReport({ probeDb: down, setupDone: down as () => Promise<boolean>, boot: { version: "2026.8.2" }, ready: true, bootError: null, version: "1.0.27" });
    expect(r.status).toBe(503);
    expect(r.body).toMatchObject({ ok: false, db: false, authentik: true, setupDone: null });
  });

  it("all up: 200", async () => {
    const r = await healthReport({ probeDb: up, setupDone: () => Promise.resolve(true), boot: { version: "2026.8.2" }, ready: true, bootError: null, version: "1.0.27" });
    expect(r).toEqual({ status: 200, body: { ok: true, db: true, authentik: true, authentikVersion: "2026.8.2", bootError: null, setupDone: true, version: "1.0.27" } });
  });

  it("authentik bootstrapped but start-up not finished: 503", async () => {
    const r = await healthReport({ probeDb: up, setupDone: () => Promise.resolve(false), boot: { version: "2026.8.2" }, ready: false, bootError: "This operation was aborted", version: "1.0.27" });
    expect(r.status).toBe(503);
    expect(r.body.ok).toBe(false);
  });
});

describe("health addresses", () => {
  it("a root-served broker still answers at /vibe-auth/health", () => {
    expect(healthPaths("")).toEqual(["/health", "/vibe-auth/health"]);
  });
  it("a path-mounted broker keeps its own and the bare one", () => {
    expect(healthPaths("/vibe-auth")).toEqual(["/vibe-auth/health", "/health"]);
    expect(healthPaths("/sso")).toEqual(["/sso/health", "/health", "/vibe-auth/health"]);
  });
});
