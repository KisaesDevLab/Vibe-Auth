import { describe, expect, it, vi } from "vitest";
import { loadConfig } from "./config.js";
import { Db } from "./db.js";

const cfg = loadConfig({
  VIBE_AUTH_HOST: "firm.example",
  VIBE_AUTH_AUTHENTIK_TOKEN: "ak-token-123",
  VIBE_AUTH_CONSOLE_TOKEN: "console-token-0123456789",
  VIBE_AUTH_SECRET_KEY: "0".repeat(64),
  VIBE_AUTH_DATABASE_URL: "postgresql://vibe_auth:x@127.0.0.1:1/vibe_auth",
});

describe("Db pool", () => {
  // Postgres stopping (or restarting, or a failover) terminates the pool's idle connections; pg emits
  // that as an "error" event on the pool. With no listener Node threw it and the broker exited, so
  // /health could never report db:false (runbook R3) and the container stopped.
  it("survives an idle-connection error from Postgres and logs it", async () => {
    const warn = vi.fn();
    const db = new Db(cfg, { debug: vi.fn(), info: vi.fn(), warn, error: vi.fn() });
    const err = Object.assign(new Error("terminating connection due to administrator command"), { code: "57P01" });
    expect(() => db.pool.emit("error", err)).not.toThrow();
    expect(warn).toHaveBeenCalledWith("postgres connection lost (idle client)", expect.objectContaining({ code: "57P01" }));
    await db.close();
  });

  it("keeps running through a burst of errors (a restart drops every idle connection) and without a logger", async () => {
    const warn = vi.fn();
    const db = new Db(cfg, { debug: vi.fn(), info: vi.fn(), warn, error: vi.fn() });
    for (let i = 0; i < 5; i++) expect(() => db.pool.emit("error", new Error("Connection terminated unexpectedly"))).not.toThrow();
    expect(warn).toHaveBeenCalledTimes(5);
    await db.close();
    // db-init constructs Db without a logger: still no crash.
    const quiet = new Db(cfg);
    expect(() => quiet.pool.emit("error", new Error("Connection terminated unexpectedly"))).not.toThrow();
    await quiet.close();
  });
});
