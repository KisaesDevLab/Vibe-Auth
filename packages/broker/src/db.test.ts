import { afterEach, describe, expect, it } from "vitest";
import { loadConfig } from "./config.js";
import { Db } from "./db.js";
import type { Logger } from "./log.js";

/**
 * Broker 1.0.29: a Postgres backend crash killed the broker. pg-pool emits "error" on the pool when
 * an idle pooled connection is terminated ("Connection terminated unexpectedly"); an EventEmitter
 * with no "error" listener throws it, and nothing catches it, so the process exited.
 */
const cfg = loadConfig({
  // Never connected: pg.Pool is lazy and these tests issue no query.
  VIBE_AUTH_DATABASE_URL: "postgresql://u:p@127.0.0.1:1/vibe_auth",
  VIBE_AUTH_AUTHENTIK_SECRET_KEY: "x".repeat(32),
  VIBE_AUTH_AUTHENTIK_TOKEN: "y".repeat(32),
  VIBE_AUTH_CONSOLE_TOKEN: "z".repeat(32),
  VIBE_AUTH_SECRET_KEY: "ab".repeat(32),
  VIBE_AUTH_AUTHENTIK_INTERNAL: "http://vibe-auth-authentik-server:9000",
  VIBE_AUTH_HOST: "localhost",
} as NodeJS.ProcessEnv);

function recordingLogger() {
  const lines: Array<{ level: string; msg: string; meta?: Record<string, unknown> }> = [];
  const at = (level: string) => (msg: string, meta?: Record<string, unknown>) => void lines.push({ level, msg, meta });
  const log: Logger = { debug: at("debug"), info: at("info"), warn: at("warn"), error: at("error") };
  return { log, lines };
}

let db: Db | null = null;
afterEach(async () => {
  await db?.close();
  db = null;
});

describe("Db: a lost Postgres connection is logged, never fatal", () => {
  it("an 'error' from the pool (idle client terminated) does not throw and is logged", () => {
    const { log, lines } = recordingLogger();
    db = new Db(cfg, log);
    expect(db.pool.listenerCount("error")).toBe(1);
    const err = new Error("Connection terminated unexpectedly");
    // Exactly what pg-pool's idleListener does when Postgres drops an idle connection.
    expect(() => db!.pool.emit("error", err, {})).not.toThrow();
    expect(lines).toHaveLength(1);
    expect(lines[0]!.level).toBe("error");
    expect(lines[0]!.meta).toEqual({ error: "Connection terminated unexpectedly" });
  });

  it("keeps working after repeated errors (a Postgres restart drops every idle connection)", () => {
    const { log, lines } = recordingLogger();
    db = new Db(cfg, log);
    for (let i = 0; i < 5; i++) db.pool.emit("error", new Error("terminating connection due to administrator command"), {});
    expect(lines).toHaveLength(5);
  });

  it("works without a logger (db-init)", () => {
    db = new Db(cfg);
    const write = process.stderr.write.bind(process.stderr);
    const out: string[] = [];
    process.stderr.write = ((chunk: string | Uint8Array) => {
      out.push(String(chunk));
      return true;
    }) as typeof process.stderr.write;
    try {
      expect(() => db!.pool.emit("error", new Error("Connection terminated unexpectedly"), {})).not.toThrow();
    } finally {
      process.stderr.write = write;
    }
    expect(out.join("")).toContain("Connection terminated unexpectedly");
  });
});
