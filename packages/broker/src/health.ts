/** GET /health (§2.2): ok once Postgres answers and the whole start-up finished. */
export async function healthReport(d: {
  probeDb: () => Promise<unknown>;
  setupDone: () => Promise<boolean>;
  boot: { version?: string } | null;
  ready: boolean;
  bootError: string | null;
  version: string;
}): Promise<{ status: number; body: Record<string, unknown> & { ok: boolean } }> {
  const dbOk = await d.probeDb().then(
    () => true,
    () => false,
  );
  // The setup state lives in Postgres too: with the database down it is unknown, not an error.
  const setupDone = dbOk ? await d.setupDone().catch(() => null) : null;
  const ok = dbOk && !!d.boot && d.ready;
  return { status: ok ? 200 : 503, body: { ok, db: dbOk, authentik: !!d.boot, authentikVersion: d.boot?.version, bootError: d.bootError, setupDone, version: d.version } };
}
