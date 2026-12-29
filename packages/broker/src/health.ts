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

/**
 * Where health is served. /vibe-auth/health is the address other products check (the Sentinel
 * installer's preflight, the Appliance's identity check) whatever the routing, so a root-served
 * broker (base "", the Appliance's subdomain-per-app mode) answers there too; it used to be a 404.
 */
export function healthPaths(base: string): string[] {
  return [...new Set([`${base}/health`, "/health", "/vibe-auth/health"])];
}
