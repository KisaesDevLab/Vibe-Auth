import { execFileSync } from "node:child_process";
import { chmodSync, mkdtempSync, readFileSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { delimiter, join } from "node:path";
import { describe, expect, it } from "vitest";

/**
 * hooks/post-restore.sh (Vibe Backup post_restore) runs inside the broker container. A stub `wget`
 * records the URLs it is asked for and answers 200 only for the broker's real routes, the way
 * Express does: `//health` is a 404 there, which left a root-served broker's hook polling for
 * five minutes and never rebasing.
 */
const hook = join(__dirname, "..", "hooks", "post-restore.sh");

function runHook(basePath: string | undefined): string[] {
  const dir = mkdtempSync(join(tmpdir(), "vibe-hook-"));
  const log = join(dir, "urls.log");
  writeFileSync(
    join(dir, "wget"),
    `#!/bin/sh
for a in "$@"; do case "$a" in http*) url="$a";; esac; done
echo "$url" >> "${log.replace(/\\/g, "/")}"
case "$url" in
  http://127.0.0.1:8080${basePath === "/" ? "" : "/vibe-auth"}/health|http://127.0.0.1:8080${basePath === "/" ? "" : "/vibe-auth"}/rebase) echo '{}'; exit 0;;
  http://127.0.0.1:8080${basePath === "/" ? "" : "/vibe-auth"}/registrations/verify) echo '[]'; exit 0;;
esac
exit 1
`,
  );
  chmodSync(join(dir, "wget"), 0o755);
  // Never wait out the hook's 5-minute health loop in a test.
  writeFileSync(join(dir, "sleep"), "#!/bin/sh\nexit 0\n");
  chmodSync(join(dir, "sleep"), 0o755);
  const env: NodeJS.ProcessEnv = { ...process.env, PATH: dir + delimiter + process.env.PATH, VIBE_AUTH_CONSOLE_TOKEN: "t", VIBE_RESTORE: "1" };
  delete env.VIBE_AUTH_PORT;
  if (basePath === undefined) delete env.VIBE_AUTH_BASE_PATH;
  else env.VIBE_AUTH_BASE_PATH = basePath;
  try {
    execFileSync("sh", [hook], { env, stdio: "pipe" });
  } catch {
    /* the URLs tell the story */
  }
  return readFileSync(log, "utf8").trim().split("\n");
}

describe("post-restore hook", () => {
  it("path-mounted broker (default /vibe-auth): health, rebase, verify", () => {
    expect(runHook(undefined)).toEqual(["http://127.0.0.1:8080/vibe-auth/health", "http://127.0.0.1:8080/vibe-auth/rebase", "http://127.0.0.1:8080/vibe-auth/registrations/verify"]);
  });

  it("root-served broker (VIBE_AUTH_BASE_PATH=/, subdomain-per-app): no // in the URLs", () => {
    expect(runHook("/")).toEqual(["http://127.0.0.1:8080/health", "http://127.0.0.1:8080/rebase", "http://127.0.0.1:8080/registrations/verify"]);
  });
});
