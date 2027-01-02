import { describe, expect, it } from "vitest";
import { ApplianceError, Appliances, cleanName, codeSecret, makeCode, sha256 } from "./appliances.js";
import type { Row } from "./db.js";

/** Just enough of vibe_broker_appliances for the store's own statements. Unknown SQL fails the test. */
function store() {
  const rows: Row[] = [];
  const live = (r: Row) => r.code_hash != null && (r.code_expires_at as Date).getTime() > Date.now();
  const query = async (sql: string, p: unknown[] = []): Promise<Row[]> => {
    const byId = () => rows.find((r) => r.id === p[0]);
    if (sql.startsWith("SELECT") && sql.includes("lower(name) = lower($1)")) return rows.filter((r) => String(r.name).toLowerCase() === String(p[0]).toLowerCase());
    if (sql.startsWith("SELECT") && sql.includes("token_hash = $1")) return rows.filter((r) => r.token_hash === p[0]);
    if (sql.startsWith("SELECT") && sql.includes("id = $1")) return rows.filter((r) => r.id === p[0]);
    if (sql.startsWith("SELECT")) return rows;
    if (sql.startsWith("INSERT")) return rows.push({ id: p[0], name: p[1], created_by: p[2], created_at: new Date() }), [];
    if (sql.includes("SET code_hash = $2")) return byId() ? [Object.assign(byId()!, { code_hash: p[1], code_expires_at: p[2] })] : [];
    if (sql.includes("WHERE code_hash = $1 AND code_expires_at > now()")) {
      const r = rows.find((x) => x.code_hash === p[0] && live(x));
      return r ? [Object.assign(r, { code_hash: null, code_expires_at: null, token_hash: p[1], connected_at: new Date(), last_seen_at: new Date() })] : [];
    }
    if (sql.includes("SET token_hash = NULL")) return Object.assign(byId()!, { token_hash: null, code_hash: null, code_expires_at: null }), [];
    if (sql.includes("SET last_seen_at")) return Object.assign(byId()!, { last_seen_at: new Date() }), [];
    if (sql.startsWith("DELETE")) return rows.splice(rows.findIndex((r) => r.id === p[0]), 1), [];
    throw new Error("unexpected SQL: " + sql);
  };
  return { rows, appliances: new Appliances({ query }) };
}

const ADDRESS = "https://auth.firm.test/vibe-auth";

describe("connection codes", () => {
  it("carry the address and a secret, and survive a copy with line breaks", () => {
    const secret = "a".repeat(32);
    const code = makeCode(ADDRESS, secret);
    expect(Buffer.from(code.split(".")[1]!, "base64url").toString()).toBe(ADDRESS);
    expect(codeSecret(` ${code.slice(0, 20)}\n${code.slice(20)} `)).toBe(secret);
    for (const bad of [undefined, 5, "", "hello", code.slice(0, -1), "VA2" + code.slice(3), "x".repeat(3000)]) expect(codeSecret(bad)).toBeNull();
  });

  it("work once, and only hashes are stored", async () => {
    const { rows, appliances } = store();
    const { code, appliance } = await appliances.createCode("Front office", ADDRESS, "pat@firm.test");
    expect(appliance).toMatchObject({ name: "Front office", connected: false });
    expect(appliance.codeExpiresAt).not.toBeNull();
    const first = await appliances.connect(code);
    expect(first?.appliance).toMatchObject({ id: appliance.id, connected: true, codeExpiresAt: null });
    expect(await appliances.connect(code)).toBeNull();
    expect((await appliances.byToken(first!.token))?.id).toBe(appliance.id);
    expect(rows[0]!.token_hash).toBe(sha256(first!.token));
    expect(JSON.stringify(rows)).not.toContain(first!.token);
    expect(JSON.stringify(rows)).not.toContain(codeSecret(code));
  });

  it("stop working after an hour", async () => {
    const { rows, appliances } = store();
    const { code } = await appliances.createCode("Front office", ADDRESS, "pat");
    rows[0]!.code_expires_at = new Date(Date.now() - 1);
    expect(await appliances.connect(code)).toBeNull();
    expect((await appliances.list())[0]!.codeExpiresAt).toBeNull();
  });

  it("connecting again keeps the appliance's id and retires the old token", async () => {
    const { appliances } = store();
    const a = await appliances.createCode("Front office", ADDRESS, "pat");
    const one = (await appliances.connect(a.code))!;
    const again = await appliances.renewCode(a.appliance.id, ADDRESS);
    expect(await appliances.byToken(one.token)).not.toBeNull(); // still works until the new code is used
    const two = (await appliances.connect(again.code))!;
    expect(two.appliance.id).toBe(one.appliance.id);
    expect(await appliances.byToken(one.token)).toBeNull();
    expect(await appliances.byToken(two.token)).not.toBeNull();
  });

  it("a name in use is refused while connected, and reused after a disconnect", async () => {
    const { rows, appliances } = store();
    const a = await appliances.createCode("Front office", ADDRESS, "pat");
    const { token } = (await appliances.connect(a.code))!;
    await expect(appliances.createCode("front OFFICE", ADDRESS, "pat")).rejects.toThrow(/already connected/);
    await appliances.revoke(a.appliance.id);
    expect(await appliances.byToken(token)).toBeNull();
    expect((await appliances.createCode("front OFFICE", ADDRESS, "pat")).appliance.id).toBe(a.appliance.id);
    expect(rows).toHaveLength(1);
  });

  it("an unused code is dead after Remove", async () => {
    const { appliances } = store();
    const a = await appliances.createCode("Front office", ADDRESS, "pat");
    await appliances.revoke(a.appliance.id);
    expect(await appliances.connect(a.code)).toBeNull();
    await appliances.delete(a.appliance.id);
    await expect(appliances.renewCode(a.appliance.id, ADDRESS)).rejects.toMatchObject({ status: 404 });
  });
});

describe("appliance names", () => {
  it("are tidied and checked", () => {
    expect(cleanName("  Front   office ")).toBe("Front office");
    expect(cleanName("Smith & Co. (2nd floor)")).toBe("Smith & Co. (2nd floor)");
    for (const bad of ["", "   ", null, "x".repeat(41), "<b>x</b>", "-x"]) expect(() => cleanName(bad)).toThrow(ApplianceError);
  });
});
