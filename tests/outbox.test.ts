import { beforeAll, afterAll, test, expect } from "bun:test";
import { Pool } from "pg";
import {
  createAuditOutbox,
  createPostgresTransactionRunner,
  AUDIT_OUTBOX_POSTGRES_SCHEMA,
} from "../src";
const url = process.env.AUDIT_PG_TEST_URL;
if (url) {
  const schema = "outbox_" + crypto.randomUUID().replaceAll("-", "");
  const pool = new Pool({
    connectionString: url,
    options: "-c search_path=" + schema,
  });
  const runner = createPostgresTransactionRunner(pool);
  const outbox = createAuditOutbox(runner);
  beforeAll(async () => {
    await pool.query("CREATE SCHEMA " + schema);
    await pool.query(
      AUDIT_OUTBOX_POSTGRES_SCHEMA +
        "CREATE TABLE business(id int primary key)",
    );
  });
  afterAll(async () => {
    try {
      await pool.query("DROP SCHEMA " + schema + " CASCADE");
    } finally {
      await pool.end();
    }
  });
  const intent = {
    tenant: "tenant",
    destination: "store",
    eventId: "event",
    event: { kind: "opened", at: 1, metadata: { x: 1 } },
  };
  test("business write and outbox roll back together, changed IDs reject atomically", async () => {
    const run = () => outbox.runOnce({ ...intent, deliver: async () => {} });
    await expect(
      outbox.transaction(async (tx, stage) => {
        await tx.query("INSERT INTO business VALUES(1)");
        stage(intent);
        throw Error("rollback");
      }),
    ).rejects.toThrow();
    expect((await run()).claimed).toBe(0);
    await outbox.transaction(async (tx, stage) => {
      await tx.query("INSERT INTO business VALUES(1)");
      stage(intent);
      stage(intent);
      stage({ ...intent, destination: "archive" });
      stage({ ...intent, tenant: "other" });
    });
    await expect(
      outbox.transaction(async (tx, stage) => {
        await tx.query("INSERT INTO business VALUES(2)");
        stage({ ...intent, event: { ...intent.event, kind: "changed" } });
      }),
    ).rejects.toThrow("conflict");
    expect((await pool.query("SELECT * FROM business")).rows).toEqual([
      { id: 1 },
    ]);
    const counts = await Promise.all([run(), run()]);
    expect(counts.reduce((n, r) => n + r.confirmed, 0)).toBe(1);
    expect(
      (
        await outbox.runOnce({
          ...intent,
          tenant: "other",
          deliver: async () => {},
        })
      ).confirmed,
    ).toBe(1);
  });
  test("only reviewed destination repeats, exact bytes survive restart and stale reviews fail", async () => {
    const archive = { ...intent, destination: "archive" };
    const bodies: string[] = [];
    expect(
      (
        await outbox.runOnce({
          ...archive,
          deliver: async (e) => {
            bodies.push(e.body);
            throw Error();
          },
        })
      ).unconfirmed,
    ).toBe(1);
    const next = createAuditOutbox(runner);
    expect(
      (await next.runOnce({ ...archive, deliver: async () => {} })).claimed,
    ).toBe(0);
    const [entry] = await next.reviews(archive);
    const review = {
      reviewId: entry!.reviewId,
      decision: "replay" as const,
      actor: "operator",
      reason: "confirmed absent",
    };
    await next.resolve(archive, review);
    await expect(next.resolve(archive, review)).rejects.toThrow();
    expect(
      (
        await next.runOnce({
          ...archive,
          deliver: async (e) => {
            bodies.push(e.body);
          },
        })
      ).confirmed,
    ).toBe(1);
    expect(bodies).toEqual([entry!.body, entry!.body]);
    expect(
      (await next.runOnce({ ...intent, deliver: async () => {} })).claimed,
    ).toBe(0);
  });
  test("expired started work holds for confirmation, late completion cannot reclaim it", async () => {
    const row = { ...intent, eventId: "slow" };
    await outbox.transaction(async (_, stage) => stage(row));
    const result = await outbox.runOnce({
      ...row,
      leaseMs: 200,
      deliver: async () => {
        await Bun.sleep(240);
        expect(
          (await outbox.runOnce({ ...row, deliver: async () => {} })).claimed,
        ).toBe(0);
        const [review] = await outbox.reviews(row);
        await outbox.resolve(row, {
          actor: "op",
          decision: "confirm",
          reason: "receipt",
          reviewId: review!.reviewId,
        });
      },
    });
    expect(result.unconfirmed).toBe(1);
    expect(await outbox.reviews(row)).toHaveLength(0);
  });
}
