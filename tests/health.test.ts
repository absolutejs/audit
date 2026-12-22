import { beforeEach, describe, expect, test } from "bun:test";
import { createHealthChecker } from "@absolutejs/health";
import {
  bestEffort,
  createAudit,
  createAuditOutbox,
  memorySink,
  verifyChain,
  withIntegrity,
  type AuditSink,
} from "../src";
import {
  clearAuditHealthLog,
  createAuditHealthChecks,
  type AuditHealthCheckName,
  type AuditHealthOptions,
} from "../src/health";
import { recordAuditProblem, recordOutboxStaged } from "../src/healthLog";

const MINUTE = 60_000;
const quiet = { onError: () => {} };
const failing = (error: unknown = new Error("PRIVATE")): AuditSink => ({
  append: () => {
    throw error;
  },
  name: "PRIVATE",
});
const run = async (
  name: AuditHealthCheckName,
  options: AuditHealthOptions = {},
) => {
  const check = createAuditHealthChecks({ graceMs: 0, ...options }).find(
    (candidate) => candidate.name === name,
  );
  if (!check) throw new Error(`no check ${name}`);
  const result = await check.check(new AbortController().signal);
  if (!result || typeof result !== "object") throw new Error("no result");
  expect(JSON.stringify(result)).not.toContain("PRIVATE");
  return result;
};
const attempt = (work: () => unknown) =>
  Promise.resolve()
    .then(work)
    .then(
      () => true,
      () => false,
    );

beforeEach(clearAuditHealthLog);

describe("audit health", () => {
  test("quiet is never broken, and every check is described for the team", async () => {
    const checks = createAuditHealthChecks({ graceMs: 0 });
    expect(checks).toHaveLength(11);
    for (const { describe: described, name } of checks) {
      expect(described?.audience).toBe("team");
      expect(described?.source).toBe("@absolutejs/audit");
      expect((await run(name as AuditHealthCheckName)).status).toBe("pass");
    }
    const report = await createHealthChecker({ checks }).run("readiness");
    expect(report.status).toBe("pass");
  });

  test("one lost record warns, three in a row fail, and one written clears it", async () => {
    let broken = true;
    const audit = createAudit({
      ...quiet,
      sinks: [
        {
          append: () => {
            if (broken) throw new Error("connect ECONNREFUSED PRIVATE");
          },
        },
      ],
    });
    await attempt(() => audit.append({ kind: "PRIVATE" }));
    expect(await run("audit_delivery")).toMatchObject({
      message:
        "Writing to the audit trail failed 1 time in the last 15 min: it can't be reached",
      status: "warn",
    });
    await attempt(() => audit.append({ kind: "a" }));
    await attempt(() => audit.append({ kind: "a" }));
    expect(await run("audit_delivery")).toMatchObject({
      message:
        "Writing to the audit trail failed 3 times in a row: it can't be reached",
      status: "fail",
    });
    broken = false;
    for (let index = 0; index < 4; index++) await audit.append({ kind: "a" });
    expect((await run("audit_delivery")).status).toBe("warn");
    expect((await run("audit_copies")).status).toBe("pass");
  });

  test("a sink that always fails can't hide behind one that works", async () => {
    const audit = createAudit({ ...quiet, sinks: [memorySink(), failing()] });
    for (let index = 0; index < 3; index++)
      await attempt(() => audit.append({ kind: "a" }));
    expect((await run("audit_delivery")).status).toBe("fail");
  });

  test("refused credentials fail at once", async () => {
    const audit = createAudit({
      ...quiet,
      sinks: [failing(Object.assign(new Error("no"), { code: "28P01" }))],
    });
    await attempt(() => audit.append({ kind: "a" }));
    expect(await run("audit_delivery")).toMatchObject({
      message:
        "Writing to the audit trail failed: the key or password is refused",
      status: "fail",
    });
  });

  test("an optional copy only ever warns", async () => {
    const audit = createAudit({
      ...quiet,
      sinks: [memorySink(), bestEffort(failing())],
    });
    for (let index = 0; index < 5; index++) await audit.append({ kind: "a" });
    expect((await run("audit_copies")).status).toBe("warn");
    expect((await run("audit_delivery")).status).toBe("pass");
  });

  test("a failed flush counts, and a replaced audit is forgotten once closed", async () => {
    let broken = true;
    const audit = createAudit({
      ...quiet,
      sinks: [
        bestEffort({
          append: () => {},
          flush: () => {
            if (broken) throw new Error("no");
          },
        }),
      ],
    });
    await audit.flush();
    expect((await run("audit_copies")).status).toBe("warn");
    broken = false;
    await audit.close();
    expect((await run("audit_copies")).observed).toMatchObject({ failures: 0 });
  });

  test("a full queue warns before it refuses, then fails at once", async () => {
    let release = () => {};
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    const audit = createAudit({
      ...quiet,
      maxPending: 5,
      sinks: [{ append: () => gate }],
    });
    const writes = [1, 2, 3, 4].map(() => audit.append({ kind: "a" }));
    expect(await run("audit_intake")).toMatchObject({
      message:
        "The queue of records is 80% full: once full, records are refused",
      status: "warn",
    });
    writes.push(audit.append({ kind: "a" }));
    await attempt(() => audit.append({ kind: "a" }));
    expect(await run("audit_intake")).toMatchObject({
      message: "A record was refused: too many are already waiting",
      status: "fail",
    });
    const later = Date.now() + 2 * MINUTE;
    expect(await run("audit_delivery", { now: () => later })).toMatchObject({
      message:
        "Writing to the audit trail failed: 5 unanswered for over 60 seconds",
      status: "warn",
    });
    release();
    await Promise.all(writes);
    await audit.append({ kind: "a" });
    expect((await run("audit_intake")).status).toBe("warn");
  });

  test("malformed records and writes after close are lost records", async () => {
    const audit = createAudit({ ...quiet, sinks: [memorySink()] });
    await attempt(() => audit.append({ kind: " " }));
    expect(await run("audit_intake")).toMatchObject({
      message:
        "A record was refused 1 time in the last 15 min: they are malformed",
      status: "warn",
    });
    clearAuditHealthLog();
    const closed = createAudit({ sinks: [memorySink()] });
    await closed.close();
    await attempt(() => closed.append({ kind: "a" }));
    expect(await run("audit_intake")).toMatchObject({
      message:
        "A record was refused 1 time in the last 15 min: it was already closed",
      status: "warn",
    });
  });

  test("a stopped writer fails, however long ago, until it is replaced", async () => {
    let broken = true;
    const memory = memorySink();
    const sink: AuditSink = {
      ...memory,
      append: (event) => {
        if (broken) throw new Error("PRIVATE");
        return memory.append(event);
      },
    };
    const before = withIntegrity(sink);
    const writer = withIntegrity(sink);
    await attempt(() => writer.append({ at: 1, kind: "a" }));
    broken = false;
    expect(await attempt(() => writer.append({ at: 2, kind: "a" }))).toBe(
      false,
    );
    const later = Date.now() + 5 * 60 * MINUTE;
    expect(await run("audit_writers", { now: () => later })).toMatchObject({
      message: "1 writer stopped and refuses every record",
      status: "fail",
    });
    // One that was there all along doesn't take its place.
    await before.append({ at: 3, kind: "a" });
    expect((await run("audit_writers")).status).toBe("fail");
    await withIntegrity(sink).append({ at: 4, kind: "a" });
    expect((await run("audit_writers")).status).toBe("pass");
  });

  test("a closed writer isn't a stopped one", async () => {
    const writer = withIntegrity(failing());
    await attempt(() => writer.append({ at: 1, kind: "a" }));
    expect((await run("audit_writers")).status).toBe("fail");
    await attempt(() => writer.close?.());
    expect((await run("audit_writers")).status).toBe("pass");
  });

  test("a writer that can't find its last record warns", async () => {
    const memory = memorySink();
    const resume = () =>
      withIntegrity(memory, { seedScanLimit: 2, writerId: "PRIVATE" });
    await resume().append({ at: 1, kind: "a" });
    expect((await run("audit_writers")).status).toBe("pass");
    await resume().append({ at: 2, kind: "a" });
    await memory.append({ at: 3, kind: "other" });
    expect((await run("audit_writers")).status).toBe("pass");
    await memory.append({ at: 4, kind: "other" });
    await resume().append({ at: 5, kind: "a" });
    expect((await run("audit_writers")).status).toBe("warn");
  });

  test("a changed record fails until that chain verifies again", async () => {
    const one = memorySink();
    const other = memorySink();
    const write = async (sink: AuditSink) => {
      const writer = withIntegrity(sink);
      for (const at of [1, 2, 3]) await writer.append({ at, kind: "a" });
      return (await sink.list?.()) ?? [];
    };
    const events = await write(one);
    const changed = events.map((event, index) =>
      index === 1 ? { ...event, kind: "PRIVATE" } : event,
    );
    expect(await verifyChain(changed)).toEqual({ brokenAt: 1, ok: false });
    expect(await run("audit_chain")).toMatchObject({
      message: "1 chain of records didn't verify",
      status: "fail",
    });
    expect((await verifyChain(await write(other))).ok).toBe(true);
    expect((await run("audit_chain")).status).toBe("fail");
    expect((await verifyChain(events)).ok).toBe(true);
    expect((await run("audit_chain")).status).toBe("pass");
  });

  test("a pruned chain verifies from its oldest record, and only when asked", async () => {
    const sink = memorySink();
    const writer = withIntegrity(sink, { secret: "s" });
    for (const at of [1, 2, 3, 4]) await writer.append({ at, kind: "a" });
    await writer.prune?.(3);
    const kept = (await sink.list?.()) ?? [];
    expect(kept).toHaveLength(2);
    expect((await verifyChain(kept, "s")).ok).toBe(false);
    expect(await verifyChain(kept, "s", { pruned: true })).toEqual({
      ok: true,
    });
    const changed = kept.map((event) => ({ ...event, kind: "b" }));
    expect(await verifyChain(changed, "s", { pruned: true })).toEqual({
      brokenAt: 0,
      ok: false,
    });
    const gap = kept.toSpliced(1, 1, { ...kept[1]!, at: 5 });
    expect((await verifyChain(gap, "s", { pruned: true })).brokenAt).toBe(1);
  });

  test("an observer that breaks or hangs is seen", async () => {
    const audit = createAudit({
      onError: async () => {
        throw new Error("PRIVATE");
      },
      sinks: [failing()],
    });
    await attempt(() => audit.append({ kind: "a" }));
    await Bun.sleep(0);
    expect((await run("audit_alerts")).status).toBe("warn");
    clearAuditHealthLog();
    const hanging = createAudit({
      onError: () => new Promise<void>(() => {}),
      sinks: [failing()],
    });
    await attempt(() => hanging.append({ kind: "a" }));
    const later = Date.now() + 2 * MINUTE;
    expect((await run("audit_alerts", { now: () => later })).status).toBe(
      "warn",
    );
  });

  test("saving with the outbox: its own failure counts, the app's doesn't", async () => {
    const outbox = createAuditOutbox({
      transaction: async (work) =>
        work({
          query: async () => {
            throw new Error("connection terminated PRIVATE");
          },
        }),
    });
    const intent = {
      destination: "PRIVATE",
      event: { at: 1, kind: "a" },
      eventId: "PRIVATE",
      tenant: "PRIVATE",
    };
    for (let index = 0; index < 3; index++)
      await attempt(() =>
        outbox.transaction(async (_client, stage) => {
          stage(intent);
          throw new Error("declined");
        }),
      );
    expect((await run("audit_outbox_staging")).status).toBe("pass");
    for (let index = 0; index < 3; index++)
      await attempt(() =>
        outbox.transaction(async (_client, stage) => stage(intent)),
      );
    expect(await run("audit_outbox_staging")).toMatchObject({
      message:
        "Saving a change with its audit record failed 3 times in a row: it can't be reached",
      status: "fail",
    });
    expect((await run("audit_outbox_delivery")).status).toBe("pass");
    await attempt(() => outbox.runOnce({ ...intent, deliver: async () => {} }));
    expect((await run("audit_outbox_delivery")).status).toBe("warn");
  });

  test("a worker that never ran here isn't missed", async () => {
    recordOutboxStaged("elsewhere", Date.now() - 60 * MINUTE);
    expect((await run("audit_outbox_worker")).status).toBe("pass");
  });

  test("reviews are read live when asked, and unreadable ones warn", async () => {
    expect(
      await run("audit_reviews", { reviews: async () => [{}, {}] }),
    ).toMatchObject({ message: "2 records wait for a person", status: "warn" });
    expect(
      (await run("audit_reviews", { reviews: async () => [] })).status,
    ).toBe("pass");
    expect(
      await run("audit_reviews", {
        reviews: async () => {
          throw new Error("PRIVATE");
        },
      }),
    ).toMatchObject({ status: "warn" });
  });

  test("old failures pass, and a starting app gets its grace", async () => {
    recordAuditProblem("delivery", "1", "error", Date.now() - 20 * MINUTE);
    expect((await run("audit_delivery")).status).toBe("pass");
    recordAuditProblem("delivery", "1", "credentials");
    const result = await run("audit_delivery", { graceMs: MINUTE });
    expect(result.status).toBe("pass");
    expect(result.observed).toMatchObject({ wouldBe: "fail" });
  });

  test("checks can be left out, renamed and made public", () => {
    const checks = createAuditHealthChecks({
      describe: { audit_delivery: { audience: "public", title: "Records" } },
      exclude: ["audit_outbox_worker"],
      group: "Compliance",
    });
    expect(checks).toHaveLength(10);
    expect(
      checks.find(({ name }) => name === "audit_delivery")?.describe,
    ).toMatchObject({
      audience: "public",
      group: "Compliance",
      title: "Records",
    });
  });
});
