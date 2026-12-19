import { expect, test } from "bun:test";
import {
  createAudit,
  memorySink,
  consoleSink,
  withIntegrity,
  bestEffort,
  recordQueueError,
  AuditDeliveryError,
  auditSinkDelivery,
} from "../src";
const noop = () => {};
test("sanitized partial outcomes and observer isolation", async () => {
  const sink = memorySink(),
    observed: string[] = [];
  const audit = createAudit({
    onError: async (e, n, v) => {
      observed.push(String(e) + JSON.stringify(v));
      throw Error("PRIVATE");
    },
    sinks: [
      sink,
      {
        name: "__proto__",
        append() {
          throw Error("PRIVATE");
        },
      },
    ],
  });
  const error = await audit.append({ kind: "PRIVATE" }).catch((e) => e);
  expect(error).toMatchObject({
    reason: "delivery",
    outcomes: [
      { index: 0, status: "accepted", required: true },
      { index: 1, status: "uncertain", required: true },
    ],
  });
  expect(JSON.stringify([error, observed])).not.toContain("PRIVATE");
  expect(audit.metrics().sinkErrors["__proto__"]).toBe(1);
  expect(await sink.list!()).toHaveLength(1);
  await expect(audit.flush()).rejects.toMatchObject({ failures: 1 });
  await audit.close();
});
test("optional failure stays visible without vetoing accepted events", async () => {
  const bad = bestEffort({
    append() {
      throw Error();
    },
    close() {
      throw Error();
    },
  });
  expect(() => auditSinkDelivery(bad)).toThrow();
  const a = createAudit({ sinks: [memorySink(), bad], onError: noop });
  await a.append({ kind: "ok" });
  await a.close();
  expect(a.metrics()).toMatchObject({
    appendErrors: 1,
    sinkErrors: { "sink-1": 2 },
  });
});
test("blocked required flush fences close and rejects overflow before fanout", async () => {
  let unblock!: () => void;
  const gate = new Promise<void>((r) => {
    unblock = r;
  });
  const calls: string[] = [];
  const a = createAudit({
    maxPending: 1,
    onError: noop,
    sinks: [
      {
        append(e) {
          calls.push(e.kind);
        },
        async flush() {
          await gate;
          calls.push("flushed");
        },
        close() {
          calls.push("closed");
        },
      },
    ],
  });
  const first = a.append({ kind: "first" });
  await expect(a.append({ kind: "extra" })).rejects.toMatchObject({
    reason: "capacity",
  });
  const close = a.close();
  expect(a.close()).toBe(close);
  await Bun.sleep(2);
  expect(calls).toEqual(["first"]);
  unblock();
  await first;
  await expect(close).rejects.toMatchObject({ failures: 1 });
  expect(calls).toEqual(["first", "flushed", "flushed", "closed"]);
  expect(a.metrics()).toMatchObject({ pending: 0, rejected: 1 });
});
test("listener failures surface at drain, failed flush cannot skip close", async () => {
  let closed = false;
  const fail = () => {
    throw Error("PRIVATE");
  };
  const a = createAudit({
    sinks: [
      {
        append: fail,
        flush: fail,
        close() {
          closed = true;
          fail();
        },
      },
    ],
    onError: fail,
  });
  recordQueueError(a)(new Error("bad"));
  await expect(a.close()).rejects.toMatchObject({ failures: 3 });
  expect(closed).toBe(true);
});
test("memory snapshots, accurate nonchronological prune, invalid limits", async () => {
  for (const max of [-1, 0, 1.1, Infinity, NaN]) {
    expect(() => memorySink({ max })).toThrow();
    expect(() =>
      createAudit({ maxPending: max, sinks: [memorySink()] }),
    ).toThrow();
  }
  expect(() => createAudit({ sinks: [] })).toThrow();
  expect(() => consoleSink({ stream: "bad" as never })).toThrow();
  const memory = memorySink();
  const a = createAudit({
    sinks: [
      {
        append(e) {
          e.kind = "changed";
        },
      },
      memory,
    ],
  });
  for (const at of [1, 7, 2, 8])
    await a.append({ kind: "event", at, metadata: { id: 1 } });
  const one = (await memory.list!())[0]!;
  one.metadata!.id = 99;
  expect((await memory.list!())[0]).toMatchObject({
    kind: "event",
    metadata: { id: 1 },
  });
  expect(await memory.prune!(5)).toBe(2);
  expect((await memory.list!()).map((e) => e.at)).toEqual([7, 8]);
  expect(() => memory.list!({ limit: 0 })).toThrow();
  await expect(a.append({ kind: "" })).rejects.toBeInstanceOf(
    AuditDeliveryError,
  );
});
test("uncertain writer stops before queued work and requires recreation", async () => {
  for (const phase of ["seed", "append", "flush"]) {
    let attempts = 0;
    const writer = withIntegrity(
      {
        append() {
          attempts++;
          if (phase === "append") throw Error();
        },
        flush() {
          if (phase === "flush") throw Error();
        },
      },
      {
        writerId: "test",
        loadWriterHead() {
          if (phase === "seed") throw Error();
          return undefined;
        },
      },
    );
    const event = { at: 1, kind: "a" };
    const outcomes = await Promise.allSettled([
      writer.append(event),
      writer.append(event),
    ]);
    expect(outcomes.map((r) => r.status)).toEqual(["rejected", "rejected"]);
    expect(attempts).toBe(phase === "seed" ? 0 : 1);
    await expect(Promise.resolve(writer.flush!())).rejects.toThrow("paused");
  }
});
