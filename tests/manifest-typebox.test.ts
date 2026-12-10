import { describe, expect, test } from "bun:test";
import { Type } from "typebox";
import { Value } from "typebox/value";
import { manifest } from "../src/manifest";

describe("manifest schemas are typebox 1.x", () => {
  test("settings is a typebox 1.x object schema", () => {
    expect(Type.IsObject(manifest.settings)).toBe(true);
  });

  test("every tool input is a typebox 1.x object or union schema", () => {
    const tools = Object.entries(manifest.tools ?? {});
    expect(tools.length).toBeGreaterThan(0);
    for (const [name, tool] of tools) {
      expect({
        name,
        typebox: Type.IsObject(tool.input) || Type.IsUnion(tool.input),
      }).toEqual({ name, typebox: true });
    }
  });

  test("implementation settings apply their declared defaults", () => {
    const [memory, consoleSink] = manifest.implements ?? [];
    if (memory === undefined || consoleSink === undefined) {
      throw new Error("expected the memory and console implementations");
    }
    expect(memory.factory).toBe("memorySink");
    expect(consoleSink.factory).toBe("consoleSink");
    const memorySettings = memory.settings;
    const consoleSettings = consoleSink.settings;
    if (memorySettings === undefined || consoleSettings === undefined) {
      throw new Error("expected both implementations to declare settings");
    }
    expect(Type.IsObject(memorySettings)).toBe(true);
    expect(Type.IsObject(consoleSettings)).toBe(true);
    expect(Value.Default(memorySettings, {})).toEqual({ max: 10000 });
    expect(Value.Default(consoleSettings, {})).toEqual({
      stream: "log",
    });
  });
});
