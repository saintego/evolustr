// The Evolu adapter (#73): a write settles on Evolu 8.30's onSuccess, and
// fails on onError or a thrown mutation, instead of waiting for an
// onComplete that Evolu no longer calls.
import { randomBytes } from "@evolustr/core";
import { describe, expect, it } from "vitest";
import { evoluDatabases } from "../src/evolu.ts";

type Outcome = "success" | "error" | "throw";

/** An Evolu instance that answers mutations like 8.30: onSuccess or onError, never onComplete. */
const fakeEvolu = (outcome: Outcome) => {
  const upserts: Array<[string, Record<string, unknown>]> = [];
  const evolu = {
    upsert: (table: string, values: Record<string, unknown>, options: Record<string, unknown>) => {
      if (outcome === "throw") throw new Error("too large");
      upserts.push([table, values]);
      const call = (name: string, ...args: unknown[]) => {
        const f = options[name];
        if (typeof f === "function") queueMicrotask(() => f(...args));
      };
      if (outcome === "success") call("onSuccess");
      else call("onError", { type: "UnknownError", error: "disk full" });
      return { id: values["id"] };
    },
    loadQuery: async () => [],
    deleteDatabase: async () => {},
    [Symbol.asyncDispose]: async () => {},
  };
  return { evolu, upserts };
};

const open = async (outcome: Outcome) => {
  const fake = fakeEvolu(outcome);
  const databases = evoluDatabases({
    appId: "https://app.example",
    schema: {},
    createEvolu: () => fake.evolu as never,
  });
  return { db: await databases.open(randomBytes(32)), upserts: fake.upserts };
};

/** Settles within a second, or reports that it never did. */
const settled = (p: Promise<unknown>) =>
  Promise.race([
    p.then(
      () => "resolved",
      (e: Error) => `rejected: ${e.message}`,
    ),
    new Promise((r) => setTimeout(() => r("never settled"), 1000)),
  ]);

describe("Evolu adapter writes (#73)", () => {
  it("setMeta and upsertRows finish once Evolu stored them", async () => {
    const { db, upserts } = await open("success");
    expect(await settled(db.setMeta("k", "v"))).toBe("resolved");
    expect(
      await settled(db.upsertRows("notes", [{ id: "a", isDeleted: false, changedAt: 0, values: { text: "x" } }])),
    ).toBe("resolved");
    expect(upserts.map(([t]) => t)).toEqual(["evolustrMeta", "notes"]);
  });

  it("a write Evolu couldn't store fails instead of hanging", async () => {
    const { db } = await open("error");
    expect(await settled(db.setMeta("k", "v"))).toBe("rejected: Evolu could not store the change: disk full");
  });

  it("a mutation that throws fails the write", async () => {
    const { db } = await open("throw");
    expect(await settled(db.setMeta("k", "v"))).toBe("rejected: too large");
  });
});
