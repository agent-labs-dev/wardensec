import { describe, expect, it } from "vitest";
import {
  decodeEstateSalt,
  ESTATE_SALT_BYTES,
  encodeEstateSalt,
  ensureEstateSalt,
  newEstateSalt,
  type SaltStore,
} from "./estate-salt.js";

const NOW = "2026-10-30T12:00:00Z";

function memoryStore(initial: Uint8Array | null = null): SaltStore & { body: Uint8Array | null; writes: number } {
  const s = {
    body: initial,
    writes: 0,
    read: () => Promise.resolve(s.body),
    writeIfAbsent(b: Uint8Array): Promise<"written" | "exists"> {
      if (s.body !== null) return Promise.resolve("exists");
      s.writes++;
      s.body = b;
      return Promise.resolve("written");
    },
  };
  return s;
}

describe("estate salt", () => {
  it("is 32 random bytes and refuses a broken source", () => {
    expect(newEstateSalt().length).toBe(ESTATE_SALT_BYTES);
    expect(newEstateSalt()).not.toEqual(newEstateSalt());
    expect(() => newEstateSalt(() => new Uint8Array(32))).toThrow(/constant/);
    expect(() => newEstateSalt(() => new Uint8Array(16).fill(7))).toThrow(/length/);
  });

  it("round-trips through its stored form and refuses any other shape", () => {
    const salt = newEstateSalt();
    expect(decodeEstateSalt(encodeEstateSalt(salt, NOW))).toEqual({ salt, created: NOW });
    const bad = (o: unknown) => () => decodeEstateSalt(Buffer.from(JSON.stringify(o)));
    expect(bad({ v: 2, created: NOW, salt: Buffer.from(salt).toString("base64") })).toThrow(/version 1/);
    expect(bad({ v: 1, created: NOW, salt: "AAAA" })).toThrow(/32 bytes/);
    expect(bad({ v: 1, created: NOW, salt: Buffer.from(salt).toString("base64"), extra: 1 })).toThrow(/version 1/);
    expect(() => decodeEstateSalt(Buffer.from("{"))).toThrow(/not JSON/);
  });

  it("is made once and then always read back, never replaced", async () => {
    const store = memoryStore();
    const first = await ensureEstateSalt(store, NOW);
    const again = await ensureEstateSalt(store, "2026-11-30T12:00:00Z");
    expect(again).toEqual(first);
    expect(store.writes).toBe(1);
  });

  it("returns the winner's salt when another installer wrote first", async () => {
    const theirs = newEstateSalt();
    const store = memoryStore();
    const racing: SaltStore = {
      read: (() => {
        let n = 0;
        return async () => (n++ === 0 ? null : store.body);
      })(),
      writeIfAbsent() {
        store.body = encodeEstateSalt(theirs, NOW);
        return Promise.resolve("exists");
      },
    };
    expect(await ensureEstateSalt(racing, NOW)).toEqual(theirs);
  });
});
