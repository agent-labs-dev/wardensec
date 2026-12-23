import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { parseStrict } from "../../authority/kernel/strictjson.js";
import { drillStatementSha256 } from "../drill/statement.js";
import { type Vector, vectorBytes } from "./__fixtures__/vectors.js";
import { MAX_WDPROOF2_BYTES, Wdp2TooLarge, type Wdproof2, writeWdproof } from "./format.js";
import { verifyWdproof2Signatures } from "./verify.js";
import * as standalone from "./wdproof-verify.mjs";

// Any single-byte change to a valid file fails, in both verifiers, with the same code. The file's bytes are its one
// canonical spelling: writing the parsed file again gives the same bytes in the kernel's canon, in the stand-alone
// verifier's and in the product's writer, and the statement inside hashes as the drill hashes it.

const VECTORS = new URL("./__fixtures__/wdproof-vectors.v2.json", import.meta.url);
const vectors = (JSON.parse(readFileSync(VECTORS, "utf8")) as { vectors: Vector[] }).vectors;
const valid = vectors.filter((v) => v.expect.ok);

describe("a single-byte change", () => {
  const mutationInputs = valid.map((vector) => ({
    name: vector.name,
    bytes: vectorBytes(vector),
    at: Date.parse(vector.at),
  }));

  it("covers more than 15,000 mutation positions", () => {
    expect(mutationInputs.reduce((count, { bytes }) => count + bytes.length, 0)).toBeGreaterThan(15_000);
  });

  it.each(mutationInputs)(
    "rejects each byte mutation of $name in both verifiers",
    async ({ name, bytes, at }) => {
      for (let i = 0; i < bytes.length; i += 1) {
        // A different value at each position, never the byte itself: low bits, high bits and the ASCII range all come
        // up across the file.
        const changed = new Uint8Array(bytes);
        const delta = [0x01, 0x20, 0x80, 0x0f, 0x55, 0x02, 0x7f][i % 7] as number;
        changed[i] = (bytes[i] as number) ^ delta;
        const p = verifyWdproof2Signatures(changed, at);
        const s = await standalone.verifyWdproof(changed, at);
        if (p.ok || s.outcome === "partial" || p.code !== s.code || p.record !== s.record)
          throw new Error(
            `${name}: byte ${i} gave ${JSON.stringify([p.ok || p.code, s.outcome === "partial" || s.code])}`,
          );
      }
    },
    120_000,
  );

  it("of every value at one position in the signature, the seal and the statement fails", async () => {
    const v = valid[0] as Vector;
    const text = v.input as string;
    const at = Date.parse(v.at);
    const positions = [
      text.indexOf('"signature":"') + 20,
      text.indexOf('"statement_sha256') + 30,
      text.indexOf('"seen":4') + 7,
    ];
    for (const i of positions) {
      for (let b = 0; b < 256; b += 1) {
        const bytes = vectorBytes(v);
        if (bytes[i] === b) continue;
        bytes[i] = b;
        const p = verifyWdproof2Signatures(bytes, at);
        const s = await standalone.verifyWdproof(bytes, at);
        expect([p.ok, s.outcome === "partial", p.ok ? null : p.code]).toEqual([
          false,
          false,
          s.outcome === "partial" ? null : s.code,
        ]);
      }
    }
  });
});

describe("the canonical spelling", () => {
  it("round-trips: parsed and written again, a valid file is the same bytes in every writer", () => {
    for (const v of valid) {
      const text = v.input as string;
      const parsed = parseStrict(text);
      if (!parsed.ok) throw new Error(v.name);
      expect(canon(parsed.value)).toBe(text);
      expect(standalone.canonicalJson(standalone.parseStrictJson(text))).toBe(text);
      const doc = parsed.value as unknown as Wdproof2;
      const written = writeWdproof({
        statement: doc.statement,
        order: doc.order,
        seal: doc.seal,
        keepers: [...doc.keepers].reverse(),
        party: doc.party,
      });
      expect(new TextDecoder().decode(written)).toBe(text);
    }
  });

  it("hashes the statement as the drill does", () => {
    for (const v of valid) {
      const doc = JSON.parse(v.input as string) as Wdproof2;
      expect(v.expect.ok && v.expect.statement_sha256).toBe(drillStatementSha256(doc.statement));
    }
  });

  it("agrees between the kernel's canon and the stand-alone verifier's on generated values", () => {
    let seed = 7;
    const rnd = (n: number): number => {
      seed = (seed * 1_103_515_245 + 12_345) % 2_147_483_648;
      return seed % n;
    };
    const chars = ["a", "Z", "é", " ", "😀", '"', "\\", "\n", "\u0001", "\u007f", "/", "﻿"];
    const value = (depth: number): unknown => {
      const k = rnd(depth > 3 ? 4 : 6);
      if (k === 0) return null;
      if (k === 1) return rnd(2) === 0;
      if (k === 2) return (rnd(2) === 0 ? -1 : 1) * rnd(2 ** 30) * (rnd(3) === 0 ? 2 ** 20 : 1);
      if (k === 3) return Array.from({ length: rnd(6) }, () => chars[rnd(chars.length)]).join("");
      if (k === 4) return Array.from({ length: rnd(4) }, () => value(depth + 1));
      const o: Record<string, unknown> = {};
      for (let i = 0; i < rnd(5); i += 1)
        o[Array.from({ length: 1 + rnd(3) }, () => chars[rnd(chars.length)]).join("")] = value(depth + 1);
      return o;
    };
    for (let n = 0; n < 3000; n += 1) {
      const v = value(0);
      const text = canon(v);
      expect(standalone.canonicalJson(standalone.parseStrictJson(text))).toBe(text);
      expect(standalone.canonicalJson(standalone.parseStrictJson(JSON.stringify(v, null, 1)))).toBe(text);
    }
  });

  it("refuses to write a file over 256 KiB", () => {
    const doc = JSON.parse(valid[0]?.input as string) as Wdproof2;
    const big = { ...doc, party: { rp_id: "a".repeat(MAX_WDPROOF2_BYTES), origin: "x" } };
    expect(() => writeWdproof(big)).toThrow(Wdp2TooLarge);
  });
});
