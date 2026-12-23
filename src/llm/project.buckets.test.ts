import { describe, expect, it } from "vitest";
import { HandleTable } from "../normalise/handles.js";
import { LOG2_BUCKETS, type ModelVisible, PORT_CLASSES, WELL_KNOWN_PORTS } from "../quarantine/types.js";
import { isVocab } from "../quarantine/vocab.js";
import { seededRng } from "../testing/rng.js";
import { canonicalOrder, log2Bucket, portClass, projectNumber, seal } from "./project.js";

// Numbers and order (closes O22): a number reaches a model as a log2 bucket or a port class, and no list order survives
// sealing.

describe("log2 buckets", () => {
  it("puts every edge of every bucket where its name says", () => {
    expect(log2Bucket(0)).toEqual({ b: "n0" });
    expect(log2Bucket(1)).toEqual({ b: "n1" });
    for (let k = 1; k < 16; k++) {
      const lo = 2 ** k;
      const hi = 2 ** (k + 1) - 1;
      expect(log2Bucket(lo).b, String(lo)).toBe(`n${lo}_${hi}`);
      expect(log2Bucket(hi).b, String(hi)).toBe(`n${lo}_${hi}`);
    }
    expect(log2Bucket(65535)).toEqual({ b: "n32768_65535" });
    expect(log2Bucket(65536)).toEqual({ b: "n_ge_65536" });
    expect(log2Bucket(2 ** 53)).toEqual({ b: "n_ge_65536" });
  });

  it("names a bucket for every input, an attacker's included, and only a bucket the vocabulary holds", () => {
    const odd = [-1, -0, Number.NaN, Number.POSITIVE_INFINITY, Number.NEGATIVE_INFINITY, 0.5, 1.99, 3.5, 1e308];
    expect(odd.map((n) => log2Bucket(n).b)).toEqual([
      "n0",
      "n0",
      "n0",
      "n_ge_65536",
      "n0",
      "n0",
      "n1",
      "n2_3",
      "n_ge_65536",
    ]);
    const rand = seededRng(7);
    for (let i = 0; i < 2000; i++) {
      const n = Math.floor(rand() * 2 ** (1 + Math.floor(rand() * 20)));
      const { b } = log2Bucket(n);
      expect(LOG2_BUCKETS).toContain(b);
      expect(isVocab("log2_bucket", b)).toBe(true);
      // Monotone: a larger number never falls in a smaller bucket.
      expect(LOG2_BUCKETS.indexOf(log2Bucket(n + 1).b)).toBeGreaterThanOrEqual(LOG2_BUCKETS.indexOf(b));
    }
  });
});

describe("port classes", () => {
  it("names the well-known ports, then ephemeral, then other", () => {
    expect(portClass(22)).toBe("ssh");
    expect(portClass(443)).toBe("https");
    expect(portClass(3389)).toBe("rdp");
    expect(portClass(138)).toBe("netbios");
    expect(portClass(32767)).toBe("other");
    expect(portClass(32768)).toBe("ephemeral");
    expect(portClass(65535)).toBe("ephemeral");
    expect(portClass(4444)).toBe("other");
    for (const n of [-1, 65536, 22.5, Number.NaN, Number.POSITIVE_INFINITY])
      expect(portClass(n), String(n)).toBe("other");
  });

  it("only ever answers a word of the closed port_class vocabulary", () => {
    for (let n = -2; n <= 65537; n++) {
      const c = portClass(n);
      if (!isVocab("port_class", c)) throw new Error(`${n} -> ${c}`);
    }
    for (const c of Object.values(WELL_KNOWN_PORTS)) expect(PORT_CLASSES).toContain(c);
  });

  it("projects a number under a port key as its class and any other as a bucket", () => {
    const table = new HandleTable({ rng: seededRng(1) });
    expect(projectNumber("FromPort", 22, table)).toEqual({ port_class: "ssh" });
    expect(projectNumber("containerPort", 40000, table)).toEqual({ port_class: "ephemeral" });
    expect(projectNumber("port", 31337, table)).toEqual({ port_class: "other" });
    expect(projectNumber("SizeBytes", 31337, table)).toEqual({ b: "n16384_32767" });
    expect(projectNumber("count", 0, table)).toEqual({ b: "n0" });
    // The class never needs a tok-n: nothing was minted.
    expect(table.size).toBe(0);
  });
});

describe("order", () => {
  const a: ModelVisible = { actions: ["tok-9", "tok-12", "res-3"], tags: [{ k: "tok-2" }, { k: "tok-1" }] };
  const b: ModelVisible = { tags: [{ k: "tok-1" }, { k: "tok-2" }], actions: ["res-3", "tok-9", "tok-12"] };

  it("sorts every list and every object's keys, all the way down", () => {
    expect(JSON.stringify(canonicalOrder(a))).toBe(JSON.stringify(canonicalOrder(b)));
    expect(canonicalOrder(a)).toEqual({
      actions: ["res-3", "tok-12", "tok-9"],
      tags: [{ k: "tok-1" }, { k: "tok-2" }],
    });
    expect(
      canonicalOrder([
        [{ b: "n1" }, { b: "n0" }],
        [null, true, false],
      ]),
    ).toEqual([
      [false, null, true],
      [{ b: "n0" }, { b: "n1" }],
    ]);
  });

  it("seals the same bytes and hash whatever order the estate listed things in", () => {
    const rand = seededRng(11);
    const ssh = projectNumber("Port", 22, new HandleTable({ rng: seededRng(2) }));
    const items: ModelVisible[] = ["res-1", "res-2", "user-5", "tok-7", { b: "n4_7" }, ssh, true];
    const base = seal({ items });
    for (let i = 0; i < 50; i++) {
      const shuffled = [...items].sort(() => rand() - 0.5);
      const s = seal({ items: shuffled });
      expect(s.json).toBe(base.json);
      expect(s.sha256).toBe(base.sha256);
    }
  });
});
