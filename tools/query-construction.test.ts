import { readFileSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { QUERY_TEXT } from "../src/collectors/aws/eks-audit-queries.js";
import {
  EXCEPT_RECORDS_QUERY,
  KEY_RECORDS_QUERY,
  RECORDS_QUERY,
  STREAM_FAMILIES,
  STREAM_QUERY_LIMIT,
  TOP_CALLER_QUERY,
  UNION_FAMILIES,
  UNION_KEYS,
  UNION_NAME_COUNT_QUERY,
  UNION_RECORDS_QUERY,
} from "../src/collectors/aws/trail-stream-queries.js";
import { EVENT_FAMILY_KEYS, EventFamily } from "../src/model/event.js";

// Log queries are constants (principle 10): no estate value, configuration value, account, principal or resource is
// ever spliced into a Logs Insights query. The texts are built once from the event-family tables, the collectors send
// nothing but those texts, and no query names an ember.

const ROOT = new URL("..", import.meta.url);
const source = (rel: string): string => readFileSync(new URL(rel, ROOT), "utf8");

// Every double-quoted literal of a query text.
function quotedLiterals(text: string): string[] {
  return [...text.matchAll(/"([^"]*)"/g)].map((m) => m[1] as string);
}

const FAMILY_VOCABULARY = new Set(
  EventFamily.options.flatMap((f) => EVENT_FAMILY_KEYS[f].flatMap((k) => k.split("|"))),
);

describe("query construction", () => {
  it("the trail-stream texts cover every family, once each, in the stream order", () => {
    expect(new Set(STREAM_FAMILIES)).toEqual(new Set(EventFamily.options));
    expect(STREAM_FAMILIES).toHaveLength(EventFamily.options.length);
    for (const f of STREAM_FAMILIES) {
      for (const table of [RECORDS_QUERY, TOP_CALLER_QUERY]) expect(typeof table[f]).toBe("string");
    }
  });

  it("the union covers every named family's keys, and each key has its own read and its own excepting read", () => {
    expect(UNION_FAMILIES).not.toContain("write_sample");
    expect(new Set(UNION_KEYS)).toEqual(new Set(UNION_FAMILIES.flatMap((f) => EVENT_FAMILY_KEYS[f])));
    for (const k of UNION_KEYS) {
      const [source, name] = k.split("|");
      expect(UNION_RECORDS_QUERY).toContain(`"${name}"`);
      expect(KEY_RECORDS_QUERY[k]).toContain(`eventSource = "${source}" and eventName in ["${name}"]`);
      expect(EXCEPT_RECORDS_QUERY[k]).not.toContain(`eventSource = "${source}" and eventName in ["${name}"]`);
    }
    // Insights refuses a query text over 10,000 characters.
    for (const text of [UNION_RECORDS_QUERY, UNION_NAME_COUNT_QUERY, ...Object.values(EXCEPT_RECORDS_QUERY)]) {
      expect(text.length).toBeLessThanOrEqual(10_000);
    }
    expect(UNION_RECORDS_QUERY).toContain(`| limit ${STREAM_QUERY_LIMIT}`);
  });

  it("every literal a trail-stream query quotes is an event source or name from the family tables", () => {
    const tables = [RECORDS_QUERY, TOP_CALLER_QUERY, KEY_RECORDS_QUERY, EXCEPT_RECORDS_QUERY];
    for (const table of [...tables, { union: UNION_RECORDS_QUERY, counts: UNION_NAME_COUNT_QUERY }]) {
      for (const text of Object.values(table)) {
        for (const literal of quotedLiterals(text)) expect(FAMILY_VOCABULARY.has(literal), literal).toBe(true);
        expect(text).not.toMatch(/\$\{|\bember\b/i);
      }
    }
  });

  it("the texts are fixed: a second load of the module answers the same strings", async () => {
    vi.resetModules();
    const again = await import("../src/collectors/aws/trail-stream-queries.js");
    expect(again.RECORDS_QUERY).toEqual(RECORDS_QUERY);
    expect(again.TOP_CALLER_QUERY).toEqual(TOP_CALLER_QUERY);
    expect(again.UNION_RECORDS_QUERY).toBe(UNION_RECORDS_QUERY);
    expect(again.EXCEPT_RECORDS_QUERY).toEqual(EXCEPT_RECORDS_QUERY);
    expect(again.KEY_RECORDS_QUERY).toEqual(KEY_RECORDS_QUERY);
    for (const text of Object.values(QUERY_TEXT)) expect(text).not.toMatch(/\$\{/);
  });

  it("the query modules build no text from an argument: they export no function that returns a query", () => {
    for (const rel of ["src/collectors/aws/trail-stream-queries.ts", "src/collectors/aws/eks-audit-queries.ts"]) {
      const text = source(rel);
      // Every exported function is a row parser or a measurement, never a query builder.
      const exported = [...text.matchAll(/export function (\w+)\(/g)].map((m) => m[1]);
      expect(
        exported.filter((n) => /query|filter|text/i.test(n ?? "")),
        rel,
      ).toEqual([]);
    }
  });

  it("the collectors send only those constants", () => {
    const stream = source("src/collectors/aws/trail-stream.ts");
    const calls = [...stream.matchAll(/runQuery\(([^)]*)\)/g)].map((m) => m[1]?.trim());
    expect(calls.length).toBeGreaterThan(0);
    for (const arg of calls.filter((a) => a !== "queryString: string")) {
      expect(arg, "runQuery argument").toMatch(
        /^(LAG_QUERY|UNION_RECORDS_QUERY|UNION_NAME_COUNT_QUERY|(RECORDS_QUERY|TOP_CALLER_QUERY)\[family\]|(EXCEPT_RECORDS_QUERY\[flood\]|KEY_RECORDS_QUERY\[k\]) as string)$/,
      );
    }
    const audit = source("src/collectors/aws/eks-audit.ts");
    expect([...audit.matchAll(/queryString: ([^,\n]+)/g)].map((m) => m[1])).toEqual(["QUERY_TEXT[name]"]);
  });
});

// The follow-up builders. Their Logs Insights texts are constants like the collectors'; a request names a text by its
// key and carries the window, never a value spliced into a query; and no follow-up request names an ember, whatever the
// read and the urgency.
describe("query construction: follow-up reads", () => {
  it("the follow-up query texts are constants, and the module exports no function that builds one", async () => {
    const { FOLLOWUP_QUERY_TEXT } = await import("../src/agent/followup.js");
    for (const text of Object.values(FOLLOWUP_QUERY_TEXT)) {
      expect(typeof text).toBe("string");
      expect(quotedLiterals(text)).toEqual([]);
      expect(text.length).toBeLessThanOrEqual(10_000);
    }
    const exported = [...source("src/agent/followup.ts").matchAll(/export function (\w+)\(/g)].map((m) => m[1]);
    expect(exported.filter((n) => /query|filter|text/i.test(n ?? ""))).toEqual([]);
  });

  it("no follow-up request names an ember or splices a value into a query text (property)", async () => {
    const { resolveRead, FOLLOWUP_QUERY_TEXT } = await import("../src/agent/followup.js");
    const { FollowUpRead } = await import("../src/agent/turn.js");
    const { property } = await import("../src/testing/rng.js");
    const EMBERS = ["AKIA" + "EMBEREMBEREMBERX", "arn:aws:iam::123456789012:user/ember-admin"];
    const table: Record<string, string> = {
      "cred-1": "AKIA" + "ABCDEFGHIJKLMNOP",
      "cred-2": EMBERS[0] as string,
      "user-1": "arn:aws:iam::123456789012:role/deploy",
      "user-2": EMBERS[1] as string,
      "res-1": "arn:aws:eks:us-east-1:123456789012:cluster/prod",
      "res-2": EMBERS[1] as string,
      "STR#1": "system:serviceaccount:default:builder",
      "net-1": "eni-0123456789abcdef0",
      "net-2": "203.0.113.7",
    };
    const keys = (p: string) => Object.keys(table).filter((k) => k.startsWith(p));
    const w = { from: "2026-10-20T01", to: "2026-10-20T03" };
    let built = 0;
    property({ seed: 0x408, runs: 1500 }, (r) => {
      const read = FollowUpRead.parse(
        r.pick([
          () => ({ read: "trail.by_credential", credential: r.pick(keys("cred-")), window: w }),
          () => ({ read: "trail.by_principal", principal: r.pick(keys("user-")), window: w }),
          () => ({ read: "eksaudit.by_identity", cluster: "res-1", identity: "STR#1", window: w }),
          () => ({ read: "flow.by_addr", network: "net-2", window: w }),
          () => ({ read: "iam.entity", subject: r.pick([...keys("user-"), ...keys("cred-")]) }),
          () => ({
            read: "iam.simulate",
            principal: r.pick(keys("user-")),
            actions: ["iam:PassRole"],
            resources: r.chance(0.5) ? [r.pick(keys("res-"))] : [],
          }),
        ])(),
      );
      const res = resolveRead(read, {
        urgency: r.chance(0.5) ? "suspected" : "active_attack",
        lookup: (h: string) => table[h],
        closure: new Set(Object.keys(table)),
        k8s_identities: new Set(["system:serviceaccount:default:builder"]),
        embers: new Set(EMBERS),
      });
      if (!res.ok) return;
      built += 1;
      const wire = JSON.stringify(res.plan.requests);
      for (const e of EMBERS) expect(wire).not.toContain(e);
      for (const q of res.plan.requests) {
        if (q.api !== "insights") continue;
        expect(Object.keys(FOLLOWUP_QUERY_TEXT)).toContain(q.query);
        expect(Object.keys(q).sort()).toEqual(
          q.cluster === undefined ? ["api", "query", "window"] : ["api", "cluster", "query", "window"],
        );
      }
    });
    expect(built).toBeGreaterThan(300);
  });
});
