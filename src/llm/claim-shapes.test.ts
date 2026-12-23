import { describe, expect, it } from "vitest";
import { DetectorPack } from "../model/config.js";
import type { EvidenceRecord, Finding } from "../model/index.js";
import { loadRuleFixture, runFixture } from "../rules/fixtures.js";
import { RULES } from "../rules/index.js";
import type { Rule } from "../rules/types.js";
import { projectEvent } from "../run/analyse.js";
import { type ProjectionRejected, projectEvidence, projectFinding, projectT3 } from "./project.js";
import type { DetectorPackId } from "./redact.js";
import { buildFindingClaims, type FindingCandidate } from "./verify.js";

// The finding claims the verifier is asked about carry the records each finding cites, projected and marked with
// the cited material fields the record lacks (verify.ts withAbsentLeaves). A rule cites a list of objects as
// `material.<list>[].<field>` (V-014b's `material.ports[].port`): that path is a cited field like any other, and a
// shape the projector cannot write must never cost the batch it rides in.

const LETTERS = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
// The packs a default install runs (the signed policy's `detectors.packs`), and every pack an install may turn on.
const DEFAULT_PACKS: readonly DetectorPackId[] = ["core"];
const PACK_SETS: readonly (readonly DetectorPackId[])[] = [DEFAULT_PACKS, DetectorPack.options];

interface Scenario {
  findings: Finding[];
  records: EvidenceRecord[];
  accounts: Record<string, string>;
  index: Map<string, ReturnType<typeof projectEvidence>[number]>;
}

// A fixture as the stage meets it: the rule's findings, and the records and events they cite projected the way
// run/analyse.ts projects them for the verifier.
function scenario(rule: Rule, path: string, packs: readonly DetectorPackId[]): Scenario {
  const fixture = loadRuleFixture(path);
  const { findings } = runFixture(rule, fixture);
  const records = (fixture.input.evidence ?? []) as EvidenceRecord[];
  const events = (fixture.input.events ?? []) as Parameters<typeof projectEvent>[0][];
  const accountIds = new Set<string>([
    ...records.map((r) => r.source.account),
    ...findings.map((f) => f.account),
    ...events.map((e) => e.account),
  ]);
  const accounts: Record<string, string> = {};
  for (const [i, id] of [...accountIds].sort().entries()) {
    accounts[id] = `acct-${LETTERS[i % 26]}${i >= 26 ? LETTERS[Math.floor(i / 26) % 26] : ""}`;
  }
  const cited = new Set(findings.flatMap((f) => f.evidence.map((e) => e.ref)));
  const index = new Map<string, ReturnType<typeof projectEvidence>[number]>();
  const citedRecords = records.filter((r) => cited.has(r.eid));
  for (const p of projectEvidence(citedRecords, packs)) index.set(p.ref, p);
  for (const e of events) {
    if (!cited.has(e.tid)) continue;
    const p = projectEvent(e, packs);
    index.set(p.ref, p);
  }
  return { findings, records, accounts, index };
}

// Every finding of the scenario as its own claim batch, built as the stage builds it.
function claimBatches(s: Scenario) {
  const records = new Map(s.records.map((r) => [r.eid, r]));
  return s.findings.map((finding) => {
    const candidate: FindingCandidate = { finding, projection: projectFinding(finding, s.accounts) };
    return buildFindingClaims(
      [candidate],
      s.index,
      1_000_000,
      ["us-east-1", "us-west-2"],
      Number.POSITIVE_INFINITY,
      records,
    );
  });
}

function ruleById(id: string): Rule {
  const rule = RULES.find((r) => r.id === id);
  if (rule === undefined) throw new Error(`no rule ${id}`);
  return rule;
}

// The raw values at a cited material path, `[]` expanded over every element (normalise/evidence.ts resolve).
function rawAt(record: EvidenceRecord, path: string): unknown[] {
  let cur: unknown[] = [record.material];
  for (const part of path.split(".")) {
    const m = /^([^[]*)((?:\[[0-9]*\])*)$/.exec(part);
    if (m === null) return [];
    const name = m[1] as string;
    let next: unknown[] = cur.flatMap((c) =>
      c !== null && typeof c === "object" && !Array.isArray(c) && Object.hasOwn(c, name)
        ? [(c as Record<string, unknown>)[name]]
        : [],
    );
    for (const [, index] of (m[2] as string).matchAll(/\[([0-9]*)\]/g)) {
      next = next.flatMap((c) => {
        if (!Array.isArray(c)) return [];
        if (index === "" || index === undefined) return c;
        return Number(index) < c.length ? [c[Number(index)]] : [];
      });
    }
    cur = next;
  }
  return cur.filter((v) => v !== undefined && v !== null);
}

// The projected attribute keys a cited path covers: `ports[].port` → ports.<n>.port and anything below it.
function citedPattern(path: string): RegExp {
  const segments = path.replace(/\[([0-9]*)\]/g, (_, i: string) => `.${i === "" ? "#" : i}`).split(".");
  return new RegExp(`^${segments.map((s) => (s === "#" ? "[0-9]+" : s)).join("\\.")}(\\.|$)`);
}

// Every rule's every fixture, every finding it raises, sent as a finding claim exactly as the stage sends it, under
// the default detector pack and under every pack. A new evidence shape a rule cites (a list of lists, a map under a
// list, a new spelling of a path) or a new fact or legend sentence the sweep reads as a secret fails here the day its
// fixture lands, rather than being refused by the projector on the first day the rule fires in an estate.
const FIXTURE_KINDS = ["positive", "negative", "empty"] as const;
const CASES = PACK_SETS.flatMap((packs) =>
  RULES.flatMap((rule) =>
    FIXTURE_KINDS.flatMap((kind) =>
      rule.fixtures[kind].map((path) => [`[${packs.join("+")}] ${rule.id} ${path}`, rule, path, packs] as const),
    ),
  ),
);

describe("every rule fixture's finding claims pass the projector", () => {
  const checked = { findings: 0, wildcard_paths: 0, rules: new Set<string>() };

  it.each(CASES)("%s", (_name, rule, path, packs) => {
    const s = scenario(rule, path, packs);
    for (const [i, built] of claimBatches(s).entries()) {
      const finding = s.findings[i] as Finding;
      for (const b of built.batches) {
        // The schema and the payload check, as the stage runs them (stage.ts verifyFindings): any refusal fails.
        expect(() => projectT3(b.payload.claims, packs, b.payload.legend), finding.finding_id).not.toThrow();
        const claim = b.claims.find((c) => c.source.kind === "finding");
        if (claim === undefined) continue;
        checked.findings++;
        checked.rules.add(rule.id);
        for (const cite of finding.evidence) {
          const shown = claim.evidence.find((e) => e.ref === cite.ref);
          const record = s.records.find((r) => r.eid === cite.ref);
          if (shown === undefined || record === undefined) continue;
          for (const field of cite.fields) {
            if (!field.startsWith("material.")) continue;
            const at = field.slice("material.".length);
            if (at.includes("[]")) checked.wildcard_paths++;
            const raw = rawAt(record, at);
            // "absent" is a statement about the record: it is only ever made of a path the record does not carry.
            for (const [k, v] of Object.entries(shown.attrs)) {
              if (v === "absent" && citedPattern(at).test(k)) {
                expect(raw, `${rule.id} ${field} marked absent`).toEqual([]);
              }
            }
            // A number or a boolean the record carries at the cited path, at any depth or list position, reaches
            // the verifier: the claim is judged on what the rule read.
            if (raw.some((v) => typeof v === "number" || typeof v === "boolean")) {
              const seen = Object.keys(shown.attrs).some((k) => citedPattern(at).test(k));
              expect(seen, `${rule.id} ${field} carried by the record, not shown`).toBe(true);
            }
          }
        }
      }
    }
  });

  it("walked real findings, including a cited list of objects", () => {
    expect(checked.findings).toBeGreaterThan(50);
    expect(checked.wildcard_paths).toBeGreaterThan(0);
    expect(checked.rules.has("V-014b")).toBe(true);
  });
});

describe("finding claims over a list of objects (V-014b material.ports[].port)", () => {
  const s = scenario(ruleById("V-014b"), "fixtures/rules/V-014b/pos/load-balancer-non-web-ports.json", DEFAULT_PACKS);

  it("is the shape this fixture cites", () => {
    const fields = s.findings.flatMap((f) => f.evidence.flatMap((e) => e.fields));
    expect(fields).toContain("material.ports[].port");
    expect(fields).toContain("material.lb_source_ranges[]");
  });

  it("projects the batch: the projector does not refuse it as SCHEMA", () => {
    const built = claimBatches(s);
    expect(built.length).toBeGreaterThan(0);
    for (const one of built) {
      expect(one.batches.length).toBe(1);
      for (const b of one.batches) {
        let refused: ProjectionRejected | null = null;
        try {
          projectT3(b.payload.claims, DEFAULT_PACKS, b.payload.legend);
        } catch (e) {
          refused = e as ProjectionRejected;
        }
        expect(refused?.message ?? null).toBeNull();
      }
    }
  });

  it("shows the verifier the ports the record carries, and never calls a carried list absent", () => {
    const service = s.records.find((r) => r.kind === "k8s.service");
    expect(service).toBeDefined();
    const claim = claimBatches(s)[0]?.batches[0]?.claims.find((c) => c.source.kind === "finding");
    const shown = claim?.evidence.find((e) => e.ref === service?.eid);
    expect(shown?.attrs["ports.0.port"]).toBe(5432);
    expect(shown?.attrs["ports.0.protocol"]).toBe("TCP");
    // Present as a list of objects, so no "absent" mark of any spelling for the cited list; and the empty source
    // range list is not called absent either: the projection cannot tell an empty list from a list of addresses.
    const marks = Object.entries(shown?.attrs ?? {}).filter(([, v]) => v === "absent");
    expect(marks).toEqual([]);
    for (const k of Object.keys(shown?.attrs ?? {})) expect(k).not.toContain("[");
  });
});
