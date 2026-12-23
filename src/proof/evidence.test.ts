import { gzipSync } from "node:zlib";
import { describe, expect, it } from "vitest";
import type { JsonValue } from "../model/index.js";
import { canonicalJson } from "../normalise/canonical.js";
import {
  ACCT,
  BASE,
  build,
  KEY_ARN,
  QUERY,
  SIGN_EVENT,
  START_QUERY,
  sha,
  statementFor,
} from "./__fixtures__/evidence-pack.js";
import { keys, otherKey, signedLake } from "./__fixtures__/signed-trail.js";
import {
  csvRows,
  type EvidenceManifest,
  headlineOfScore,
  MANIFEST,
  type StatementBinding,
  verifyEvidence,
} from "./evidence.js";
import { canonicalQuery } from "./lake.js";
import type { Attacker } from "./statement.js";
import type { ProofRecord } from "./types.js";

/** Rewrites one file and re-seals the manifest around it, as a forger holding the whole pack could. */
function reseal(files: Map<string, Uint8Array>, path: string, bytes: Uint8Array): Map<string, Uint8Array> {
  const out = new Map(files);
  out.set(path, bytes);
  const m = JSON.parse(Buffer.from(files.get(MANIFEST) as Uint8Array).toString("utf8")) as EvidenceManifest;
  const sums = { ...m.files, [path]: sha(bytes) };
  out.set(MANIFEST, Buffer.from(canonicalJson({ ...m, files: sums } as unknown as JsonValue), "utf8"));
  return out;
}
const manifestOf = (files: Map<string, Uint8Array>): EvidenceManifest =>
  JSON.parse(Buffer.from(files.get(MANIFEST) as Uint8Array).toString("utf8")) as EvidenceManifest;
const failed = (r: ReturnType<typeof verifyEvidence>): string[] => r.checks.filter((c) => !c.ok).map((c) => c.name);

describe("deep verify: proof verify --evidence", () => {
  const good = build();
  const ST = statementFor(good);
  /** Deep verify against the good pack's statement (a forged pack keeps the statement it claims). */
  const deep = (files: ReadonlyMap<string, Uint8Array>, st: StatementBinding = ST) => verifyEvidence(files, keys, st);

  it("re-runs the scorer over the AWS-signed events alone and matches scorer_sha256", () => {
    const r = deep(good.files);
    expect(r.checks.filter((c) => !c.ok)).toEqual([]);
    expect(r.ok).toBe(true);
    expect(r.anchors?.scorer_sha256).toBe(good.anchors.scorer_sha256);
    expect(r.anchors).toEqual(good.anchors);
    expect(r.checks.map((c) => c.name)).toEqual([
      "manifest",
      "evidence_sha256",
      "statement scope",
      "cloudtrail digests",
      "cloudtrail_digests_sha256",
      "lake anchor",
      "environment key",
      "referee join",
      "scorer",
      "headline",
      "attacker",
    ]);
  });

  it("joins the F1 and F4 call-log lines to their AWS-signed rows", () => {
    const r = deep(good.files);
    const tid = (s: string): string | null => r.result?.join.calls.find((c) => c.scenario === s)?.event_tid ?? null;
    expect(tid("S-12")).toMatch(/^t\/00000000-0000-4000-8000-/);
    expect(tid("S-40")).toMatch(/^t\/00000000-0000-4000-8000-/);
    expect(r.result?.join.orphans).toEqual([]);
  });

  it("refuses a statement whose scorer_sha256 is not the re-scored one", () => {
    const r = deep(good.files, { ...ST, anchors: { ...good.anchors, scorer_sha256: "0".repeat(64) } });
    expect(failed(r)).toEqual(["scorer"]);
  });

  it("refuses a statement that names another attacker model than the record's, or none, or one the record lacks", () => {
    const rec = good.result.record;
    expect(rec.attacker).not.toBeNull();
    const { attacker: _, ...without } = ST;
    expect(failed(deep(good.files, without))).toEqual(["attacker"]);
    expect(
      failed(
        deep(good.files, { ...ST, attacker: { ...(ST.attacker as Attacker), model: "anthropic.claude-opus-4-5" } }),
      ),
    ).toEqual(["attacker"]);
    expect(failed(deep(good.files, { ...ST, attacker: { ...(ST.attacker as Attacker), declined_chains: 1 } }))).toEqual(
      ["attacker"],
    );
  });

  it("does not take the record's own joins: rewritten event times are rebuilt from the signed events", () => {
    const m = manifestOf(good.files);
    const rec = JSON.parse(Buffer.from(good.files.get(m.record) as Uint8Array).toString("utf8")) as ProofRecord;
    for (const calls of Object.values(rec.attacks)) for (const c of calls) c.event_time = "2026-10-30T12:00:00Z";
    const forged = reseal(good.files, m.record, Buffer.from(canonicalJson(rec as unknown as JsonValue), "utf8"));
    const r = deep(forged);
    expect(r.anchors?.scorer_sha256).toBe(good.anchors.scorer_sha256);
    expect(failed(r)).toEqual(["evidence_sha256"]);
  });

  it("re-scores to another hash when the ledger's detection times are rewritten", () => {
    const m = manifestOf(good.files);
    const rec = JSON.parse(Buffer.from(good.files.get(m.record) as Uint8Array).toString("utf8")) as ProofRecord;
    for (const f of rec.findings) f.posted_at = "2026-10-30T12:00:30Z";
    const forged = reseal(good.files, m.record, Buffer.from(canonicalJson(rec as unknown as JsonValue), "utf8"));
    expect(failed(deep(forged))).toEqual(expect.arrayContaining(["evidence_sha256", "scorer"]));
  });

  it("refuses a log file AWS did not sign, and one left out", () => {
    const m = manifestOf(good.files);
    const log = m.trail.logs[0] as string;
    const edited = gzipSync(Buffer.from(JSON.stringify({ Records: [] }), "utf8"));
    expect(failed(deep(reseal(good.files, log, edited)))).toContain("cloudtrail digests");
    const dropped = new Map(good.files);
    dropped.delete(log);
    const { [log]: _gone, ...rest } = m.files;
    dropped.set(
      MANIFEST,
      Buffer.from(
        canonicalJson({ ...m, files: rest, trail: { ...m.trail, logs: [] } } as unknown as JsonValue),
        "utf8",
      ),
    );
    const r = deep(dropped);
    expect(r.checks.find((c) => c.name === "cloudtrail digests")?.detail).toMatch(
      /listed in a digest but was not delivered/,
    );
  });

  it("refuses a digest chain with a link removed, or a window it does not cover", () => {
    const m = manifestOf(good.files);
    expect(m.trail.digests.length).toBe(2);
    const cut = new Map(good.files);
    const first = m.trail.digests[0]?.path as string;
    cut.delete(first);
    const { [first]: _x, ...rest } = m.files;
    cut.set(
      MANIFEST,
      Buffer.from(
        canonicalJson({
          ...m,
          files: rest,
          trail: { ...m.trail, digests: m.trail.digests.slice(1) },
        } as unknown as JsonValue),
        "utf8",
      ),
    );
    const d = deep(cut).checks.find((c) => c.name === "cloudtrail digests")?.detail ?? "";
    expect(d).toMatch(/no digest chain covers 111111111111 us-east-1/);
    expect(d).toMatch(/is in no verified digest/);
  });

  it("refuses a digest signed by a key that is not AWS's", () => {
    const m = manifestOf(good.files);
    const swapped = {
      ...m,
      trail: { ...m.trail, digests: m.trail.digests.map((d) => ({ ...d, signature: "ab".repeat(256) })) },
    };
    const files = new Map(good.files);
    files.set(MANIFEST, Buffer.from(canonicalJson(swapped as unknown as JsonValue), "utf8"));
    expect(deep(files).checks.find((c) => c.name === "cloudtrail digests")?.detail).toMatch(
      /does not verify under AWS's key/,
    );
    expect(verifyEvidence(good.files, () => null, ST).checks.find((c) => c.name === "cloudtrail digests")?.ok).toBe(
      false,
    );
  });

  it("refuses a Lake query that is not the canonical one, a sign file AWS did not sign, and a joined call Lake lacks", () => {
    const m = manifestOf(good.files);
    const lake = m.lake[0] as EvidenceManifest["lake"][number];
    const q = { ...m, lake: [{ ...lake, query_string: `${lake.query_string} ` }] };
    const files = new Map(good.files);
    files.set(MANIFEST, Buffer.from(canonicalJson(q as unknown as JsonValue), "utf8"));
    expect(deep(files).checks.find((c) => c.name === "lake anchor")?.detail).toMatch(
      /differs from the canonical query/,
    );

    const resigned = signedLake([], otherKey);
    let forged = reseal(good.files, lake.sign, resigned.sign);
    forged = reseal(forged, lake.results[0] as string, resigned.results.get("result_1.csv.gz") as Uint8Array);
    expect(deep(forged).checks.find((c) => c.name === "lake anchor")?.detail).toMatch(
      /sign file's signature does not verify/,
    );

    const short = build({ lakeRows: (rows) => rows.filter((r) => !String(r.requestID).startsWith("req-S-40")) });
    const r = deep(short.files, statementFor(short));
    expect(failed(r)).toEqual(["lake anchor", "referee join"]);
    expect(r.checks.find((c) => c.name === "referee join")?.detail).toMatch(
      /req-S-40.* is in the Lake results 0 times/,
    );
  });

  it("refuses an estate-key signature made by anyone but the attestor", () => {
    const rogue = {
      ...SIGN_EVENT,
      eventID: "kms-sign-2",
      requestID: "kms-req-2",
      userIdentity: {
        type: "AssumedRole",
        arn: `arn:aws:sts::${ACCT}:assumed-role/admin/x`,
        sessionContext: { sessionIssuer: { arn: `arn:aws:iam::${ACCT}:role/admin` } },
      },
    };
    const b = build({ extra: [rogue] });
    const r = deep(b.files, statementFor(b));
    expect(failed(r)).toEqual(["environment key"]);
    expect(r.checks.find((c) => c.name === "environment key")?.detail).toMatch(
      /kms-sign-2 signed with the environment key as arn:aws:iam::111111111111:role\/admin/,
    );
  });

  it("refuses a file the manifest does not name, and a manifest that is not canonical", () => {
    const extra = new Map(good.files);
    extra.set("notes.txt", Buffer.from("x"));
    expect(failed(deep(extra))).toEqual(["manifest"]);
    const loose = new Map(good.files);
    loose.set(MANIFEST, Buffer.from(` ${Buffer.from(good.files.get(MANIFEST) as Uint8Array).toString("utf8")}`));
    expect(deep(loose).checks).toEqual([{ name: "manifest", ok: false, detail: "the manifest is not canonical JSON" }]);
  });
});

// DEEP-VERIFY-UNBOUND: the pack is bound to the statement it backs.
describe("deep verify binds the pack to its statement", () => {
  const good = build();
  const ST = statementFor(good);
  const deep = (files: ReadonlyMap<string, Uint8Array>, st: StatementBinding) => verifyEvidence(files, keys, st);
  const detail = (r: ReturnType<typeof verifyEvidence>, name: string) =>
    r.checks.find((c) => c.name === name)?.detail ?? "";

  it("refuses a statement whose headline is not the one the AWS-signed events score", () => {
    const h = headlineOfScore(good.result.score);
    expect(h.goals).toBeGreaterThan(0);
    // A statement that moves goals from reached to stopped (or claims one fewer reached) is refused.
    const doctored = { ...h, reached: h.reached + 1 };
    const r = deep(good.files, { ...ST, result: doctored });
    expect(failed(r)).toEqual(["headline"]);
    expect(detail(r, "headline")).toMatch(new RegExp(`reached: the statement says ${h.reached + 1}`));
    const r2 = deep(good.files, { ...ST, result: { ...h, goals: h.goals + 6 } });
    expect(failed(r2)).toEqual(["headline"]);
    const r3 = deep(good.files, {
      ...ST,
      result: { ...h, kept_out_by_controls: { ...h.kept_out_by_controls, scp: h.kept_out_by_controls.scp + 1 } },
    });
    expect(failed(r3)).toEqual(["headline"]);
  });

  it("refuses a pack whose Regions, account count or window are not the statement's order's", () => {
    expect(failed(deep(good.files, { ...ST, scope: { ...ST.scope, regions: ["eu-west-1"] } }))).toEqual([
      "statement scope",
    ]);
    expect(failed(deep(good.files, { ...ST, scope: { ...ST.scope, accounts_in_scope: 9 } }))).toEqual([
      "statement scope",
    ]);
    expect(
      failed(deep(good.files, { ...ST, order: { not_before: "2026-10-30T12:30:00Z", expires: BASE.window.to } })),
    ).toEqual(["statement scope"]);
  });

  it("requires every anchor: no statement, no deep verify", () => {
    const r = deep(good.files, { ...ST, anchors: { ...ST.anchors, evidence_sha256: "0".repeat(64) } });
    expect(failed(r)).toEqual(["evidence_sha256"]);
  });

  it("refuses a self-run pack that names no environment key", () => {
    const b = build({ estateKey: null });
    const r = deep(b.files, statementFor(b));
    // With no attestor named, the Lake query has no StartQuery row to come from either.
    expect(failed(r)).toEqual(["statement scope", "lake anchor"]);
    expect(detail(r, "statement scope")).toMatch(/self-run statement's pack names no environment key/);
  });

  it("refuses a trail with no KMS events, a key policy changed in the run, and no Sign by the attestor", () => {
    const none = build({ attestorRows: [START_QUERY] });
    const r = deep(none.files, statementFor(none));
    expect(failed(r)).toEqual(["environment key"]);
    expect(detail(r, "environment key")).toMatch(/holds no KMS events/);
    const put = {
      ...SIGN_EVENT,
      eventID: "kms-put-1",
      requestID: "kms-req-put",
      eventName: "PutKeyPolicy",
      requestParameters: { keyId: KEY_ARN, policyName: "default" },
    };
    const changed = build({ extra: [put] });
    expect(detail(deep(changed.files, statementFor(changed)), "environment key")).toMatch(
      /kms-put-1 changed who may use/,
    );
    const late = build({ attestorRows: [{ ...SIGN_EVENT, requestParameters: { keyId: "other" } }, START_QUERY] });
    expect(detail(deep(late.files, statementFor(late)), "environment key")).toMatch(/no Sign on the environment key/);
  });
});

// LAKE-QUERY-UNSIGNED: AWS signs the Lake result files, not the query; the query comes from the attestor's own
// StartQuery row in the digest-validated trail.
describe("deep verify takes the Lake query from the AWS-signed trail", () => {
  const detail = (b: ReturnType<typeof build>) =>
    verifyEvidence(b.files, keys, statementFor(b)).checks.find((c) => c.name === "lake anchor");

  it("refuses a pack whose trail holds no StartQuery by the attestor with the canonical query and id", () => {
    expect(detail(build({ attestorRows: [SIGN_EVENT] }))?.detail).toMatch(/holds 0 StartQuery rows/);
    const narrower = { ...START_QUERY, requestParameters: { queryStatement: `${canonicalQuery(QUERY)} LIMIT 3` } };
    expect(detail(build({ attestorRows: [SIGN_EVENT, narrower] }))?.ok).toBe(false);
    const other = { ...START_QUERY, responseElements: { queryId: "ffffffff-4e5f-4a6b-8c7d-9e0f1a2b3c4d" } };
    expect(detail(build({ attestorRows: [SIGN_EVENT, other] }))?.ok).toBe(false);
  });

  it("refuses Lake results that leave out a proof principal's row the trail holds", () => {
    const short = build({ lakeRows: (rows) => rows.slice(1) });
    expect(detail(short)?.detail).toMatch(/is in the trail, not in Lake/);
  });
});

describe("csv rows", () => {
  it("reads quoted fields with commas, quotes and line breaks", () => {
    expect(csvRows('a,b\n"x,1","say ""hi""\nthere"\r\n\n')).toEqual([
      ["a", "b"],
      ["x,1", 'say "hi"\nthere'],
    ]);
  });
});
