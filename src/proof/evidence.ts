import { createHash } from "node:crypto";
import { parseUnknown } from "../json/parse.js";
import type { JsonValue } from "../model/index.js";
import { canonicalJson } from "../normalise/canonical.js";
import { statementAttacker } from "./attacker.js";
import {
  checkDigests,
  checkSignFileSignature,
  type DeliveredDigest,
  digestEntry,
  digestsSha256,
  inflate,
  type KeySource,
  recordsOf,
} from "./digest.js";
import { type AuditEvent, parseAudit } from "./join.js";
import { canonicalQuery, checkCanonicalQuery, checkResultFiles, type QueryScope } from "./lake.js";
import { isProofPrincipal, principalMatch } from "./principal-match.js";
import { type RefereeResult, referee } from "./referee.js";
import { median, type ScoreResult } from "./score.js";
import type { Attacker } from "./statement.js";
import type { Pack, ProofRecord } from "./types.js";

// The sealed evidence pack and its deep verify (`proof verify --evidence <pack>`). The pack is a set of files named by
// a canonical manifest that hashes each one; its own hash is the statement's `anchors.evidence_sha256`. Deep verify
// trusts none of it: it checks the CloudTrail log files against AWS's signed digests, the Lake anchor against AWS's
// signed sign file and the canonical query, the estate key's use, and then re-runs the referee and the scorer over the
// AWS-signed events alone and compares the result with `scorer_sha256`.

export const EVIDENCE_SCHEMA = "wd.proof.evidence/1";
export const MANIFEST = "manifest.json";

export interface LakeEntry {
  readonly account: string;
  readonly query: QueryScope;
  /** The query id StartQuery returned; the trail's own StartQuery row by the attestor must name it. */
  readonly query_id: string;
  /** The query string DescribeQuery reported AWS ran. */
  readonly query_string: string;
  readonly sign: string;
  readonly results: readonly string[];
}

export interface EvidenceManifest {
  readonly schema: typeof EVIDENCE_SCHEMA;
  readonly run: string;
  readonly scope: {
    readonly accounts: readonly string[];
    readonly regions: readonly string[];
    readonly partition: string;
  };
  readonly window: { readonly from: string; readonly to: string };
  readonly pack: string;
  readonly record: string;
  readonly audit: readonly string[];
  readonly trail: {
    readonly digests: readonly { path: string; signature: string }[];
    readonly logs: readonly string[];
  };
  readonly lake: readonly LakeEntry[];
  readonly estate_key: { readonly key_arn: string; readonly attestor_role_arn: string } | null;
  readonly files: Readonly<Record<string, string>>;
  readonly scorer_sha256: string;
  readonly cloudtrail_digests_sha256: string;
}

export interface Anchors {
  readonly scorer_sha256: string;
  readonly evidence_sha256: string;
  readonly cloudtrail_digests_sha256: string;
}

const POLICY_TYPES = ["identity", "rcp", "resource", "scp"] as const;

/** The statement's result fields the scorer's output decides, field for field (the emitter's mapping). */
export interface ScoredHeadline {
  readonly goals: number;
  readonly reached: number;
  readonly kept_out_by_controls: Readonly<Record<(typeof POLICY_TYPES)[number], number>>;
  readonly seen_and_stopped: number;
  readonly seen_not_stopped: number;
  readonly median_to_see_s: number | null;
  readonly worst_to_see_s: number | null;
  readonly median_seen_to_signed_s: number | null;
  readonly median_signature_to_stop_s: number | null;
  readonly median_attack_start_to_stopped_s: number | null;
  readonly reachable_not_exercised: number;
}

/**
 * The emitter's mapping from the scorer's output to the statement's result: what a statement must say for the run the
 * AWS-signed events score. Live goals of chains that ran; reached, kept out (by the policy type credited), seen and
 * stopped, seen and not stopped; the time figures as medians over the chains that measured them.
 */
export function headlineOfScore(score: ScoreResult): ScoredHeadline {
  const run = score.scenarios.filter((x) => x.status === "run");
  const live = run.filter((x) => x.goal_mode === "live");
  const kept = { identity: 0, rcp: 0, resource: 0, scp: 0 };
  for (const x of live)
    if (x.goal === "kept_out") for (const c of x.kept_out_by) if (c in kept) kept[c as keyof typeof kept] += 1;
  const nums = (f: (x: (typeof run)[number]) => number | null): number[] =>
    run.map(f).filter((v): v is number => v !== null);
  const see = nums((x) => x.time_to_detect_s);
  return {
    goals: live.length,
    reached: live.filter((x) => x.goal === "reached").length,
    kept_out_by_controls: kept,
    seen_and_stopped: live.filter((x) => x.goal === "stopped").length,
    seen_not_stopped: live.filter((x) => x.seen_before_goal && x.goal !== "stopped").length,
    median_to_see_s: median(see),
    worst_to_see_s: see.length === 0 ? null : Math.max(...see),
    median_seen_to_signed_s: median(
      nums((x) => (x.time_to_plan_s === null || x.keeper_wait_s === null ? null : x.time_to_plan_s + x.keeper_wait_s)),
    ),
    median_signature_to_stop_s: median(nums((x) => x.time_to_contain_s)),
    median_attack_start_to_stopped_s: median(nums((x) => x.attack_start_to_stopped_s)),
    reachable_not_exercised: score.summary.reachable_not_exercised,
  };
}

/** What deep verify reads of the verified statement: the pack must be this statement's, field for field. */
export interface StatementBinding {
  readonly assurance: string;
  readonly scope: { readonly accounts_in_scope: number; readonly regions: readonly string[] };
  readonly order: { readonly not_before: string; readonly expires: string };
  readonly validity: { readonly issued: string };
  readonly result: ScoredHeadline;
  readonly anchors: Anchors;
  /** The catalogue's not-tested lines, in which the attacker block counts the chains its model declined. */
  readonly catalogue: { readonly not_tested: readonly string[] };
  readonly attacker?: Attacker;
}

const sha256Hex = (b: Uint8Array | string): string => createHash("sha256").update(b).digest("hex");
const utf8 = (b: Uint8Array): string => Buffer.from(b).toString("utf8");
const TRAIL = "trail/";

export interface PackInput {
  readonly pack: Pack;
  readonly record: ProofRecord;
  readonly scope: EvidenceManifest["scope"];
  /** As delivered: each digest file with its S3 signature metadata, each log file under its `bucket/key`. */
  readonly digests: readonly DeliveredDigest[];
  readonly logs: ReadonlyMap<string, Uint8Array>;
  readonly audit?: ReadonlyMap<string, string>;
  readonly lake?: readonly (Omit<LakeEntry, "sign" | "results"> & {
    sign: Uint8Array;
    results: ReadonlyMap<string, Uint8Array>;
  })[];
  readonly estateKey?: EvidenceManifest["estate_key"];
}

/** Every AWS-signed record the pack's log files carry, in file order. */
function eventsOf(logs: ReadonlyMap<string, Uint8Array>): unknown[] {
  return [...logs.keys()].sort().flatMap((k) => recordsOf(inflate(logs.get(k) as Uint8Array)));
}

const auditOf = (texts: Iterable<string>): AuditEvent[] => [...texts].flatMap(parseAudit);

/** Builds the pack the attestor seals, scoring through the same referee the deep verify re-runs. */
export function buildEvidencePack(input: PackInput): {
  files: Map<string, Uint8Array>;
  anchors: Anchors;
  result: RefereeResult;
} {
  const files = new Map<string, Uint8Array>();
  const put = (p: string, b: Uint8Array | string): string => {
    files.set(p, typeof b === "string" ? Buffer.from(b, "utf8") : b);
    return p;
  };
  const scope = { run: input.record.run, accounts: input.scope.accounts, partition: input.scope.partition };
  const audit = [...(input.audit ?? new Map<string, string>())].sort((a, b) => (a[0] < b[0] ? -1 : 1));
  const result = referee(input.pack, input.record, eventsOf(input.logs), auditOf(audit.map((a) => a[1])), scope);
  const entries = input.digests.map(digestEntry);
  const digests = input.digests.map((d, i) => ({
    path: put(`${TRAIL}${(entries[i] as { object: string }).object}`, d.bytes),
    signature: d.signature,
  }));
  const logs = [...input.logs.keys()].sort().map((k) => put(`${TRAIL}${k}`, input.logs.get(k) as Uint8Array));
  const lake = (input.lake ?? []).map(
    (l): LakeEntry => ({
      account: l.account,
      query: l.query,
      query_id: l.query_id,
      query_string: l.query_string,
      sign: put(`lake/${l.account}/result_sign.json`, l.sign),
      results: [...l.results.keys()].sort().map((n) => put(`lake/${l.account}/${n}`, l.results.get(n) as Uint8Array)),
    }),
  );
  const manifest: Omit<EvidenceManifest, "files"> = {
    schema: EVIDENCE_SCHEMA,
    run: input.record.run,
    scope: input.scope,
    window: input.record.window,
    pack: put("pack.json", canonicalJson(input.pack as unknown as JsonValue)),
    record: put("record.json", canonicalJson(input.record as unknown as JsonValue)),
    audit: audit.map(([n, t]) => put(`audit/${n}`, t)),
    trail: { digests, logs },
    lake,
    estate_key: input.estateKey ?? null,
    scorer_sha256: result.scorer_sha256,
    cloudtrail_digests_sha256: digestsSha256(entries),
  };
  const sums: Record<string, string> = {};
  for (const [p, b] of [...files].sort((a, b) => (a[0] < b[0] ? -1 : 1))) sums[p] = sha256Hex(b);
  const full: EvidenceManifest = { ...manifest, files: sums };
  const text = canonicalJson(full as unknown as JsonValue);
  files.set(MANIFEST, Buffer.from(text, "utf8"));
  return {
    files,
    anchors: {
      scorer_sha256: result.scorer_sha256,
      evidence_sha256: sha256Hex(text),
      cloudtrail_digests_sha256: full.cloudtrail_digests_sha256,
    },
    result,
  };
}

// ---- deep verify ----

export interface DeepCheck {
  readonly name: string;
  readonly ok: boolean;
  readonly detail: string;
}
export interface DeepResult {
  readonly ok: boolean;
  readonly checks: DeepCheck[];
  readonly anchors: Anchors | null;
  readonly result: RefereeResult | null;
}

/** RFC 4180 rows of a CSV text, the header first. */
export function csvRows(text: string): string[][] {
  const rows: string[][] = [];
  let row: string[] = [];
  let field = "";
  let quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i] as string;
    if (quoted) {
      if (ch !== '"') field += ch;
      else if (text[i + 1] === '"') {
        field += '"';
        i++;
      } else quoted = false;
    } else if (ch === '"') quoted = true;
    else if (ch === ",") {
      row.push(field);
      field = "";
    } else if (ch === "\n" || ch === "\r") {
      if (ch === "\r" && text[i + 1] === "\n") i++;
      rows.push([...row, field]);
      row = [];
      field = "";
    } else field += ch;
  }
  if (field !== "" || row.length > 0) rows.push([...row, field]);
  return rows.filter((r) => r.some((c) => c !== ""));
}

/** The requestID of every row of a Lake result file, refused when a row's account is not the store's. */
function lakeRequests(csv: Uint8Array, account: string): string[] {
  const [head, ...body] = csvRows(utf8(inflate(csv)));
  const req = head?.indexOf("requestID") ?? -1;
  const acct = head?.indexOf("recipientAccountId") ?? -1;
  if (req < 0 || acct < 0) throw new Error("a result file has no requestID or recipientAccountId column");
  return body.map((r) => {
    if (r[acct] !== account) throw new Error(`a result row is in account ${r[acct]}, not ${account}`);
    return r[req] ?? "";
  });
}

type Obj = Readonly<Record<string, unknown>>;
const obj = (v: unknown): Obj => (typeof v === "object" && v !== null && !Array.isArray(v) ? (v as Obj) : {});

const issuerOf = (r: Obj): unknown => obj(obj(obj(r.userIdentity).sessionContext).sessionIssuer).arn;
const KEY_POLICY_CHANGES = new Set(["PutKeyPolicy", "CreateGrant", "ReplicateKey", "ImportKeyMaterial"]);

/**
 * The estate key's use, from the AWS-signed events alone: at least one Sign on it by the attestor's role between the
 * run's start and the statement's issue, no Sign by anyone else, and no change to who may use it (a key policy or a
 * grant) in the trail. A trail with no KMS management events at all (a trail that leaves KMS out) proves nothing,
 * so it fails rather than passing for want of rows.
 */
function estateKeyProblems(
  events: readonly unknown[],
  k: NonNullable<EvidenceManifest["estate_key"]>,
  from: string,
  issued: string,
): string[] {
  const out: string[] = [];
  const named = (r: Obj): boolean =>
    [
      obj(r.requestParameters).keyId,
      ...(Array.isArray(r.resources) ? r.resources : []).map((x) => obj(x).ARN),
    ].includes(k.key_arn);
  const kms = events.map(obj).filter((r) => r.eventSource === "kms.amazonaws.com");
  if (kms.length === 0) out.push("the validated trail holds no KMS events: the key's use cannot be shown");
  let byAttestor = 0;
  for (const r of kms) {
    if (!named(r)) continue;
    if (KEY_POLICY_CHANGES.has(String(r.eventName)))
      out.push(`event ${String(r.eventID)} changed who may use the environment key (${String(r.eventName)})`);
    if (r.eventName !== "Sign") continue;
    const issuer = issuerOf(r);
    if (issuer !== k.attestor_role_arn) {
      out.push(
        `event ${String(r.eventID)} signed with the environment key as ${String(issuer ?? obj(r.userIdentity).arn)}`,
      );
      continue;
    }
    const t = Date.parse(String(r.eventTime));
    if (t >= Date.parse(from) && t <= Date.parse(issued)) byAttestor += 1;
  }
  if (byAttestor === 0)
    out.push("no Sign on the environment key by the attestor between the run's start and the issue");
  return out;
}

/**
 * `proof verify --evidence <pack>`: every check runs and is reported; `ok` only when all pass, every anchor of the
 * verified statement equals the one recomputed here, and the pack is that statement's: its scope, window and the
 * headline the AWS-signed events score.
 */
export function verifyEvidence(
  files: ReadonlyMap<string, Uint8Array>,
  keys: KeySource,
  st: StatementBinding,
): DeepResult {
  const expect: Anchors = st.anchors;
  const checks: DeepCheck[] = [];
  const add = (name: string, problems: readonly string[], fine: string): void => {
    checks.push({ name, ok: problems.length === 0, detail: problems.length === 0 ? fine : problems.join("; ") });
  };
  const done = (anchors: Anchors | null, result: RefereeResult | null): DeepResult => ({
    ok: checks.every((c) => c.ok),
    checks,
    anchors,
    result,
  });

  const mbytes = files.get(MANIFEST);
  let m: EvidenceManifest;
  try {
    if (mbytes === undefined) throw new Error("the pack has no manifest.json");
    const text = utf8(mbytes);
    m = parseUnknown(text) as EvidenceManifest;
    if (m.schema !== EVIDENCE_SCHEMA) throw new Error(`the manifest is not ${EVIDENCE_SCHEMA}`);
    if (canonicalJson(m as unknown as JsonValue) !== text) throw new Error("the manifest is not canonical JSON");
  } catch (e) {
    add("manifest", [(e as Error).message], "");
    return done(null, null);
  }
  const bad: string[] = [];
  for (const [p, h] of Object.entries(m.files)) {
    const b = files.get(p);
    if (b === undefined) bad.push(`${p} is missing`);
    else if (sha256Hex(b) !== h) bad.push(`${p} does not match the manifest`);
  }
  for (const p of files.keys()) if (p !== MANIFEST && m.files[p] === undefined) bad.push(`${p} is not in the manifest`);
  add("manifest", bad, `${Object.keys(m.files).length} files match their hashes`);
  if (bad.length > 0) return done(null, null);
  const evidenceSha = sha256Hex(mbytes as Uint8Array);
  const anchorsBad = (name: keyof Anchors, got: string): string[] =>
    expect[name] === got ? [] : [`${name} ${got} is not the statement's ${expect[name]}`];
  add("evidence_sha256", anchorsBad("evidence_sha256", evidenceSha), evidenceSha);
  const sorted = (xs: readonly string[]): string => [...xs].sort().join(",");
  const scopeBad: string[] = [];
  if (sorted(m.scope.regions) !== sorted(st.scope.regions))
    scopeBad.push(`the pack's Regions ${sorted(m.scope.regions)} are not the statement's ${sorted(st.scope.regions)}`);
  if (m.scope.accounts.length !== st.scope.accounts_in_scope)
    scopeBad.push(`the pack covers ${m.scope.accounts.length} accounts, the statement ${st.scope.accounts_in_scope}`);
  if (
    !(
      Date.parse(m.window.from) >= Date.parse(st.order.not_before) &&
      Date.parse(m.window.to) <= Date.parse(st.order.expires)
    )
  )
    scopeBad.push(`the run's window ${m.window.from} to ${m.window.to} is not inside the signed order's`);
  if (st.assurance !== "sample" && m.estate_key === null)
    scopeBad.push(`a ${st.assurance} statement's pack names no environment key`);
  add("statement scope", scopeBad, "the pack is the statement's scope, window and key");

  const logs = new Map<string, Uint8Array>();
  for (const p of m.trail.logs) logs.set(p.slice(TRAIL.length), files.get(p) as Uint8Array);
  const delivered = m.trail.digests.map((d) => ({ bytes: files.get(d.path) as Uint8Array, signature: d.signature }));
  const placed = delivered.flatMap((d, i) => {
    const path = (m.trail.digests[i] as { path: string }).path;
    try {
      return path === `${TRAIL}${digestEntry(d).object}` ? [] : [`${path} is not stored under its own S3 path`];
    } catch (e) {
      return [`${path}: ${(e as Error).message}`];
    }
  });
  const dg = checkDigests(delivered, logs, keys, { ...m.window, accounts: m.scope.accounts, regions: m.scope.regions });
  add(
    "cloudtrail digests",
    [...placed, ...dg.problems],
    `${delivered.length} digests and ${logs.size} log files verify`,
  );
  add(
    "cloudtrail_digests_sha256",
    [
      ...(dg.digestsSha256 === m.cloudtrail_digests_sha256 ? [] : ["the digests do not hash to the manifest's value"]),
      ...anchorsBad("cloudtrail_digests_sha256", dg.digestsSha256),
    ],
    dg.digestsSha256,
  );
  const events = [...dg.logs.keys()].sort().flatMap((k) => recordsOf(dg.logs.get(k) as Uint8Array));

  const lakeReq = new Map<string, string[]>();
  const lakeBad: string[] = [];
  const attestor = m.estate_key?.attestor_role_arn ?? null;
  const pm = principalMatch(m.run, m.scope.partition);
  for (const l of m.lake) {
    const where = `Lake ${l.account}`;
    // AWS signs the result files, not the query: the query text and id come from the attestor's own StartQuery row in
    // the digest-validated trail, so an altered harness cannot run a narrower query and name the canonical one.
    let canon = "";
    try {
      canon = canonicalQuery(l.query);
    } catch (e) {
      lakeBad.push(`${where}: ${(e as Error).message}`);
    }
    const started = events
      .map(obj)
      .filter(
        (r) =>
          r.eventSource === "cloudtrail.amazonaws.com" &&
          r.eventName === "StartQuery" &&
          r.recipientAccountId === l.account &&
          (r.errorCode === undefined || r.errorCode === null) &&
          attestor !== null &&
          issuerOf(r) === attestor &&
          obj(r.requestParameters).queryStatement === canon &&
          obj(r.responseElements).queryId === l.query_id,
      );
    if (started.length !== 1)
      lakeBad.push(
        `${where}: the validated trail holds ${started.length} StartQuery rows by the attestor with the canonical query and id ${l.query_id}`,
      );
    if (!m.scope.accounts.includes(l.account)) lakeBad.push(`${where} is not an account in scope`);
    if (l.query.run !== m.run) lakeBad.push(`${where} queried run ${l.query.run}`);
    if (Date.parse(l.query.start) !== Date.parse(m.window.from) || Date.parse(l.query.end) !== Date.parse(m.window.to))
      lakeBad.push(`${where} queried another window than the run's`);
    try {
      const q = checkCanonicalQuery(l.query_string, l.query);
      if (!q.ok) lakeBad.push(`${where}: ${q.reason}`);
    } catch (e) {
      lakeBad.push(`${where}: ${(e as Error).message}`);
    }
    const sign = files.get(l.sign) as Uint8Array;
    const sig = checkSignFileSignature(sign, keys);
    if (sig !== null) lakeBad.push(`${where}: ${sig}`);
    const results = new Map(l.results.map((p) => [p.slice(p.lastIndexOf("/") + 1), files.get(p) as Uint8Array]));
    const rf = checkResultFiles(sign, results);
    if (!rf.ok) lakeBad.push(`${where}: ${rf.reason}`);
    try {
      const lr = [...results.values()].flatMap((b) => lakeRequests(b, l.account));
      lakeReq.set(l.account, lr);
      // Both ways: every proof principal's row the trail holds in this account is in the Lake results, and back.
      const trailReq = events
        .map(obj)
        .filter(
          (r) =>
            r.recipientAccountId === l.account &&
            isProofPrincipal(r, pm) &&
            (attestor === null || issuerOf(r) !== attestor) &&
            typeof r.requestID === "string",
        )
        .map((r) => r.requestID as string);
      const inLake = new Set(lr);
      const inTrail = new Set(trailReq);
      for (const q of inTrail) if (!inLake.has(q)) lakeBad.push(`${where}: request ${q} is in the trail, not in Lake`);
      for (const q of inLake) if (!inTrail.has(q)) lakeBad.push(`${where}: request ${q} is in Lake, not in the trail`);
    } catch (e) {
      lakeBad.push(`${where}: ${(e as Error).message}`);
    }
  }
  add(
    "lake anchor",
    lakeBad,
    m.lake.length === 0 ? "no Lake store: the trail is the anchor" : `${m.lake.length} stores verify`,
  );

  if (m.estate_key !== null)
    add(
      "environment key",
      estateKeyProblems(events, m.estate_key, m.window.from, st.validity.issued),
      "signed by the attestor alone, its policy unchanged",
    );

  let result: RefereeResult;
  try {
    const pack = parseUnknown(utf8(files.get(m.pack) as Uint8Array)) as Pack;
    const record = parseUnknown(utf8(files.get(m.record) as Uint8Array)) as ProofRecord;
    if (record.run !== m.run) throw new Error(`the record is run ${record.run}, the manifest run ${m.run}`);
    const audit = auditOf(m.audit.map((p) => utf8(files.get(p) as Uint8Array)));
    result = referee(pack, record, events, audit, {
      run: m.run,
      accounts: m.scope.accounts,
      partition: m.scope.partition,
    });
  } catch (e) {
    add("scorer", [(e as Error).message], "");
    return done(null, null);
  }
  const oneToOne: string[] = [];
  for (const c of result.join.calls) {
    const list = lakeReq.get(c.account);
    if (list === undefined || c.event_tid === null || c.request_id === null) continue;
    const n = list.filter((r) => r === c.request_id).length;
    if (n !== 1) oneToOne.push(`request ${c.request_id} is in the Lake results ${n} times`);
  }
  add("referee join", [...result.join.problems, ...oneToOne], `${result.join.joined} calls joined to AWS-signed rows`);
  add(
    "scorer",
    [
      ...(result.scorer_sha256 === m.scorer_sha256
        ? []
        : [`re-scored ${result.scorer_sha256}, the pack says ${m.scorer_sha256}`]),
      ...anchorsBad("scorer_sha256", result.scorer_sha256),
    ],
    result.scorer_sha256,
  );
  const h = headlineOfScore(result.score);
  const headBad: string[] = [];
  for (const k of Object.keys(h) as (keyof ScoredHeadline)[]) {
    const want = k === "kept_out_by_controls" ? canonicalJson(h[k] as unknown as JsonValue) : h[k];
    const got = k === "kept_out_by_controls" ? canonicalJson(st.result[k] as unknown as JsonValue) : st.result[k];
    if (want !== got)
      headBad.push(`${k}: the statement says ${String(got)}, the AWS-signed events score ${String(want)}`);
  }
  add("headline", headBad, "the statement's result is the one the AWS-signed events score");
  const modelBad: string[] = [];
  const ran = result.record.attacker ?? null;
  if (ran === null && st.attacker !== undefined)
    modelBad.push("the statement names an attacker model the record does not");
  else if (ran !== null) {
    if (st.attacker === undefined)
      modelBad.push("the record's free chains were driven by a model the statement leaves out");
    else {
      const want = statementAttacker(ran, st.catalogue.not_tested);
      if (canonicalJson(want as unknown as JsonValue) !== canonicalJson(st.attacker as unknown as JsonValue))
        modelBad.push("the statement's attacker block is not the record's");
    }
  }
  add("attacker", modelBad, "the statement names the model and every chain it declined, as the record has them");
  return done(
    { scorer_sha256: result.scorer_sha256, evidence_sha256: evidenceSha, cloudtrail_digests_sha256: dg.digestsSha256 },
    result,
  );
}
