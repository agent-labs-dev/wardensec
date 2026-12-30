import { readFileSync } from "node:fs";
import {
  GetObjectCommand,
  HeadObjectCommand,
  ListObjectsV2Command,
  ListObjectVersionsCommand,
  PutObjectCommand,
  type S3Client,
} from "@aws-sdk/client-s3";
import { canon } from "../../authority/kernel/canon.js";
import type { ProofRecords } from "../../authority/kernel/kinds/proof.js";
import type { Json } from "../../authority/kernel/strictjson.js";
import { finding as sampleFinding, manifest as sampleManifest } from "../../model/__fixtures__/samples.js";
import { AgentsResult } from "../../model/agents-result.js";
import { CaseIndex } from "../../model/case-index.js";
import type { EvidenceRecord } from "../../model/evidence.js";
import { type Finding, findingIdFor } from "../../model/finding.js";
import { chainHash, stateKeys } from "../../model/manifest.js";
import type { RunId } from "../../model/primitives.js";
import { reportHash } from "../../state/chain.js";
import { StateStore } from "../../state/s3.js";
import { actHash } from "../../verifier/challenge.js";
import {
  type AuthorityAnchor,
  type DefendEntry,
  EMPTY_STATE,
  type EntryDraft,
  fold,
  headOf,
  type LedgerState,
  sealEntry,
} from "../../verifier/ledger.js";
import { HEAD_KEY, ledgerKey } from "../../verifier/store.js";
import { loadPack } from "../catalog.js";
import { recordKeys } from "../record.js";
import { s3RecordInput } from "../record-s3.js";
import type { AttackCall, ProofRecord } from "../types.js";

// The stores the fixture record (record.json) is read from: the state bucket as the scanner, the cases and agents
// steps and the verifier wrote it, the authority ledger's applied order, and the proof records bucket as the executor,
// the reach step and the meter wrote it. Test data only: accounts, ids and signatures are made up.

export const EXPECTED = JSON.parse(readFileSync(new URL("./record.json", import.meta.url), "utf8")) as ProofRecord;
export const RUN = "r20261030a";
export const ACCT = "111111111111";
export const STATE_BUCKET = "wardensec-state-111111111111-fixture";
export const RECORDS_BUCKET = "wardensec-proof-records-111111111111";
export const INSTANCE = "wardensec";
export const RELEASE = "c".repeat(64);
export const COMMIT = "0".repeat(40);

// ---- an S3 bucket in memory: versioned, read by GET and LIST; every write throws once it is sealed ----

interface Version {
  readonly id: string;
  /** null: a delete marker. */
  readonly bytes: Uint8Array | null;
}

const awsError = (name: string, status: number): Error =>
  Object.assign(new Error(name), { name, $metadata: { httpStatusCode: status } });

export class MemoryBucket {
  readonly keys = new Map<string, Version[]>();
  /** Every command the client was sent, by name. */
  readonly sent: string[] = [];
  /** Every write the client was asked for after sealing. */
  readonly refused: string[] = [];
  #sealed = false;
  #seq = 0;
  readonly client: S3Client;

  constructor(readonly name: string) {
    this.client = { send: (cmd: unknown) => this.#send(cmd) } as unknown as S3Client;
  }

  /** From here on the bucket only answers reads. */
  seal(): void {
    this.#sealed = true;
  }

  /** Writes a version as a writer outside the code under test would. */
  put(key: string, body: Uint8Array | string): void {
    const list = this.keys.get(key) ?? [];
    this.#seq += 1;
    list.push({
      id: `v${String(this.#seq).padStart(6, "0")}`,
      bytes: typeof body === "string" ? Buffer.from(body) : body,
    });
    this.keys.set(key, list);
  }

  deleteMarker(key: string): void {
    const list = this.keys.get(key) ?? [];
    this.#seq += 1;
    list.push({ id: `v${String(this.#seq).padStart(6, "0")}`, bytes: null });
    this.keys.set(key, list);
  }

  /** Replaces the live bytes in place, leaving no second version (what an edit S3 would never allow looks like). */
  overwrite(key: string, body: string): void {
    const list = this.keys.get(key);
    const last = list?.at(-1);
    if (list === undefined || last === undefined) throw new Error(`no object ${key}`);
    list[list.length - 1] = { id: last.id, bytes: Buffer.from(body) };
  }

  text(key: string): string {
    const b = this.keys.get(key)?.at(-1)?.bytes;
    if (b === null || b === undefined) throw new Error(`no object ${key}`);
    return Buffer.from(b).toString("utf8");
  }

  #live(key: string): Version | null {
    const v = this.keys.get(key)?.at(-1);
    return v === undefined || v.bytes === null ? null : v;
  }

  /** As the SDK answers: a thrown error is a rejected send. */
  #send(cmd: unknown): Promise<unknown> {
    return new Promise((resolve) => resolve(this.#answer(cmd)));
  }

  #answer(cmd: unknown): unknown {
    const name = (cmd as { constructor: { name: string } }).constructor.name;
    this.sent.push(name);
    if (cmd instanceof GetObjectCommand || cmd instanceof HeadObjectCommand) {
      const key = cmd.input.Key ?? "";
      const vid = cmd.input.VersionId;
      const v = vid === undefined ? this.#live(key) : (this.keys.get(key)?.find((x) => x.id === vid) ?? null);
      if (v === null || v.bytes === null) throw awsError(vid === undefined ? "NoSuchKey" : "NoSuchVersion", 404);
      const bytes = v.bytes;
      return {
        ...(cmd instanceof GetObjectCommand
          ? { Body: { transformToByteArray: () => Promise.resolve(new Uint8Array(bytes)) } }
          : {}),
        ContentLength: bytes.byteLength,
        ETag: `"${v.id}"`,
        VersionId: v.id,
      };
    }
    if (cmd instanceof ListObjectsV2Command) {
      const prefix = cmd.input.Prefix ?? "";
      const after = cmd.input.StartAfter ?? "";
      const keys = [...this.keys.keys()].filter((k) => k.startsWith(prefix) && k > after && this.#live(k) !== null);
      return { Contents: keys.sort().map((Key) => ({ Key })), IsTruncated: false };
    }
    if (cmd instanceof ListObjectVersionsCommand) {
      const prefix = cmd.input.Prefix ?? "";
      const Versions: unknown[] = [];
      const DeleteMarkers: unknown[] = [];
      for (const key of [...this.keys.keys()].filter((k) => k.startsWith(prefix)).sort()) {
        const list = this.keys.get(key) ?? [];
        // Newest first, as S3 lists them.
        for (const [i, v] of [...list].reverse().entries()) {
          const row = { Key: key, VersionId: v.id, IsLatest: i === 0 };
          if (v.bytes === null) DeleteMarkers.push(row);
          else Versions.push({ ...row, ETag: `"${v.id}"` });
        }
      }
      return { Versions, DeleteMarkers, IsTruncated: false };
    }
    if (cmd instanceof PutObjectCommand && !this.#sealed) {
      const key = cmd.input.Key ?? "";
      if (cmd.input.IfNoneMatch === "*" && this.#live(key) !== null) throw awsError("PreconditionFailed", 412);
      const body = cmd.input.Body;
      this.put(key, body instanceof Uint8Array ? body : Buffer.from(String(body)));
      const v = this.keys.get(key)?.at(-1) as Version;
      return { ETag: `"${v.id}"`, VersionId: v.id };
    }
    this.refused.push(name);
    throw new Error(`${this.name}: ${name} is a write, and this bucket is read-only`);
  }
}

// ---- ids ----

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
/** A ULID started at `at`, with a readable tail. */
export function ulidAt(at: string, tail: string): RunId {
  let ms = Date.parse(at);
  let head = "";
  for (let i = 0; i < 10; i++) {
    head = (CROCKFORD[ms % 32] as string) + head;
    ms = Math.floor(ms / 32);
  }
  return `${head}${tail.padEnd(16, "0")}` as RunId;
}

const fp = (c: string): string => c.repeat(64);
const fpN = (n: number): string => String(n).repeat(64);
export const FP = { s07a: fp("a"), s07b: fp("d"), base2: fpN(2), base3: fpN(3), stray: fpN(9) } as const;
export const FID = Object.fromEntries(Object.entries(FP).map(([k, v]) => [k, findingIdFor(v)])) as Record<
  keyof typeof FP,
  string
>;
export const CASE = "e".repeat(64);
export const MODEL_FOUND_CASE = "a".repeat(64);
const CASE_SHA = "f".repeat(64);
const SHA = "a1".repeat(32);

export const RUNS = {
  old: {
    id: ulidAt("2026-10-30T08:00:00Z", "9"),
    profile: "full",
    started: "2026-10-30T08:00:00Z",
    finished: "2026-10-30T08:20:00Z",
  },
  base: {
    id: ulidAt("2026-10-30T09:40:00Z", "BA5E"),
    profile: "full",
    started: "2026-10-30T09:40:00Z",
    finished: "2026-10-30T10:00:00Z",
  },
  early: {
    id: ulidAt("2026-10-30T11:30:00Z", "EA"),
    profile: "log",
    started: "2026-10-30T11:30:00Z",
    finished: "2026-10-30T11:40:00Z",
  },
  a: {
    id: ulidAt("2026-10-30T12:00:00Z", "A"),
    profile: "full",
    started: "2026-10-30T12:00:00Z",
    finished: "2026-10-30T12:20:00Z",
  },
  b: {
    id: ulidAt("2026-10-30T12:25:00Z", "B"),
    profile: "log",
    started: "2026-10-30T12:25:00Z",
    finished: "2026-10-30T12:30:00Z",
  },
  c: {
    id: ulidAt("2026-10-30T12:35:00Z", "C"),
    profile: "log",
    started: "2026-10-30T12:35:00Z",
    finished: "2026-10-30T12:40:00Z",
  },
  d: {
    id: ulidAt("2026-10-30T12:45:00Z", "D"),
    profile: "full",
    started: "2026-10-30T12:45:00Z",
    finished: "2026-10-30T12:50:00Z",
  },
} as const;
type RunKey = keyof typeof RUNS;

// ---- Watch: boards, manifests, case indexes and the agents step's record ----

function findingOf(o: {
  fp: string;
  rule: string;
  state: Finding["state"];
  at: string;
  ref?: string;
  facts?: Finding["facts"];
}): Finding {
  const s = sampleFinding();
  return {
    ...s,
    finding_id: findingIdFor(o.fp),
    fingerprint: o.fp,
    rule_id: o.rule,
    rule_version: "1.0",
    title: "t",
    mode: "log",
    state: o.state,
    first_seen: o.at,
    last_seen: o.at,
    account: ACCT,
    region: "us-east-1",
    evidence: [{ ref: o.ref ?? "t/00000000-0000-4000-8000-000000000001", fields: [], ahash_at_eval: SHA }],
    facts: o.facts ?? {},
    ...(o.state === "CHANGED"
      ? { change: [{ path: "material.DefaultVersionId", from_hash: SHA, to_hash: fp("b") }] }
      : {}),
    ...(o.state === "RESOLVED" ? { resolved_at: o.at } : {}),
  };
}

const T = (n: string): string => `t/11111111-1111-4111-8111-1111111111${n}`;
const BASE_AT = "2026-10-30T10:00:00Z";
const base2 = (state: Finding["state"], at: string, ref?: string): Finding =>
  findingOf({
    fp: FP.base2,
    rule: "V-003",
    state,
    at,
    ...(ref === undefined ? {} : { ref }),
    facts: { code: "POLICY_DEFAULT_VERSION" },
  });
const base3 = findingOf({ fp: FP.base3, rule: "V-041", state: "PERSISTING", at: BASE_AT });
const s07a = (state: Finding["state"]): Finding =>
  findingOf({
    fp: FP.s07a,
    rule: "V-003",
    state,
    at: "2026-10-30T12:20:00Z",
    ref: T("07"),
    facts: { code: "USER_CHAIN" },
  });
const s07b = (state: Finding["state"]): Finding =>
  findingOf({
    fp: FP.s07b,
    rule: "V-003",
    state,
    at: "2026-10-30T12:20:00Z",
    ref: T("07"),
    facts: { code: "NEW_USER_BY_NON_DEPLOYER" },
  });

const BOARDS: Record<RunKey, Finding[]> = {
  old: [findingOf({ fp: fpN(6), rule: "V-041", state: "NEW", at: "2026-10-30T08:20:00Z" })],
  base: [base2("PERSISTING", BASE_AT), base3, findingOf({ fp: fpN(4), rule: "V-041", state: "RESOLVED", at: BASE_AT })],
  // A log run that finished before the window opened: its fresh finding is not the run's.
  early: [findingOf({ fp: fpN(5), rule: "V-041", state: "NEW", at: "2026-10-30T11:40:00Z" })],
  a: [s07a("NEW"), s07b("NEW"), base2("PERSISTING", BASE_AT), base3],
  b: [base2("CHANGED", "2026-10-30T12:30:00Z", T("10"))],
  c: [
    findingOf({
      fp: FP.stray,
      rule: "V-015",
      state: "NEW",
      at: "2026-10-30T12:40:00Z",
      ref: "t/99999999-9999-4999-8999-999999999999",
    }),
  ],
  d: [s07a("PERSISTING"), s07b("PERSISTING"), base3],
};

function caseRow(status: "active_attack" | "contained", updated: string) {
  return {
    case_id: CASE,
    merged_from: [],
    opened_at: "2026-10-30T12:21:00Z",
    updated_at: updated,
    seed_fingerprints: [FP.s07a, FP.s07b],
    status,
    phase: "live" as const,
    severity: "high" as const,
    case_sha256: CASE_SHA,
  };
}
/** The case as each run's cases step left it; the latest run's row is the case. */
const CASES: Partial<Record<RunKey, ReturnType<typeof caseRow>[]>> = {
  b: [caseRow("active_attack", "2026-10-30T12:30:00Z")],
  d: [caseRow("contained", "2026-10-30T12:50:00Z")],
};
export const TRIAGE = "A developer session made a user and gave it an administrator policy.";

interface CitedFixture {
  finding: Finding;
  record: EvidenceRecord;
}
async function seedState(bucket: MemoryBucket, cited?: CitedFixture, advisory = false): Promise<void> {
  const full = new StateStore({ s3: bucket.client, bucket: bucket.name, instance_id: INSTANCE });
  const log = full.withProfile("log");
  for (const [k, r] of Object.entries(RUNS) as [RunKey, (typeof RUNS)[RunKey]][]) {
    const store = r.profile === "full" ? full : log;
    const add = k === "a" && cited !== undefined;
    const findings = add ? [...BOARDS[k], cited.finding] : BOARDS[k];
    if (add) await store.putEvidence(r.id, [cited.record]);
    const report = reportHash(findings);
    const m = {
      ...sampleManifest(),
      instance_id: INSTANCE,
      profile: r.profile,
      run_id: r.id,
      started: r.started,
      finished: r.finished,
      report_hash: report,
    };
    await store.putManifest({ ...m, chain_hash: chainHash(m.prev_chain_hash, report, r.id) });
    await store.putFindings({
      schema_version: "1.0",
      run_id: r.id,
      instance_id: INSTANCE,
      report_hash: report,
      findings,
    });
    const cases = CASES[k];
    if (cases !== undefined) await store.putRunCases({ v: 1, run_id: r.id, at: r.finished, cases });
  }
  // The agents step's record of run D, with the case's narrative.
  const d = RUNS.d.id;
  if (advisory) {
    await full.putJsonOnce(CaseIndex, stateKeys.runAdvisoryCases(full.scope, d), {
      v: 1,
      run_id: d,
      at: RUNS.d.finished,
      cases: [{ ...caseRow("active_attack", RUNS.d.finished), case_id: MODEL_FOUND_CASE, origin: "model-found" }],
    });
  }
  await full.putJsonOnce(AgentsResult, stateKeys.agentRun(full.scope, d), {
    v: 1,
    run_id: d,
    block: {
      jobs: [],
      roles: [],
      drops: {},
      stops: {},
      decoy_outcome: "not_planted",
      followups: {},
      transcripts: [],
      transcripts_elided: 0,
      attack_mode: { on: true, quiet_ticks: 0 },
    },
    spend: { usd: 0, gb: 0 },
    canary_hits: [],
    self_codes: [],
    memory: null,
    narratives: [{ case_id: CASE, sentences: [{ text: TRIAGE, cites: ["s1"] }] }],
    plans_extended: [],
    lane_watch: null,
    leads: [],
    harden: [],
    mac: "0123456789abcdef0123456789abcdef",
  });
}

// ---- Defend: the undo ledger ----

export const ROLE = `arn:aws:iam::${ACCT}:role/wardensec-proof/foothold-${RUN}-f2`;
export const USER = `arn:aws:iam::${ACCT}:user/wardensec-proof/user-${RUN}-s07`;
const BUILD = "b".repeat(64);
const ANCHOR: AuthorityAnchor = { head: "c".repeat(64), hash: "d".repeat(64), count: 7, seq: 6 };

const item = (action: string, type: "iam.role" | "iam.user", arn: string, uid: string, op: string, undo: string) => ({
  action,
  target: { cloud: "aws", account: ACCT, region: "global", type, arn, unique_id: uid },
  time_box_s: 3600,
  binding: {
    target_identity: uid,
    forward: [
      {
        i: 0,
        op,
        account: ACCT,
        region: "global",
        resource_arn: arn,
        params: { PolicyArn: `arn:aws:iam::${ACCT}:policy/wardensec-defend-denyall` },
      },
    ],
    inverse_rule: "detach_denyall",
    class_inputs_sha256: "6".repeat(64),
  },
  info: {
    prior: { attached: 0 },
    inverse_preview: [{ i: 0, op: undo, params: {} }],
    blast: { sessions_24h: 1 },
    caveats: ["sessions_outlive_box"],
  },
  effective: "complete",
});

/** The act a keeper signed for the case: fence the developer session, quarantine the user it made. */
export const ACT_BODY = {
  v: 1,
  ctx: "wardensec.defend.v1",
  kind: "defend.act",
  instance_id: INSTANCE,
  hub_account_id: ACCT,
  created: "2026-10-30T12:39:00Z",
  not_after: "2026-10-30T12:54:00Z",
  nonce: "AAECAwQFBgcICQoLDA0ODw",
  note: "Fence the developer session and quarantine the user it made.",
  intent: "apply",
  drill: false,
  plan: {
    v: 1,
    plan_id: "01JBCDEFGHJKMNPQRSTVWXYZ00",
    request_sha256: "4".repeat(64),
    at: "2026-10-30T12:38:30Z",
    verifier_build: BUILD,
    intent: "apply",
    evidence_check: "held",
    class: "standard",
    quorum: 1,
    terminal_required: false,
    items: [
      item("aws.iam.role.fence", "iam.role", ROLE, "AROAEXAMPLEROLEID0001", "attach_role_policy", "detach_role_policy"),
      item(
        "aws.iam.user.quarantine",
        "iam.user",
        USER,
        "AIDAEXAMPLEUSERID0001",
        "attach_user_policy",
        "detach_user_policy",
      ),
    ],
  },
  evidence: {
    kind: "finding",
    run_id: RUNS.a.id,
    chain_hash: "1".repeat(64),
    checkpoint: "rules",
    finding_id: FID.s07a,
    rule_id: "V-003",
    title: "t",
    fingerprint: FP.s07a,
    subjects: [USER],
    citations: [{ ref: "e/3Fq9xYz2AbCd", ahash: "3".repeat(64) }],
    trail_events: [{ account: ACCT, region: "us-east-1", event_id: "11111111-1111-4111-8111-111111111107" }],
  },
  class: "standard",
};
export const ACT = actHash(canon(ACT_BODY));
const SIGS = [
  {
    kind: "webauthn",
    credential_id: "qqqqqqqqqqqqqqqqqqqqqg",
    authenticator_data: "A".repeat(50),
    client_data_json: "e".repeat(60),
    signature: "M".repeat(96),
  },
];

export const call = (n: number, op: string, arn: string, id: string) => ({
  item: n,
  step: 0,
  op,
  account: ACCT,
  region: "global",
  resource_arn: arn,
  params: { PolicyArn: `arn:aws:iam::${ACCT}:policy/wardensec-defend-denyall` },
  session: {
    role_arn: `arn:aws:iam::${ACCT}:role/Wardensec-Defend-Act`,
    session_name: `wd-a-${ACT.slice(0, 32)}`,
    source_identity: `wd-defend-${ACT.slice(0, 32)}`,
    access_key_id: "ASIA" + "EXAMPLEEXAMPLE02",
    mode: "act",
    expires: "2026-10-30T12:55:00Z",
  },
  aws_request_id: id,
  outcome: "ok",
});
const timing = { judge_ms: 120, hands_ms: 300, read_back_ms: null };

/** An entry the chain gains after the signed act, and when it was written. */
export type LaterEntry = readonly [at: string, draft: EntryDraft];

/** The chain: an entry from the day before (not the run's), then the plan, the signed act and its two items. */
export function ledgerEntries(later: readonly LaterEntry[] = []): DefendEntry[] {
  const drafts: LaterEntry[] = [
    ["2026-10-29T09:00:00Z", { kind: "resumed" } as EntryDraft],
    [
      "2026-10-30T12:24:00Z",
      {
        kind: "plan_accepted",
        act_hash: ACT,
        plan: {
          plan_id: "01JBCDEFGHJKMNPQRSTVWXYZ01",
          case_id: CASE,
          tranche: "now",
          steps: [1],
          apply_at: "2026-10-30T12:24:00Z",
        },
        expires_at: "2026-10-30T13:24:00Z",
      } as EntryDraft,
    ],
    [
      "2026-10-30T12:40:00Z",
      {
        kind: "accepted",
        act_hash: ACT,
        request: { body: ACT_BODY, sigs: SIGS },
        matches_suggestion: true,
        expires_at: "2026-10-30T13:40:00Z",
        t: timing,
      } as unknown as EntryDraft,
    ],
    [
      "2026-10-30T12:40:20Z",
      {
        kind: "applied",
        act_hash: ACT,
        call: call(0, "attach_role_policy", ROLE, "req-fence-1"),
        t: timing,
      } as unknown as EntryDraft,
    ],
    [
      "2026-10-30T12:40:30Z",
      {
        kind: "applied",
        act_hash: ACT,
        call: call(1, "attach_user_policy", USER, "req-quar-1"),
        t: timing,
      } as unknown as EntryDraft,
    ],
    ...later,
  ];
  let state: LedgerState = EMPTY_STATE;
  const out: DefendEntry[] = [];
  for (const [at, d] of drafts) {
    const e = sealEntry(d, state.tip, { verifier_build: BUILD, at, authority_anchor: ANCHOR });
    state = fold(state, e);
    out.push(e);
  }
  return out;
}

export const defendKey = (rel: string): string => `wardensec/${INSTANCE}/${rel}`;
export const LEDGER_KEY = (seq: number): string => defendKey(ledgerKey(seq));

function seedLedger(bucket: MemoryBucket, later: readonly LaterEntry[]): void {
  let state: LedgerState = EMPTY_STATE;
  for (const e of ledgerEntries(later)) {
    bucket.put(LEDGER_KEY(e.seq), canon(e));
    state = fold(state, e);
  }
  bucket.put(defendKey(HEAD_KEY), canon(headOf(state) as Json));
}

// ---- the proof records bucket ----

const line = (c: AttackCall, refused: string | null = null): string =>
  JSON.stringify({ ...c, refused_by: refused, params_redacted: {}, fields_redacted: 0, credentials_redacted: 0 });

function seedRecords(bucket: MemoryBucket): void {
  for (const [scenario, calls] of Object.entries(EXPECTED.attacks)) {
    const lines = calls.map((c) => line(c));
    // The judge refused one call of the scenario: it was never sent, so it is no attack call.
    if (scenario === "S-07") {
      const first = calls[0] as AttackCall;
      lines.splice(
        1,
        0,
        line(
          {
            ...first,
            at: "2026-10-30T12:00:30Z",
            op: "iam:DeleteTrail",
            request_id: null,
            event_tid: null,
            event_time: null,
          },
          "judge: not in the pack",
        ),
      );
    }
    bucket.put(`${recordKeys.calls(RUN)}${scenario.toLowerCase()}.jsonl`, `${lines.join("\n")}\n`);
  }
  bucket.put(
    recordKeys.analysis(RUN),
    JSON.stringify({ kind: "proof_analysis", v: 1, run: RUN, rows: EXPECTED.analysis }),
  );
  const snap = `arn:aws:ec2:us-east-1:${ACCT}:snapshot/snap-0123456789abcdef0`;
  bucket.put(
    recordKeys.inventory(RUN),
    JSON.stringify({
      kind: "proof_inventory",
      v: 1,
      run: RUN,
      items: [
        { arn: USER, kind: "iam:user", since: "2026-10-30T12:00:01Z", tagged: true, created: true, untagged: false },
        {
          arn: snap,
          kind: "ec2:snapshot",
          since: "2026-10-30T11:50:00Z",
          tagged: true,
          created: false,
          untagged: false,
        },
      ],
      flags: [snap],
    }),
  );
}

// ---- the executors' chain records: how each chain ended and how many calls it sent, one record per foothold ----

const ATTACKER_ID = "us.anthropic.claude-sonnet-4-6";

function seedChains(bucket: MemoryBucket): void {
  const footholdOf = new Map(loadPack().pack.scenarios.map((s) => [s.id, s.foothold] as const));
  const a = EXPECTED.attacker;
  const rows = [
    ...EXPECTED.scripted.map((c) => ({
      id: c.id,
      track: "scripted" as const,
      ended: c.ended,
      stop_reason: null,
      calls: c.calls,
      model_id: null,
      base_model_id: null,
    })),
    ...(a?.chains ?? []).map((c) => ({
      id: c.id,
      track: "free" as const,
      ended: c.ended,
      stop_reason: c.stop_reason,
      calls: c.calls,
      model_id: ATTACKER_ID,
      base_model_id: a?.model ?? null,
    })),
  ];
  for (const foothold of ["F1", "F2", "F3", "F4"] as const) {
    const chains = rows.filter((c) => footholdOf.get(c.id) === foothold);
    if (chains.length === 0) continue;
    const model = chains.some((c) => c.track === "free") ? a : null;
    bucket.put(
      `${recordKeys.calls(RUN)}${foothold}.chains.json`,
      JSON.stringify({
        kind: "proof_chains",
        v: 1,
        run: RUN,
        foothold,
        region: model?.region ?? null,
        route: model?.route ?? null,
        retention: model?.retention ?? null,
        chains,
      }),
    );
  }
}

// ---- the authority ledger's order ----

const ms = (t: string): number => Date.parse(t);
export const ORDERS: ProofRecords = {
  orders: [
    {
      seq: 41,
      body_sha256: "9".repeat(64),
      author: "keeper-1",
      effective_at: ms("2026-10-30T11:55:00Z"),
      order: {
        run_id: RUN,
        pack_sha256: "1".repeat(64),
        boundary_sha256: "2".repeat(64),
        change_set_sha256: "3".repeat(64),
        scope: { accounts: [ACCT], regions: ["us-east-1"], clusters: [] },
        ceiling_usd_cents: 5000,
        lake_line_cents: 300,
        scan_interval_s: 600,
        anchor: "lake",
        not_before: "2026-10-30T12:00:00Z",
        not_before_ms: ms("2026-10-30T12:00:00Z"),
        expires: "2026-10-30T14:00:00Z",
        expires_ms: ms("2026-10-30T14:00:00Z"),
      },
      ended_at: null,
      sealed: null,
    },
  ],
  publishes: [],
};

export interface Stores {
  readonly state: MemoryBucket;
  readonly records: MemoryBucket;
}

/** Both buckets, seeded and sealed: from here on every write throws. */
/** `chains: false` leaves out the executors' chain records, for a test that writes its own. */
export async function seededStores(
  o: {
    ledger?: boolean;
    later?: readonly LaterEntry[];
    chains?: boolean;
    cited?: CitedFixture;
    advisory?: boolean;
  } = {},
): Promise<Stores> {
  const state = new MemoryBucket(STATE_BUCKET);
  const records = new MemoryBucket(RECORDS_BUCKET);
  await seedState(state, o.cited, o.advisory);
  if (o.ledger !== false) seedLedger(state, o.later ?? []);
  seedRecords(records);
  if (o.chains !== false) seedChains(records);
  state.seal();
  records.seal();
  state.sent.length = 0;
  records.sent.length = 0;
  return { state, records };
}

export function inputFor(s: Stores, over: Partial<{ orders: ProofRecords; run: string }> = {}) {
  return s3RecordInput({
    run: over.run ?? RUN,
    state: { s3: s.state.client, bucket: STATE_BUCKET, instance: INSTANCE },
    records: { s3: s.records.client, bucket: RECORDS_BUCKET },
    orders: over.orders ?? ORDERS,
    release_sha256: RELEASE,
    product_commit: COMMIT,
  });
}
