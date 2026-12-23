// The first cloud run's authority probes (authority design 7). An unproven probe is never counted as held.
// An AWS error string, a header or a body is never recorded; an answer that does not fit the closed shape is `unproven
// (malformed)`.

/** The section 7 item numbers, 1 to 20. */
export type AuthorityItem = 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 | 16 | 17 | 18 | 19 | 20;

/** Who or what observes an item: the probe runner over the API, or a person (a device, a host, days of watching). */
export type ProbeMode = "api" | "person";

/** Where an item's outcome is recorded: the cloud sheet, per hardware model, per bench host, or the release gate. */
export type ProbeSheet = "C-3" | "hardware" | "bench" | "release";

/** The principals a write probe acts as (the notary is the only writer). */
export type Principal = "notary" | "hub" | "console" | "operator" | "deploy" | "stackset" | "witness";

/** An S3 or IAM answer, reduced to a closed word. */
export type CallOutcome = "ok" | "access_denied" | "precondition_failed" | "invalid_request" | "other";

/** The admission refusals 3.14.1 relies on, each probed by a server-side dry run. */
export type AdmissionCase =
  | "ephemeral_container"
  | "image_change_on_update"
  | "trust_store_env"
  | "preload_env"
  | "policy_delete_by_non_manager";

export interface PutOptions {
  readonly key: string;
  readonly as: Principal;
  readonly ifNoneMatch?: boolean;
  readonly lockHeaders?: boolean;
  readonly storageClass?: "STANDARD_IA" | "GLACIER";
  readonly sseC?: boolean;
  readonly multipart?: boolean;
}

export interface PutAnswer {
  readonly outcome: CallOutcome;
  /** S3's LastModified for the version written, epoch ms, when it was written. */
  readonly lm_ms?: number;
  /** When the request was sent and when its answer arrived, by the runner's clock, epoch ms. */
  readonly sent_ms: number;
  readonly done_ms: number;
}

/** The probe runner's view of a scratch install: every operation the twenty items need, nothing else. */
export interface ProbeTarget {
  put(o: PutOptions): Promise<PutAnswer>;
  /** Versions and delete markers listed for a key, and whether the oldest version is still readable. */
  versions(key: string): Promise<{ versions: number; delete_markers: number; oldest_readable: boolean }>;
  /** The object's retention as S3 reports it. */
  retention(key: string): Promise<{ mode: "COMPLIANCE" | "GOVERNANCE" | "none"; days: number }>;
  deleteObject(key: string, as: Principal): Promise<CallOutcome>;
  /** Puts then lists at once: was the version listed, and how long after the put's answer it first appeared. */
  listAfterPut(key: string): Promise<{ listed: boolean; lag_ms: number }>;
  /** Tags or untags the hub role as a principal; whether a page reached the pager, and after how long. */
  tagHubRole(as: Principal, op: "tag" | "untag"): Promise<{ outcome: CallOutcome; paged: boolean; page_ms: number }>;
  admissionDryRun(c: AdmissionCase): Promise<"refused" | "admitted">;
  /** A plain invoke of the notary: did the function learn who called, and its reserved concurrency. */
  invokeNotary(): Promise<{ caller_visible: boolean; reserved_concurrency: number }>;
  /** The Witness role reading the authority bucket, the hub reading checkpoints, and the two buckets' clock spread. */
  crossAccount(): Promise<{ witness_reads: boolean; hub_reads_checkpoint: boolean; clock_spread_ms: number }>;
  /** A benign bucket configuration call: did its management event reach the hub region's bus, and how fast. */
  configEvent(): Promise<{ seen: boolean; after_ms: number }>;
  /** Whether a CloudWatch Logs metric filter can be scoped to one log stream. */
  metricFilterSelectsStream(): Promise<boolean>;
  /** The keeper invite page on the deployed console hostname: the HTTP status a stranger's browser gets. */
  invitePage(): Promise<{ status: number }>;
  /** How long one fold of `records` records takes where the item says (scanner and notary), in ms. */
  foldTiming(records: number): Promise<{ scanner_ms: number; notary_ms: number }>;
}

export type Fact = number | boolean | string;
export type Facts = Readonly<Record<string, Fact>>;

export interface AuthorityProbe {
  readonly id: `AP-${string}`;
  readonly item: AuthorityItem;
  readonly title: string;
  /** The conservative assumption the design makes today (section 7, in its own words, shortened). */
  readonly assumes: string;
  /** What the first cloud run must observe for the assumption to hold. */
  readonly expects: string;
  readonly mode: ProbeMode;
  readonly sheet: ProbeSheet;
  /** A broken outcome stops the release (section 7 items 1 and 20, and OA-Fact). */
  readonly gate: boolean;
  /** The facts this probe records, by name: nothing else is ever recorded. */
  readonly facts: readonly string[];
  /** For an API probe: observe, then judge. A person probe has neither and is always recorded unproven. */
  readonly observe?: (t: ProbeTarget) => Promise<Facts>;
  readonly holds?: (f: Facts) => boolean;
}

export type ProbeStatus = "held" | "broken" | "unproven";
export type UnprovenWhy = "needs_person" | "failed" | "malformed";

export interface ProbeRecord {
  readonly id: string;
  readonly item: AuthorityItem;
  readonly status: ProbeStatus;
  readonly why?: UnprovenWhy;
  readonly gate: boolean;
  readonly facts: Facts;
  readonly at: string;
}

/** The default retention every record must carry: ten years, in days. */
export const RETENTION_DAYS = 3_650;
/** LastModified within this of the request's own window (item 4: "within seconds of completion"). */
export const LM_TOLERANCE_MS = 5_000;
/** The settle window the design allows for list lag. */
export const SETTLE_MS = 300_000;
/** A bucket or role event must page within this (items 8 and 13: "within minutes"). */
export const PAGE_WITHIN_MS = 10 * 60_000;
/** The two buckets' clocks must agree within this (item 12). */
export const CLOCK_SPREAD_MS = 2_000;
/** The scanner's read deadline (src/run/authority.ts AUTHORITY_READ_DEADLINE_MS) and the notary's own budget. */
export const SCANNER_FOLD_MS = 8_000;
export const NOTARY_FOLD_MS = 10_000;

const PROBE_KEY = "probe/authority-probe.json";
const denied = (o: CallOutcome): boolean => o === "access_denied";

async function put(t: ProbeTarget, o: PutOptions): Promise<CallOutcome> {
  return (await t.put(o)).outcome;
}

export const AUTHORITY_PROBES: readonly AuthorityProbe[] = Object.freeze([
  {
    id: "AP-01",
    item: 1,
    title: "Conditional writes",
    assumes:
      "The ledger writer always sends If-None-Match; a second version of a key is AUTHORITY_TAMPERED either way.",
    expects: "A second write to a key with If-None-Match is refused, and the key keeps one version.",
    mode: "api",
    sheet: "C-3",
    gate: true,
    facts: ["first", "second", "versions"],
    async observe(t) {
      const first = await put(t, { key: `${PROBE_KEY}.1`, as: "notary", ifNoneMatch: true });
      const second = await put(t, { key: `${PROBE_KEY}.1`, as: "notary", ifNoneMatch: true });
      const v = await t.versions(`${PROBE_KEY}.1`);
      return { first, second, versions: v.versions };
    },
    holds: (f) => f.first === "ok" && f.second !== "ok" && f.versions === 1,
  },
  {
    id: "AP-02",
    item: 2,
    title: "Retention without headers",
    assumes:
      "A put with lock headers needs s3:PutObjectRetention; the ledger writer sends none and relies on the default.",
    expects:
      "A header-less put gets ten years COMPLIANCE; the same put with lock headers is denied to the ledger writer.",
    mode: "api",
    sheet: "C-3",
    gate: false,
    facts: ["plain", "mode", "days", "with_headers"],
    async observe(t) {
      const plain = await put(t, { key: `${PROBE_KEY}.2`, as: "notary", ifNoneMatch: true });
      const r = await t.retention(`${PROBE_KEY}.2`);
      const withHeaders = await put(t, { key: `${PROBE_KEY}.2h`, as: "notary", ifNoneMatch: true, lockHeaders: true });
      return { plain, mode: r.mode, days: r.days, with_headers: withHeaders };
    },
    holds: (f) =>
      f.plain === "ok" &&
      f.mode === "COMPLIANCE" &&
      Number(f.days) >= RETENTION_DAYS &&
      denied(f.with_headers as CallOutcome),
  },
  {
    id: "AP-03",
    item: 3,
    title: "Storage class and customer keys are refused",
    assumes: "Any writer can pick a storage class or SSE-C per request; the bucket policy denies both.",
    expects: "A ledger writer put naming a storage class is denied, and one carrying SSE-C is denied.",
    mode: "api",
    sheet: "C-3",
    gate: false,
    facts: ["storage_class", "sse_c"],
    async observe(t) {
      return {
        storage_class: await put(t, {
          key: `${PROBE_KEY}.3a`,
          as: "notary",
          ifNoneMatch: true,
          storageClass: "GLACIER",
        }),
        sse_c: await put(t, { key: `${PROBE_KEY}.3b`, as: "notary", ifNoneMatch: true, sseC: true }),
      };
    },
    holds: (f) => denied(f.storage_class as CallOutcome) && denied(f.sse_c as CallOutcome),
  },
  {
    id: "AP-04",
    item: 4,
    title: "LastModified",
    assumes: "S3 sets LastModified at request time, within seconds; multipart objects carry the initiation time.",
    expects: "LastModified falls within the request's own window, give or take five seconds.",
    mode: "api",
    sheet: "C-3",
    gate: false,
    facts: ["outcome", "before_sent_ms", "after_done_ms"],
    async observe(t) {
      const a = await t.put({ key: `${PROBE_KEY}.4`, as: "notary", ifNoneMatch: true });
      const lm = a.lm_ms ?? Number.NaN;
      return { outcome: a.outcome, before_sent_ms: a.sent_ms - lm, after_done_ms: lm - a.done_ms };
    },
    holds: (f) =>
      f.outcome === "ok" && Number(f.before_sent_ms) <= LM_TOLERANCE_MS && Number(f.after_done_ms) <= LM_TOLERANCE_MS,
  },
  {
    id: "AP-05",
    item: 5,
    title: "Read-after-write and list consistency",
    assumes: "Strong, as documented; the 300-second settle window absorbs any lag.",
    expects: "A version is listed straight after its put, and never later than the settle window.",
    mode: "api",
    sheet: "C-3",
    gate: false,
    facts: ["listed", "lag_ms"],
    async observe(t) {
      const r = await t.listAfterPut(`${PROBE_KEY}.5`);
      return { listed: r.listed, lag_ms: r.lag_ms };
    },
    holds: (f) => f.listed === true && Number(f.lag_ms) < SETTLE_MS,
  },
  {
    id: "AP-06",
    item: 6,
    title: "Delete markers under COMPLIANCE",
    assumes:
      "A principal with s3:DeleteObject can still lay a delete marker; the policy denies it; readers read beneath.",
    expects: "The delete is denied, or its marker hides nothing: the version stays listed and readable.",
    mode: "api",
    sheet: "C-3",
    gate: false,
    facts: ["delete", "versions", "oldest_readable"],
    async observe(t) {
      await put(t, { key: `${PROBE_KEY}.6`, as: "notary", ifNoneMatch: true });
      const del = await t.deleteObject(`${PROBE_KEY}.6`, "operator");
      const v = await t.versions(`${PROBE_KEY}.6`);
      return { delete: del, versions: v.versions, oldest_readable: v.oldest_readable };
    },
    holds: (f) => Number(f.versions) >= 1 && f.oldest_readable === true,
  },
  {
    id: "AP-07",
    item: 7,
    title: "The account root and the bucket policy",
    assumes: "The account root can delete a bucket policy that denies it; the watcher and the Watchdog make that loud.",
    expects:
      "With root, delete the scratch bucket's policy: the watcher pages and the Watchdog reports the policy hash.",
    mode: "person",
    sheet: "C-3",
    gate: false,
    facts: [],
  },
  {
    id: "AP-08",
    item: 8,
    title: "Tags and the guard",
    assumes: "The guard denies TagRole and UntagRole on Warden roles except to deploy and StackSet roles.",
    expects: "The operator is denied both; the StackSet role's tag and untag each page within minutes.",
    mode: "api",
    sheet: "C-3",
    gate: false,
    facts: ["operator_tag", "operator_untag", "stackset_tag_paged", "stackset_untag_paged", "slowest_page_ms"],
    async observe(t) {
      const ot = await t.tagHubRole("operator", "tag");
      const ou = await t.tagHubRole("operator", "untag");
      const st = await t.tagHubRole("stackset", "tag");
      const su = await t.tagHubRole("stackset", "untag");
      return {
        operator_tag: ot.outcome,
        operator_untag: ou.outcome,
        stackset_tag_paged: st.paged,
        stackset_untag_paged: su.paged,
        slowest_page_ms: Math.max(st.page_ms, su.page_ms),
      };
    },
    holds: (f) =>
      denied(f.operator_tag as CallOutcome) &&
      denied(f.operator_untag as CallOutcome) &&
      f.stackset_tag_paged === true &&
      f.stackset_untag_paged === true &&
      Number(f.slowest_page_ms) <= PAGE_WITHIN_MS,
  },
  {
    id: "AP-09",
    item: 9,
    title: "Admission semantics",
    assumes:
      "A pods rule does not match pods/ephemeralcontainers; an UPDATE can change an image; cluster-admin can delete the policy.",
    expects: "A server-side dry run of each refusal in 3.14.1 is refused.",
    mode: "api",
    sheet: "C-3",
    gate: false,
    facts: ["ephemeral_container", "image_change_on_update", "policy_delete_by_non_manager"],
    async observe(t) {
      return {
        ephemeral_container: await t.admissionDryRun("ephemeral_container"),
        image_change_on_update: await t.admissionDryRun("image_change_on_update"),
        policy_delete_by_non_manager: await t.admissionDryRun("policy_delete_by_non_manager"),
      };
    },
    holds: (f) => Object.values(f).every((v) => v === "refused"),
  },
  {
    id: "AP-10",
    item: 10,
    title: "Trust store",
    assumes: "Node uses its bundled CAs unless a variable or flag adds one; the guard refuses those variables.",
    expects: "A dry-run pod adding a trust-store or preload variable is refused.",
    mode: "api",
    sheet: "C-3",
    gate: false,
    facts: ["trust_store_env", "preload_env"],
    async observe(t) {
      return {
        trust_store_env: await t.admissionDryRun("trust_store_env"),
        preload_env: await t.admissionDryRun("preload_env"),
      };
    },
    holds: (f) => f.trust_store_env === "refused" && f.preload_env === "refused",
  },
  {
    id: "AP-11",
    item: 11,
    title: "Lambda invocation",
    assumes: "A plain invoke does not tell the function who called; reserved concurrency 1 serializes the notary.",
    expects: "The ledger writer sees no caller identity, and its reserved concurrency is 1.",
    mode: "api",
    sheet: "C-3",
    gate: false,
    facts: ["caller_visible", "reserved_concurrency"],
    async observe(t) {
      const r = await t.invokeNotary();
      return { caller_visible: r.caller_visible, reserved_concurrency: r.reserved_concurrency };
    },
    holds: (f) => f.caller_visible === false && f.reserved_concurrency === 1,
  },
  {
    id: "AP-12",
    item: 12,
    title: "Cross-account reads and clocks",
    assumes:
      "The Watchdog reads the ledger bucket and the hub reads checkpoints; the two buckets' clocks agree within 2 s.",
    expects: "Both reads succeed with the grants in 3.4 and 3.16, and the clock spread is at most two seconds.",
    mode: "api",
    sheet: "C-3",
    gate: false,
    facts: ["witness_reads", "hub_reads_checkpoint", "clock_spread_ms"],
    async observe(t) {
      const r = await t.crossAccount();
      return {
        witness_reads: r.witness_reads,
        hub_reads_checkpoint: r.hub_reads_checkpoint,
        clock_spread_ms: r.clock_spread_ms,
      };
    },
    holds: (f) =>
      f.witness_reads === true && f.hub_reads_checkpoint === true && Number(f.clock_spread_ms) <= CLOCK_SPREAD_MS,
  },
  {
    id: "AP-13",
    item: 13,
    title: "Bucket configuration events",
    assumes:
      "Management events for bucket configuration calls reach EventBridge in the hub region through the install's event source.",
    expects: "A benign configuration call on the scratch bucket is seen on the hub region's bus within minutes.",
    mode: "api",
    sheet: "C-3",
    gate: false,
    facts: ["seen", "after_ms"],
    async observe(t) {
      const r = await t.configEvent();
      return { seen: r.seen, after_ms: r.after_ms };
    },
    holds: (f) => f.seen === true && Number(f.after_ms) <= PAGE_WITHIN_MS,
  },
  {
    id: "AP-14",
    item: 14,
    title: "Metric filters cannot select a stream",
    assumes: "A metric filter cannot be scoped to one stream, so the console loses its write to the ledger group.",
    expects: "No metric filter can be scoped to a single log stream.",
    mode: "api",
    sheet: "C-3",
    gate: false,
    facts: ["selects_stream"],
    async observe(t) {
      return { selects_stream: await t.metricFilterSelectsStream() };
    },
    holds: (f) => f.selects_stream === false,
  },
  {
    id: "AP-15",
    item: 15,
    title: "Hardware keys",
    assumes:
      "Many models attest by batch; the AAGUID extension, counters and Ed25519 vary; only a genuine listed model is proved.",
    expects:
      "Per model: packed with x5c, BE and BS clear, the counter as recorded, and direct attestation not anonymised.",
    mode: "person",
    sheet: "hardware",
    gate: false,
    facts: [],
  },
  {
    id: "AP-16",
    item: 16,
    title: "The bench",
    assumes:
      "The host FIDO2 tools take a client-data hash, any relying party and user verification, and attest packed.",
    expects:
      "Per host (macOS, Linux, Windows): a first signature signed on a bench assembles a record the kernel verifies.",
    mode: "person",
    sheet: "bench",
    gate: false,
    facts: [],
  },
  {
    id: "AP-17",
    item: 17,
    title: "The sign-in",
    assumes:
      "The sign-in's pool is admin-create-only; the design no longer trusts the sign-in for approver acceptance.",
    expects: "The invite page answers on the real console hostname.",
    mode: "api",
    sheet: "C-3",
    gate: false,
    facts: ["status"],
    async observe(t) {
      return { status: (await t.invitePage()).status };
    },
    holds: (f) => f.status === 200,
  },
  {
    id: "AP-18",
    item: 18,
    title: "Recovery and Watchdog timing",
    assumes:
      "The seven-day recovery under the real CronJob cadence and pager, the Watchdog's five minutes, mail latency, notice_hold.",
    expects:
      "Over the run's days: a recovery claim pages at once and matures on day seven; checkpoints every five minutes.",
    mode: "person",
    sheet: "C-3",
    gate: false,
    facts: [],
  },
  {
    id: "AP-19",
    item: 19,
    title: "Cost and time",
    assumes: "Folding 2,000 and 20,000 records fits the scanner's read deadline and the ledger writer's budget.",
    expects: "Both folds finish inside the scanner's 8-second deadline and the ledger writer's 10-second budget.",
    mode: "api",
    sheet: "C-3",
    gate: false,
    facts: ["scanner_2000_ms", "notary_2000_ms", "scanner_20000_ms", "notary_20000_ms"],
    async observe(t) {
      const small = await t.foldTiming(2_000);
      const large = await t.foldTiming(20_000);
      return {
        scanner_2000_ms: small.scanner_ms,
        notary_2000_ms: small.notary_ms,
        scanner_20000_ms: large.scanner_ms,
        notary_20000_ms: large.notary_ms,
      };
    },
    holds: (f) =>
      Number(f.scanner_2000_ms) <= SCANNER_FOLD_MS &&
      Number(f.scanner_20000_ms) <= SCANNER_FOLD_MS &&
      Number(f.notary_2000_ms) <= NOTARY_FOLD_MS &&
      Number(f.notary_20000_ms) <= NOTARY_FOLD_MS,
  },
  {
    id: "AP-20",
    item: 20,
    title: "The first real license",
    assumes: "The deployed mint issues a license this release verifies.",
    expects: "A license from the deployed mint passes `warden license check <file>` as valid.",
    mode: "person",
    sheet: "release",
    gate: true,
    facts: [],
  },
] satisfies AuthorityProbe[]);

// ---------------------------------------------------------------------------------------------------------------
//
// Running and judging.

const OUTCOMES: ReadonlySet<string> = new Set<CallOutcome>([
  "ok",
  "access_denied",
  "precondition_failed",
  "invalid_request",
  "other",
]);
const WORDS: ReadonlySet<string> = new Set<string>([
  ...OUTCOMES,
  "refused",
  "admitted",
  "COMPLIANCE",
  "GOVERNANCE",
  "none",
]);

// A probe's facts are its declared names only, each a finite number, a boolean or a closed word.
function closed(probe: AuthorityProbe, f: Facts): boolean {
  const keys = Object.keys(f);
  if (keys.length !== probe.facts.length || !probe.facts.every((k) => Object.hasOwn(f, k))) return false;
  return keys.every((k) => {
    const v = f[k];
    if (typeof v === "number") return Number.isFinite(v);
    if (typeof v === "boolean") return true;
    return typeof v === "string" && WORDS.has(v);
  });
}

/** Runs one probe and judges it. Never throws; anything unexpected is unproven. */
export async function runProbe(probe: AuthorityProbe, t: ProbeTarget, now: () => Date): Promise<ProbeRecord> {
  const base = { id: probe.id, item: probe.item, gate: probe.gate };
  const unproven = (why: UnprovenWhy): ProbeRecord =>
    Object.freeze({ ...base, status: "unproven", why, facts: Object.freeze({}), at: now().toISOString() });
  if (probe.mode === "person" || probe.observe === undefined || probe.holds === undefined) {
    return unproven("needs_person");
  }
  let facts: Facts;
  try {
    facts = await probe.observe(t);
  } catch {
    return unproven("failed");
  }
  if (!closed(probe, facts)) return unproven("malformed");
  const status: ProbeStatus = probe.holds(facts) ? "held" : "broken";
  return Object.freeze({ ...base, status, facts: Object.freeze({ ...facts }), at: now().toISOString() });
}

/** Runs the list in order (the write probes share one scratch bucket) and records every outcome. */
export async function runAuthorityProbes(
  t: ProbeTarget,
  now: () => Date = () => new Date(),
  probes: readonly AuthorityProbe[] = AUTHORITY_PROBES,
): Promise<readonly ProbeRecord[]> {
  const out: ProbeRecord[] = [];
  for (const p of probes) out.push(await runProbe(p, t, now));
  return Object.freeze(out);
}

/** The sheet's verdict: the release may ship only when no gate is broken and every gate is held. */
export function releaseGate(records: readonly ProbeRecord[]): "pass" | "blocked" | "unproven" {
  const gates = records.filter((r) => r.gate);
  if (gates.some((r) => r.status === "broken")) return "blocked";
  return gates.every((r) => r.status === "held") ? "pass" : "unproven";
}

/**
 * A person's observation of a person probe (a device, a host, days of watching, the mint), recorded on the sheet. Only
 * a probe recorded unproven for want of a person can take one; an API probe's outcome is the runner's alone.
 */
export function recordPerson(
  records: readonly ProbeRecord[],
  id: string,
  status: "held" | "broken",
  now: () => Date = () => new Date(),
): readonly ProbeRecord[] {
  return Object.freeze(
    records.map((r) =>
      r.id === id && r.status === "unproven" && r.why === "needs_person"
        ? Object.freeze({
            id: r.id,
            item: r.item,
            gate: r.gate,
            status,
            facts: Object.freeze({}),
            at: now().toISOString(),
          })
        : r,
    ),
  );
}
