import type { IncomingHttpHeaders } from "node:http";
import type { BootstrapCloseRefusal } from "../applier/bootstrap-close-refusal.js";
import type { CommitmentPrints } from "../authority/commitment-prints.js";
import type { GenesisInstall } from "../authority/genesis-install.js";
import type { Now } from "../authority/kernel/clock.js";
import type { FoldState } from "../authority/kernel/fold.js";
import type { InstallParams, ParamsManifest } from "../authority/kernel/kinds/install-params.js";
import type { MemberDeploymentRef } from "../authority/kernel/kinds/member-deployment.js";
import type { LicenseKey } from "../authority/kernel/license.js";
import type { LicenseStatus } from "../authority/kernel/licstate.js";
import type { PolicyChange } from "../authority/kernel/policykeys.js";
import type { ReleaseRef } from "../authority/kernel/trust.js";
import type { ContainReads } from "../defend/contain.js";
import type { DefendReadReason } from "../defend/integrity.js";
import type { RetirePreview } from "../footprint/retire-preview.js";
import type { DefendCreateFailure } from "../gate/defend-create-failure.js";
import type { DefendDeployment } from "../gate/defend-deployment.js";
import type { DoorRow } from "../gate/door.js";
import type { AdoptionJournalView, ConfirmRun, InstallStackObservation, StepsView } from "../gate/journal.js";
import type { DeploymentIntent } from "../install/deployment-intent.js";
import type { DeploymentReview } from "../install/deployment-review.js";
import type { RegionalAuditReceipt } from "../install/regional-audit.js";
import type { LaneReceipt } from "../lane/receipt.js";
import type { LoadedConfig, OperatorsFile } from "../model/config.js";
import type { DaemonSetHealth } from "../model/daemonset-health.js";
import type { CaseNoticeStatus } from "../notify/case-outbox-status.js";
import type { StepPastWall } from "../obs/change-read.js";
import type { DefendSetup, DefendSweepState, PagingAlarm, StepOverrun, Unanswered } from "../obs/health.js";
import type { LABEL_DOMAINS } from "../obs/labels.js";
import type { ObsLog } from "../obs/log.js";
import type { HealthVerdict } from "../obs/telemetry.js";
import type { ReleaseTrust } from "../release/posture.js";
import type { AssuranceRowId } from "../rules/selfcodes/core.js";
import type { SelfVulnView } from "../vulns/self.js";
import type { NotaryInvoke, SignOutcomes } from "./authority/decide.js";
import type { QuietBasisInput } from "./authority/effect-draft.js";
import type { LastUsedRead } from "./authority/last-used.js";
import type { MemberScopeChange } from "./authority/member-deployment.js";
import type { ChecksCall } from "./checks.js";
import type { Identity, IdentityVerifier } from "./identity.js";
import type { IntentSigner } from "./intent.js";
import type { TopicRead } from "./model/alert-delivery.js";
import type { ChatAnswer, ChatResponder, LiveSource } from "./model/cases.js";
import type { AlarmRead, EdgeInterfaces } from "./model/own-health.js";
import type { VulnDetailReader } from "./model/vuln-detail.js";
import type { AdvisoryStatus, VulnPageModel, VulnReadState } from "./model/vulns.js";
import type { LaneHealthRead } from "./pages/health.js";
import type { PackView } from "./pages/rules.js";
import type { PackUpdatesRead } from "./pages/rules-updates.js";
import type { RunbookSource } from "./pages/runbook.js";
import type { JournalEntry } from "./pages/settings/state.js";
import type { StockedReader } from "./stocked-releases.js";
import type { ConsoleStore } from "./store.js";
import type { ContainRead } from "./words/contain.js";
import type { PreviewRefusal } from "./words/rules.js";

// The console's request and route contracts.

// Who may open the console: a keeper, who signs, or a viewer, who reads.
export type ConsoleRole = "viewer" | "keeper";

// What the door reads to answer who someone is: the fold of this install's ledger and the people key's hash of an
// address.
export interface PeopleSource {
  fold(): Promise<FoldState>;
  emailHmac(email: string): string;
  readonly founderEmail?: string;
  /** The genesis commitment prints of the read the fold took, for a degraded fold's request line. */
  prints?(): Promise<CommitmentPrints>;
}

// Where a POST's form was rendered: one of the console's own pages, or the signer's page, whose signed reply the three
// decide routes take.
export type RouteOrigin = "console" | "signer";

export interface ConsoleRequest {
  method: "GET" | "POST";
  path: string;
  query: URLSearchParams;
  headers: IncomingHttpHeaders;
  // application/x-www-form-urlencoded, already size-checked and intent-verified; null on GET.
  form: URLSearchParams | null;
}

export interface ConsoleResponse {
  status: number;
  body: string;
  // http.ts font() only: the response is these bytes, and body is empty. Every other response is text.
  bytes?: Uint8Array;
  contentType?: "text/html" | "application/json" | "text/css" | "font/woff2" | "text/csv" | "text/plain";
  // A download: the file name the browser saves it as, from a fixed list in the route (`name.csv`, `name.json`).
  download?: string;
  // An explicit truncation note for bounded CSV exports, emitted as the X-Warden-Truncated response header.
  truncatedNote?: string;
  // Set only by the content-addressed stylesheet and fonts: a value for cache-control other than the no-store every
  // other response carries.
  cacheControl?: string;
  // GET /live.json alone: the strong validator of the live snapshot's version, so a poll that changed nothing is a 304
  // with no body (routes/live.ts).
  etag?: string;
  // 303 and 301 targets only: a same-origin path (http.ts redirect()), or the sign-in provider's logout page, which
  // only signOutResponse() builds, from config.
  location?: string;
  // signOutResponse() only: the clears of the load balancer's session cookie. The console sets no other cookie.
  clearCookies?: readonly string[];
  // The /install tombstone only: drop the chrome's "Continue at /install" banner.
  hideSetupBanner?: true;
  // 405 Method Not Allowed responses: HTTP Allow header listing accepted methods (e.g. "POST").
  allow?: string;
  // Home only: whether its one sentence says quiet. The rail's chip on the same page follows it (html.ts RailState.held).
  railQuiet?: boolean;
}

// Kubernetes reads: the scanner CronJob and active Jobs.
export interface KubeReads {
  cronJob(): Promise<{
    schedule: string;
    suspend: boolean;
    lastScheduleTime: string | null;
    memoryRequest?: string;
  } | null>;
  activeJobs(): Promise<{ name: string; startTime: string | null }[]>;
}

export interface ConsoleDeps {
  /** Source Region resolved by the Console from the same installation environment as the scanner. */
  homeRegion?: string;
  config: LoadedConfig;
  operators: OperatorsFile;
  store: ConsoleStore;
  // Who is asking (identity.ts). The server hands it the raw value of the one header it names and nothing else.
  identity: IdentityVerifier;
  intents: IntentSigner;
  log: ObsLog;
  clock: () => Date;
  // "D-" + ULID, fresh on every call.
  newDecisionId: () => string;
  // "E-" + ULID: one record in the credential ledger (src/policy/enrolments.ts).
  newEnrolmentId: () => string;
  kube?: KubeReads;
  /** On ECS, reads EventBridge Scheduler schedule/wardensec-ecs/wardensec-scanner; null when absent. */
  ecsSchedule?: () => Promise<{ readonly schedule: string; readonly suspend: boolean } | null>;
  // The policy authority. Absent, the authority routes answer that the console cannot reach the ledger.
  authority?: AuthorityConsoleDeps;
  // The install gate's reconcile journal (item 4): the one thing a gate row's state is read from. Null is "no journal
  // yet"; a throw or absent is "not read", and gate rows then say they wait for the gate.
  gateJournal?: () => Promise<readonly JournalEntry[] | null>;
  // The newest reconcile that found a parameter changed outside the gate: Settings names it, and says whether that run
  // set it back (`held` names the ones it did not).
  gateDrift?: () => Promise<{
    readonly at_ms: number;
    readonly params: readonly string[];
    readonly held?: readonly string[];
  } | null>;
  // the newest reconcile's guided steps (a cluster that refuses access entries), and when it ran; null when the gate
  // has written nothing.
  gateSteps?: () => Promise<StepsView | null>;
  /** the adopted release's delivery, watch and any automatic rollback, from the gate's journal. */
  gateAdoptions?: () => Promise<ReadonlyMap<string, AdoptionJournalView>>;
  gateAdoption?: () => Promise<AdoptionJournalView | null>;
  defendDeployment?: () => Promise<DefendDeployment | null>;
  deploymentEvidence?: (
    approval: string,
    staged?: boolean,
  ) => Promise<import("./deployment-evidence.js").ConsoleDeploymentEvidence>;
  bootstrapCloseRefusal?: () => Promise<BootstrapCloseRefusal | null>;
  defendCreateFailure?: () => Promise<DefendCreateFailure | null>;
  /**
   * who else can change Warden, as the newest full sweep read it from IAM (footprint/who-can-change.ts); the raw
   * stored read, parsed by the page. Absent until a run writes it.
   */
  whoCanChange?: () => Promise<unknown>;
  /** each door user's state as the gate's newest run left it. */
  gateDoors?: () => Promise<{ readonly at_ms: number; readonly rows: readonly DoorRow[] } | null>;
  /** the sign-in client's callback URLs as the gate's newest run read or updated them. */
  signInCallbacks?: () => Promise<readonly string[] | null>;
  /** where each confirmed keeper's four confirmation words could reach them, per gate run, newest first. */
  gateMemberFences?: () => Promise<import("../gate/journal.js").ReconcileJournal["member_fences"]>;
  gateConfirm?: () => Promise<readonly ConfirmRun[] | null>;
  // The checks function's live alias: one invocation per keeper's ask. Absent, the console says it cannot run a check.
  checks?: ChecksCall;
  // Who may open the console. Absent, the door reads the authority's fold and people key; with neither, the console
  // lets nobody in and says it cannot read who may.
  people?: PeopleSource;
  // The license the console's own fold holds: the pill, the banner and /license. Null or a throw is "not read", which
  // the console says as such; absent until the console carries its own fold.
  license?: () => Promise<ConsoleLicenseRead | null>;
  // Health: the verdicts the scanner or the reader computed with healthOf, for the rail's pill and /health. Null or a
  // throw is "not read", which the console says as Unknown; absent until a reader is wired.
  health?: () => Promise<ConsoleHealthRead | null>;
  caseNotices?: () => Promise<CaseNoticeStatus | "unread">;
  // /health block 4: what changed in the estate over a window. Null, a throw or absent is "no data".
  estateChange?: (window: HealthWindow) => Promise<EstateChange | null>;
  // The command center's live source (model/cases.ts LiveSource).
  live?: LiveSource;
  // The Vulnerabilities page's model (model/vulns.ts), built from the run's vulnerability chain. Null or absent is the
  // first-run page; a throw is "could not be read", never an empty page.
  vulns?: () => Promise<VulnPageModel | null>;
  // The same newest full run's vulnerability match as one state (model/vulns.ts VulnReadState) that never throws: the
  // state the Vulnerabilities page, Now and Health each say in the same words (words/vuln-state.ts).
  vulnsState?: (purpose?: "summary" | "decisions") => Promise<VulnReadState>;
  // The resource, advisory and "Where do we run...?" pages (model/vuln-detail.ts). Absent is the first-run page; a null
  // answer is "no such thing"; a throw is "could not be read", never an empty page.
  vulnDetail?: VulnDetailReader;
  // Settings › Watching › Advisory knowledge: the fetch function's last fetch, source and delegation; null or a throw
  // is "could not be read", absent is "not wired".
  advisoryStatus?: () => Promise<AdvisoryStatus | null>;
  checkAdvisories?: () => Promise<boolean>;
  // Install › Version › Known vulnerabilities in this Warden release: the adopted release's own software list
  // matched against the advisories. Null or a throw is "not checked"; absent is "not wired". Never a clean result.
  selfVulns?: () => Promise<SelfVulnView | null>;
  // the runbooks the image embeds (dist/runbooks.json), served at /runbooks/<id>. Null, a throw or absent is "not in
  // this build": the page says so and every link to a runbook still points at the console's own path.
  runbooks?: RunbookSource;
  // The chat backend. Absent, the chat says it is not running and drafts nothing.
  chat?: ChatResponder;
  recordsChat?: (question: string, now: Date) => Promise<ChatAnswer>;
  // /health blocks 5 to 11: the newest full runs' sealed telemetry and run records. Null, a throw or absent is "no
  // data"; the page re-validates every record.
  observedDefend?: () => Promise<{ readonly kind: string; readonly words: string } | null>;
  installStackObservation?: () => Promise<InstallStackObservation | null>;
  /** The console's own process runs as an ECS task, whatever its config says. */
  ecsTask?: boolean;
  installAlarms?: () => Promise<AlarmRead>;
  installTopics?: () => Promise<TopicRead>;
  firstScanRead?: (runId: string) => Promise<import("./model/known-good-proposals.js").ProposalRead | null>;
  alertPublishes?: () => Promise<import("./model/alert-delivery.js").PublicationHistory>;
  installDaemonSets?: () => Promise<DaemonSetHealth | null>;
  healthDetail?: () => Promise<HealthDetailRead | null>;
  // the event lane's block on /health: its newest receipts and call-to-plan records, as stored. Null, a throw or absent
  // is "no data"; the page re-parses every record with the lane's own strict readers before drawing it.
  laneHealth?: () => Promise<LaneHealthRead | null>;
  laneLastCycle?: () => Promise<LaneReceipt | null>;
  laneReceipts?: () => Promise<LaneHealthRead | null>;
  // Each Region's newest live-event forwarding record, from the install service's derived records.
  regionalAudit?: () => Promise<readonly RegionalAuditReceipt[]>;
  // The assurance panel's facts: parsed by src/posture/assurance.ts; null, a throw, absent or anything not exactly the
  // shape is "not read". Never an input to the health verdict.
  assurance?: () => Promise<unknown>;
  // The newest install inventory, `footprint/<run_id>.json` from the state bucket. Parsed by src/footprint/inventory.ts
  // parseInventory: a throw or anything not exactly the shape is "not read". Absent, or null (no inventory in the
  // bucket), the Footprint section says no full sweep has written one yet.
  hubParameterStack?: (fresh?: boolean) => Promise<import("./routes/footprint.js").ParameterStackRead>;
  footprint?: () => Promise<unknown>;
  // the finding facts the Contain panel and the plan request are built from, read from the run's own records and never
  // from narration. Absent, no finding offers containment and the Defend routes say so.
  defend?: ContainReads;
  // what the Uninstall sections read beyond the inventory and the fold: the live Defend items (the Defend ledger's
  // head) and the newest `uninstall/<id>/progress.json`. Absent, each is "not read".
  uninstall?: UninstallReads;
  // What the rule wizard reads. Absent, the pickers say the inventory could not be read, no preview is found and none
  // can be asked for, so Sign stays off.
  rules?: RuleWizardReads;
  // the vendor rule packs the Rules page lists (adopted or not, withdrawn or not). Absent or a throw: none are listed.
  rulePacks?: () => Promise<readonly PackView[]>;
  // Rules › Updates: the packs the signed index lists beyond the adopted one, with what the gate stocked. Absent: the
  // page says updates are not available; a throw: it says they could not be read.
  rulePackUpdates?: () => Promise<PackUpdatesRead | null>;
  // The contain timeline records of the last 30 days (`defend/timeline/`), as stored.
  containTimelines?: () => Promise<ContainRead | null>;
}

/** The rule wizard's reads (routes/rules.ts). Each answer is re-validated there; a throw is "not read". */
export interface RuleWizardReads {
  readCalls?(): Promise<import("../model/read-calls.js").ReadCalls>;
  /** The latest inventory's records a `ref` field may name, with their raw names (shown only quarantined). */
  inventory(over: string, field: string): Promise<readonly { readonly ref_h: string; readonly name: string }[]>;
  /** The bytes of `previews/<key>.json`, or null when no preview has been written for that key. */
  preview(key: string): Promise<Uint8Array | null>;
  /** The newest agents result's `rule.draft` row with this id, as stored; null when there is none. */
  ruleDraft?(rowId: string): Promise<unknown>;
  /** Asks for a preview (a run request of kind `preview`); refused with a reason the wizard shows. */
  requestPreview?(
    key: string,
    match: unknown,
    keeper: string,
  ): Promise<{ readonly ok: true } | { readonly ok: false; readonly reason: PreviewRefusal }>;
}

export interface UninstallReads {
  independentTargets?(state: FoldState, now: number): Promise<RetirePreview | null>;
  /** What Defend holds now (live items and plan tranches taken, not done); null when the ledger could not be read. */
  defendLive(): Promise<number | null>;
  /** The newest uninstall progress document, null when none was written. */
  progress(onGap?: (note: string) => void): Promise<unknown>;
}

// What /health blocks 5 to 11 draw from. `runs` is untrusted input: the page parses each entry against RunTelemetry,
// keeps full runs only, newest first, and counts what it refused rather than drawing it.
export interface HealthDetailRead {
  readonly scannerMemoryRequest?: string;
  readonly runs: readonly unknown[];
  readonly self: unknown;
}

// What the console shows health from (.1, 3.10).
export interface ConsoleHealthRead {
  readonly full: Extract<HealthVerdict, { scope: "full" }>;
  readonly integrity: Extract<HealthVerdict, { scope: "integrity" }>;
  // The newest full run's wanted reads and unwatched places; null when not read.
  readonly reads: { readonly ok: number; readonly wanted: number; readonly unwatched: number } | null;
  readonly defend_on: boolean;
  // The newest full run's open self codes of band critical or high, so the console names what self.critical counts.
  readonly self_codes?: readonly { readonly code: string; readonly band: "critical" | "high" }[];
  // When the scan reporting the stall sealed. The health verdict's as_of is recomputed on read.
  readonly laneStalledAt?: string;
  // Its open self codes below high that take away detection or integrity (selfcodes `degrades`): each a row to look at.
  readonly look_codes?: readonly { readonly code: string }[];
  // While CONSOLE_EDGE_SUBNET is open: what sits beside the load balancer, as the newest record names it.
  readonly edge_interfaces?: EdgeInterfaces;
  // The self codes the console's own fold answers as gone (the first signature recorded, a licence in force): Install
  // leaves them off its notes, which come from the scans' boards.
  readonly settled?: readonly string[];
  // The newest full run's overrun steps, cut ones first, so the console names what steps.budget counts.
  readonly overruns?: readonly StepOverrun[];
  // The read Defend's numbers needed and could not make, from the newest run or change check that tried.
  readonly defend_unread?: { readonly read: "ledger" | "tick"; readonly reason: DefendReadReason };
  // The paging alarms in alarm at their newest read (the full run's or the newest change check's), each named with
  // when it was read, so Health and Now say which one fired and as of when.
  readonly pagingWindow?: { started: string; intervals: { full: number; log: number | null } };
  readonly paging?: readonly PagingAlarm[];
  // The newest read of changes (obs/change-read.ts): its finish (null: none), its kind and start; `partial`, the hourly
  // read's late steps, and the newest hourly that did not read since; absent: no hourly check has run.
  readonly change_read?: {
    readonly at: string | null;
    readonly by?: "full" | "change";
    readonly started?: string;
    readonly partial?: string;
    readonly overran?: ChangeSteps & { readonly limited: boolean };
    readonly missed?: ChangeMissed;
  };
  // The unknown checks whose missing answer has a known reason: not due yet (with when), or not run on this install.
  readonly unanswered?: readonly Unanswered[];
  // The license state the newest full run judged, and its whole days left; absent when the run knew no license.
  readonly license?: { readonly state: LicenseState; readonly days_left: number | null };
  // Defend still being set up (defendSetupOf); absent otherwise.
  readonly defend_setup?: DefendSetup;
  // The assurance rows that apply here and the newest full run did not read, in the panel's order; absent: none.
  readonly unread_rows?: readonly AssuranceRowId[];
  // Rows that apply here and this release does not check (posture/unchecked.ts).
  readonly unchecked_rows?: readonly AssuranceRowId[];
  // A young Defend's sweep as the verdict told it (defendSweepState); absent when it does not apply.
  readonly defend_sweep?: DefendSweepState;
}

export interface ChangeSteps {
  readonly started: string;
  readonly steps: readonly StepPastWall[];
}

/** An hourly check that did not read, as its record states: its state, a failed step, steps cut, marks. */
export interface ChangeMissed {
  readonly started: string;
  readonly state: string;
  readonly failed?: StepPastWall["step"];
  readonly cut: readonly StepPastWall[];
  readonly marks: readonly string[];
}

export type LicenseState = (typeof LABEL_DOMAINS.license_state)[number];

// The closed query values of the console's pages; anything else is a 400.
export type HealthWindow = "24h" | "7d" | "30d" | "90d" | "365d";
export type SeverityCounts = Readonly<Record<"critical" | "high" | "medium" | "low" | "info", number>>;

// Block 4's counts over one window. Every field is null when it was not measured: drawn as "no data", never as zero.
export interface EstateChange {
  readonly opened: SeverityCounts | null;
  readonly resolved: SeverityCounts | null;
  readonly lost_sight: SeverityCounts | null;
  readonly reopened: SeverityCounts | null;
  readonly first_privileged_uses: number | null;
  readonly signed_changes: number | null;
}

// What the console shows the license from: the kernel's status, the trusted time it was judged at, and the effective
// key list it was verified against (null when that list cannot be used; absent means this release's built-in keys).
export interface ConsoleLicenseRead {
  readonly status: LicenseStatus;
  readonly now: Now;
  readonly keys?: readonly LicenseKey[] | null;
}

export interface RequestContext {
  listingNotes?: Set<string>;
  readForCase?: () => Promise<import("./live-read.js").LiveRead>;
  narrativeOff?: boolean;
  req: ConsoleRequest;
  identity: Identity;
  role: ConsoleRole;
  // The CSP nonce for this response: every <script> and <style> the page emits carries it.
  nonce: string;
  now: Date;
  deps: ConsoleDeps;
  params: Record<string, string>;
}

export interface Route {
  method: "GET" | "POST";
  // Anchored; named groups become ctx.params.
  pattern: RegExp;
  // What the request log prints instead of the path (never the query, never an id with names in it).
  template: string;
  role: ConsoleRole;
  // GET routes served before identity verification with no session navigation (e.g. /sign-in-help).
  public?: true;
  // POST routes: the origin whose page renders the form; "console" when absent.
  origin?: RouteOrigin;
  // POST routes: the intent form id the hidden `intent` field must verify for (intent.ts), possibly bound to a param
  // or, for an authority decide, to the hash of the body the posted record carries: the console issued its token for
  // exactly the body it drafted, so a reply carrying any other body fails the intent check before anything reads it.
  form?: string | ((params: Record<string, string>, form: URLSearchParams | null) => string);
  // POST routes: the most request-body bytes the console reads for this route's params, where a signed record's
  // return is bounded per kind. Absent, the console's ordinary form cap applies to the route unchanged.
  maxFormBytes?: (params: Record<string, string>) => number;
  handle(ctx: RequestContext): Promise<ConsoleResponse>;
}

// what the authority routes need.
export interface AuthorityConsoleDeps {
  fold(): Promise<FoldState>;
  genesisCommitment?(): Promise<string | null | "unread">;
  genesisLicense?(commitment: string): Promise<Uint8Array | null>;
  invoke: NotaryInvoke;
  keeperOf(identity: Identity, state: FoldState): string | null;
  // when each passkey last signed, from the one ledger read the fold came from (authority/last-used.ts). Absent or
  // rejecting, the Passkeys page says "not measured".
  lastUsed?(): Promise<LastUsedRead>;
  outcomes: SignOutcomes;
  // a record's canonical body by its hash, for the approve, veto and countermand buttons, which must name their
  // target's body exactly.
  body?(body_sha256: string): Promise<string | null>;
  // a door identity's `email_hmac` under the install's people key (roles.ts `emailHmac`), for the invite form and "You
  // are invited". Absent, the console invites nobody and recognises no invitee.
  emailHmac?(email: string): string;
  // the typed address of an invite or a reader, sealed under the people key to the drafted body's hash for the signer
  // link, and opened again at the decide (door-seal.ts). Absent, an invite carries no address and the gate makes no
  // door for it.
  sealDoor?(address: string, body_sha256: string): string;
  openDoor?(token: string, body_sha256: string): string | null;
  // what a quieting change quiets in the newest finished run, judged from that run's report-hash-checked board: for an
  // allowlist or asset row, what that run measured it would quiet (policy/measure.ts). Absent, or null, the console
  // drafts no such change (the kernel requires a basis).
  quietBasis?(change: PolicyChange, state: FoldState): Promise<QuietBasisInput | null>;
  // asks the next run to measure what a quieting allowlist or asset change would quiet: true once the ask is written.
  // Absent, or false, nothing will measure it and the console says so.
  measureLater?(change: PolicyChange, actor: string | null): Promise<boolean>;
  // A rule pack's bytes by their sha256, as the gate stocked them, so an Adopt of `rules.vendor_pack` is classed
  // from the two bodies. Absent, such a draft is refused as an unknown pack.
  packBodies?(sha256: string): Uint8Array | null;
  // the release this console runs, as its launcher verified it, for the Release page's `release.adopt` draft. Absent,
  // the page shows the delta and drafts nothing.
  release?: ReleaseRef;
  // (amendment),: the keys behind the adopted release, their classes and custodies, verified from the image's built-in
  // root, for the Release page. Absent, or null, the page says it cannot show them.
  releaseTrust?(): Promise<ReleaseTrust | null>;
  //  the loaded releases, verified; null when unread. Absent, Version offers none. A page takes a read kept for some
  //  minutes. A draft asks for a fresh one.
  stocked?: StockedReader;
  // the adopted release's params.json by that release's hash, for Install › Parameters and its `install.params` draft.
  // Absent, or null, the list says it cannot be read and offers no Change.
  paramsManifest?(release_sha256: string): Promise<ParamsManifest | null>;
  retainedDefendDraft?(state: FoldState): Promise<string | null>;
  reviewMemberDeployment?(state: FoldState, change: MemberScopeChange): Promise<MemberDeploymentRef | null>;
  reviewDefendStandDown?(state: FoldState): Promise<readonly DeploymentIntent[] | "legacy" | null>;
  reviewChannelDeployment?(
    state: FoldState,
    fields: string,
    openings: readonly import("../install/channel-deployment.js").DeploymentChannelOpening[],
    previous: string | null,
  ): Promise<import("../authority/kernel/kinds/witness-channels.js").ChannelDeployment | "legacy" | null>;
  reviewStackPolicy?(
    state: FoldState,
    effect: {
      readonly key: string;
      readonly before: import("../authority/kernel/strictjson.js").Json;
      readonly after: import("../authority/kernel/strictjson.js").Json;
      readonly expires: string | null;
    },
  ): Promise<import("../authority/kernel/strictjson.js").Json | "legacy" | null>;
  reviewDeploymentSetting?(
    setting: InstallParams,
    state: FoldState,
  ): Promise<DeploymentIntent | readonly DeploymentIntent[] | "legacy" | null>;
  reviewReleaseDeployment?(releaseSha256: string): Promise<DeploymentReview | "legacy" | null>;
  // what the browser genesis needs and the console was installed with. Absent, /genesis shows the words only and offers
  // no form.
  genesis?: ConsoleGenesis;
}

// (flow G step 5): the install facts a browser genesis signs, as the console's launcher read them, and the one person
// the browser path lets found the install: the first operator the install named.
export interface FirstSignatureOffer {
  readonly license: string | null;
  readonly deployment: import("../authority/kernel/genesis-deployment.js").GenesisDeployment | null;
}

export interface FirstSignaturePairing {
  offer(commitment: string, nowMs: number): Promise<FirstSignatureOffer | null>;
  prepare(
    commitment: string,
    input: import("./authority/genesis.js").GenesisDraftInput,
  ): Promise<import("./authority/genesis.js").GenesisDraft | null>;
  stage(commitment: string, record: string): Promise<boolean>;
}

export interface ConsoleGenesis extends GenesisInstall {
  readonly pairing?: FirstSignaturePairing;
}
