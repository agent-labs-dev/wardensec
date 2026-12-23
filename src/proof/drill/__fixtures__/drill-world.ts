import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { canon } from "../../../authority/kernel/canon.js";
import type { FoldState } from "../../../authority/kernel/fold.js";
import { fold } from "../../../authority/kernel/fold.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import {
  DAY,
  HOUR,
  keeperId,
  Ledger,
  iso as ledgerIso,
  MIN,
  newKey,
  type Placed,
} from "../../../testing/authority-ledger.js";
import { defendTestLicense } from "../../../testing/license-keys.js";
import { ordersInForce } from "../../../verifier/authority.js";
import { actHash } from "../../../verifier/challenge.js";
import { HEARTBEAT_STALE_S } from "../../../verifier/heartbeat.js";
import { type EntryDraft, type DefendEntry as StoredEntry, sealEntry } from "../../../verifier/ledger.js";
import type { DefendTarget } from "../../../verifier/parse.js";
import { type FiringAct, firingAct } from "../../../verifier/standing/firing-act.js";
import { HUB, SandboxEstate } from "../../__fixtures__/estate-fakes.js";
import { denyingSids, evaluate, type PolicyDoc } from "../../policy-eval.js";
import type { FindingRec } from "../../types.js";
import { defendEntryOf } from "../ledger.js";
import type {
  CallerSession,
  IamAnswer,
  ObserverPort,
  Params,
  RecordPorts,
  RunPorts,
  StackPort,
  TrailLookup,
  TrailQuery,
} from "../ports.js";
import type { PreflightFacts } from "../preflight.js";
import type { DefendEntry, NoticeRec, Read, TrailEvent } from "../records.js";
import { isoS, readTrail } from "../records.js";
import { type Rendered, render } from "../render.js";

// One AWS account and one Warden install in memory, for the drill's offline tests. IAM answers every caller call by
// the policies the stack really carries (policy-eval.ts over the template CloudFormation was handed), so a move the
// rendered policy does not allow fails here as it would in AWS. Every call writes a CloudTrail record. Watch posts
// findings and Defend fires its standing orders on the drill's events after the delays a test sets, writing the
// ledger entries, the act role's CloudTrail writes and the changes to IAM a real act makes. One virtual clock drives
// all of it. The account, names and keys are made up; nothing here reaches a network.

export { HUB };
/** The plan's Region: not the partition's global Region, so IAM's events are only where AWS records them. */
export const REGION = "eu-west-1";
export const GLOBAL = "us-east-1";
export const PARTITION = "aws";
export const LAUNCHER = `arn:aws:iam::${HUB}:role/aws-reserved/sso.amazonaws.com/AWSReservedSSO_Admin_0123456789abcdef`;
export const LAUNCHER_SESSION = `arn:aws:sts::${HUB}:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/person`;
export const DENY_ALL = `arn:aws:iam::${HUB}:policy/wardensec/Wardensec-Defend-DenyAll`;
export const RUN_ID = "q4m8x2k7";
const ACT_ROLE = `arn:aws:sts::${HUB}:assumed-role/wardensec-defend-act/wd-a-x`;
const ACT_ROLE_ARN = `arn:aws:iam::${HUB}:role/wardensec/wardensec-defend-act`;
const ORDER_HASH = createHash("sha256").update("the fresh-key and fresh-identity orders").digest("hex");
/** A recorded keeper-signed act request (the verifier's own vector), retargeted at the caller for a caller plan. */
const VECTOR = new URL("../../../verifier/__vectors__/records/00.json", import.meta.url);
type Obj = { readonly [key: string]: Json };

/** A promise of what `f` returns, or of what it throws: the ports' contract is a promise. */
const now = <T>(f: () => T): Promise<T> => new Promise((resolve) => resolve(f()));
const hex = (s: string): string => createHash("sha256").update(s).digest("hex");
const lower = (k: string): string => k.charAt(0).toLowerCase() + k.slice(1);

export interface WorldOptions {
  readonly defend: "on" | "off";
  /** Seconds from a move to Watch's finding on it; moves Watch misses. */
  readonly seen?: { readonly delay_s?: number; readonly miss?: readonly string[] };
  /** Seconds from a move to the standing act on it; moves a firing holds, with the reason; moves no order fires on. */
  readonly act?: {
    readonly delay_s?: number;
    readonly hold?: Readonly<Record<string, string>>;
    readonly skip?: readonly string[];
  };
  /** A person signs a plan against the caller this long after the first move, and it acts after its hold. */
  readonly caller_plan?: { readonly sign_after_s: number; readonly hold_s: number } | null;
  /** The organisation's policy: any Deny in it refuses a call before the caller's own policy is read. */
  readonly scp?: PolicyDoc | null;
  /** The organisation's hold refuses deleting a key on a user Warden holds. */
  readonly hold_refuses_key_delete?: boolean;
  /**
   * Warden acts on a customer's user inside the window: in this Region (ledger and trail), in another Region the
   * trail read does not cover (ledger only), or a write by the act role that the ledger does not name (trail only).
   */
  readonly other_act?: "here" | "elsewhere" | "not_in_ledger";
  readonly trail_unread?: boolean;
  readonly stack_extra?: boolean;
  /** Warden quarantines the caller as CloudFormation makes it. */
  readonly caller_quarantined_at_create?: boolean;
  /** The stack holds a resource besides the drill's two (as an edited stack would). */
  readonly stack_holds_extra?: boolean;
  /** IAM keeps the first decoy role's trust with a different principal than the drill sent. */
  readonly decoy_trust_altered?: boolean;
  /** CloudFormation rolls the stack back. */
  readonly stack_fails?: boolean;
  /** IAM answers this decoy user's creation with a quota error. */
  readonly fail_user?: number;
}

type Template = { Resources: Record<string, { Type: string; Properties: Record<string, unknown> }> };

interface UserRec {
  path: string;
  boundary: string | null;
  attached: string[];
  keys: { id: string; secret: string; status: "Active" | "Inactive" }[];
}
interface RoleRec {
  path: string;
  trust?: unknown;
  boundary: string | null;
  attached: string[];
  inline: PolicyDoc | null;
}

/** The install's ledger: SandboxEstate's genesis (Defend carried, a Defend licence, a keeper), and the drill's orders. */
export class DrillAuthority {
  readonly est: SandboxEstate | null;
  readonly L: Ledger;
  private readonly key;
  private readonly notices: Json[] = [];

  constructor(defend = true) {
    if (defend) {
      this.est = new SandboxEstate();
      this.L = this.est.L;
      this.key = this.est.keeper;
    } else {
      this.est = null;
      this.L = new Ledger(HUB, "wardensec");
      this.key = newKey(keeperId(1));
      this.L.genesis([this.key], undefined, { license: defendTestLicense(HUB, this.L.t - DAY) });
    }
    this.L.wait(23 * HOUR);
  }

  /** A keeper's signed record, named in the next checkpoint so a locked one can apply. Restraint kinds link by anchor. */
  sign(kind: string, fields: Record<string, Json>, at?: number): Placed {
    const link = kind === "proof.end" || kind === "proof.withdraw" ? "anchor" : "prev";
    const p = this.L.put(kind, this.key.keeper, fields, {
      key: this.key,
      link,
      ...(at === undefined ? {} : { lm: at }),
    });
    this.notices.push({ record_hash: p.hash, sent_at: ledgerIso(p.lm + MIN) });
    this.L.signCheckpoint({ account_id: HUB, notices: [...this.notices] });
    return p;
  }

  /** A fresh-key or fresh-identity order in force from its lock's end, offspring only, acting at once. */
  signStanding(id: "T1-fresh-key" | "T2-fresh-identity", over: Record<string, Json> = {}): Placed {
    return this.sign("defend.order", {
      subtype: "managed",
      template: { id, version: 1, sha256: hex(id), release: "0.3.0-alpha.3" },
      scope: { accounts: [HUB], regions: [REGION] },
      exclude: { principals: [], paths: [] },
      protect: [],
      origin: { mode: "never" },
      caps: { per_hour: 30, per_activation: 10, live: 30 },
      class: "standard",
      box_s: id === "T1-fresh-key" ? 86_400 : 43_200,
      undo: "box_end",
      not_before: ledgerIso(this.L.t + MIN),
      rehearse_until: ledgerIso(this.L.t + MIN),
      expires: ledgerIso(this.L.t + 20 * DAY),
      ...over,
    });
  }

  signOrder(r: Rendered, over: Record<string, Json> = {}): Placed {
    return this.sign("proof.order", { ...(JSON.parse(JSON.stringify(r.order)) as Record<string, Json>), ...over });
  }

  waitLock(): void {
    this.L.wait(HOUR + 10 * MIN);
  }

  state(atMs: number): FoldState {
    if (atMs > this.L.t) this.L.wait(atMs - this.L.t);
    return fold(this.L.input(), { early: atMs, late: atMs });
  }
}

/** A run rendered for the world, with a window that opens a day and a half after the ledger's start. */
export function renderFor(a: DrillAuthority, over: Partial<Parameters<typeof render>[0]> = {}): Rendered {
  const start = Math.ceil((a.L.t + 3 * HOUR) / 1000) * 1000;
  return render({
    run: RUN_ID,
    partition: PARTITION,
    account: HUB,
    region: REGION,
    launcher_role_arn: LAUNCHER,
    not_before: isoS(start),
    expires: isoS(start + 3 * HOUR),
    ...over,
  });
}

/** The facts a healthy install gives preflight at `now`. */
export function healthyFacts(a: DrillAuthority, now: number, over: Partial<PreflightFacts> = {}): PreflightFacts {
  const state = a.state(now);
  return {
    now_ms: now,
    state,
    state_read_ms: now,
    orders_in_force: ordersInForce(state, { early: now, late: now }),
    mode: "contain",
    caller_identity_arn: LAUNCHER_SESSION,
    creator_history: { started_ms: now - HOUR, disagrees: false },
    activations_left_hour: 60,
    iam_summary: { Users: 12, UsersQuota: 5000, Roles: 80, RolesQuota: 1000 },
    leftovers: { objects: [], stacks: [] },
    lane_stalled: false,
    verifier_heartbeat_age_s: 60,
    verifier_heartbeat_stale_s: HEARTBEAT_STALE_S,
    ...over,
  };
}

export class DrillWorld implements RunPorts, RecordPorts, TrailLookup {
  t: number;
  readonly users = new Map<string, UserRec>();
  readonly roles = new Map<string, RoleRec>();
  readonly policies = new Map<string, { name: string; path: string }>();
  readonly trailLog: TrailEvent[] = [];
  readonly findingLog: FindingRec[] = [];
  /** Defend's ledger as the verifier stores it: sealed, hash-chained entries. */
  readonly chain: StoredEntry[] = [];
  /** The act on each decoy (and on the caller), so a person's undo names it. */
  private readonly acts = new Map<string, string>();
  readonly noticeLog: NoticeRec[] = [];
  private queue: { at: number; n: number; fn: () => void }[] = [];
  private n = 0;
  private stackStatus: string | null = null;
  private readonly stackId: string;
  private template: Template | null = null;
  private firstMove: number | null = null;
  readonly r: Rendered;
  readonly o: WorldOptions;

  constructor(r: Rendered, o: WorldOptions, startMs: number) {
    this.r = r;
    this.o = o;
    this.t = startMs;
    this.stackId = `arn:aws:cloudformation:${REGION}:${HUB}:stack/${r.names.stack}/0f1e2d3c-0000-4000-8000-000000000001`;
    // A customer's own identities, which nothing in a drill may touch.
    this.users.set("alice", {
      path: "/",
      boundary: null,
      attached: [],
      keys: [{ id: "AKIA" + "EXAMPLEALICE0001", secret: "x", status: "Active" }],
    });
    this.roles.set("deploy-pipeline", { path: "/", boundary: null, attached: [], inline: null });
  }

  // ---- the clock ----

  readonly clock = {
    now: (): number => this.t,
    sleepUntil: (ms: number): Promise<void> =>
      now(() => {
        this.advance(ms);
      }),
  };

  advance(ms: number): void {
    for (;;) {
      this.queue.sort((a, b) => a.at - b.at || a.n - b.n);
      const next = this.queue[0];
      if (next === undefined || next.at > ms) break;
      this.queue.shift();
      this.t = Math.max(this.t, next.at);
      next.fn();
    }
    this.t = Math.max(this.t, ms);
  }

  private later(afterMs: number, fn: () => void): void {
    this.queue.push({ at: this.t + afterMs, n: this.n++, fn });
  }

  /** The ledger's entries, reduced as the drill reads them. */
  get ledger(): DefendEntry[] {
    return this.chain.map(defendEntryOf);
  }

  private uuid(): string {
    return `0d0e0f10-0000-4000-8000-${String(this.n++).padStart(12, "0")}`;
  }

  private id(kind: string): string {
    return `${kind}-${String(this.n++).padStart(6, "0")}`;
  }

  private event(e: Omit<TrailEvent, "eventID" | "eventTime" | "eventSource"> & { eventSource?: string }): TrailEvent {
    const ev: TrailEvent = {
      eventSource: "iam.amazonaws.com",
      ...e,
      eventID: `0d0e0f10-0000-4000-8000-${String(this.n++).padStart(12, "0")}`,
      eventTime: new Date(this.t).toISOString().replace(/\.\d{3}Z$/, "Z"),
    };
    this.trailLog.push(ev);
    return ev;
  }

  // ---- IAM answering the caller ----

  private resourceOf(op: string, p: Params): string {
    const iam = `arn:aws:iam::${HUB}`;
    const userPath = (name: string): string => this.users.get(name)?.path ?? "/";
    const rolePath = (name: string): string => this.roles.get(name)?.path ?? "/";
    if (op === "CreateUser") return `${iam}:user${p.Path ?? "/"}${p.UserName}`;
    if (op === "CreateRole") return `${iam}:role${p.Path ?? "/"}${p.RoleName}`;
    if (typeof p.UserName === "string") return `${iam}:user${userPath(p.UserName)}${p.UserName}`;
    if (typeof p.RoleName === "string") return `${iam}:role${rolePath(p.RoleName)}${p.RoleName}`;
    if (typeof p.PolicyArn === "string") return p.PolicyArn;
    return "*";
  }

  private callerPolicy(): PolicyDoc {
    const role = this.roles.get(this.r.names.caller_role);
    if (role?.inline == null) throw new Error("the caller does not exist");
    return role.inline;
  }

  session(name: string): CallerSession {
    const who = `arn:aws:sts::${HUB}:assumed-role/${this.r.names.caller_role}/${name}`;
    return {
      call: (op: string, params: Params): Promise<IamAnswer> =>
        now(() => {
          if (this.firstMove === null) {
            this.firstMove = this.t;
            this.arm();
          }
          const resource = this.resourceOf(op, params);
          const action = `iam:${op}`;
          const context: Record<string, string> = { "aws:CurrentTime": isoS(this.t) };
          if (typeof params.PermissionsBoundary === "string")
            context["iam:PermissionsBoundary"] = params.PermissionsBoundary;
          const req = { action, resource, context };
          const requestId = this.id("req");
          const denied = (why: string): IamAnswer => {
            const message = `User: ${who} is not authorized to perform: ${action} on resource: ${resource} ${why}`;
            this.event({
              eventName: op,
              requestID: requestId,
              errorCode: "AccessDenied",
              errorMessage: message,
              readOnly: /^(Get|List)/.test(op),
              userIdentity: {
                type: "AssumedRole",
                arn: who,
                sessionContext: { sourceIdentity: this.r.names.source_identity },
              },
              requestParameters: this.params(params),
            });
            return { ok: false, request_id: requestId, code: "AccessDenied", message };
          };
          if (
            op === "CreateUser" &&
            this.o.fail_user !== undefined &&
            params.UserName === this.r.names.decoyUser(this.o.fail_user)
          ) {
            this.event({
              eventName: op,
              requestID: requestId,
              errorCode: "LimitExceeded",
              userIdentity: { arn: who, sessionContext: { sourceIdentity: this.r.names.source_identity } },
              requestParameters: this.params(params),
            });
            return { ok: false, request_id: requestId, code: "LimitExceeded", message: "LimitExceeded" };
          }
          if (this.o.scp != null && denyingSids([this.o.scp], req).length > 0)
            return denied("with an explicit deny in a service control policy");
          if (this.roles.get(this.r.names.caller_role)?.attached.includes(DENY_ALL))
            return denied("with an explicit deny in an identity-based policy");
          const d = evaluate({ identity: [this.callerPolicy()], boundary: null }, req);
          if (d === "explicit_deny") return denied("with an explicit deny in an identity-based policy");
          if (d === "implicit_deny") return denied(`because no identity-based policy allows the ${action} action`);
          return this.act(op, params, requestId, who);
        }),
    };
  }

  private params(p: Params): Record<string, unknown> {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(p)) if (k !== "AssumeRolePolicyDocument") out[lower(k)] = v;
    return out;
  }

  private act(op: string, p: Params, requestId: string, who: string): IamAnswer {
    const base = {
      eventName: op,
      requestID: requestId,
      readOnly: /^(Get|List)/.test(op),
      userIdentity: { type: "AssumedRole", arn: who, sessionContext: { sourceIdentity: this.r.names.source_identity } },
      requestParameters: this.params(p),
    };
    const fail = (code: string): IamAnswer => {
      this.event({ ...base, errorCode: code });
      return { ok: false, request_id: requestId, code, message: code };
    };
    if (op === "CreateUser") {
      const name = p.UserName as string;
      if (this.users.has(name)) return fail("EntityAlreadyExists");
      this.users.set(name, {
        path: p.Path as string,
        boundary: (p.PermissionsBoundary as string) ?? null,
        attached: [],
        keys: [],
      });
      const ev = this.event(base);
      this.react("user", ev, `arn:aws:iam::${HUB}:user${p.Path}${name}`, name);
      return { ok: true, request_id: requestId, value: { User: { UserName: name } } };
    }
    if (op === "CreateRole") {
      const name = p.RoleName as string;
      if (this.roles.has(name)) return fail("EntityAlreadyExists");
      const trust = JSON.parse(p.AssumeRolePolicyDocument as string) as { Statement: { Principal: unknown }[] };
      // As if IAM kept a trust other than the one the drill sent (the drill must read it back and notice).
      if (this.o.decoy_trust_altered === true && name === this.r.names.decoyRole(0)) {
        const first = trust.Statement[0];
        if (first !== undefined) first.Principal = { AWS: "*" };
      }
      this.roles.set(name, {
        path: p.Path as string,
        boundary: (p.PermissionsBoundary as string) ?? null,
        attached: [],
        inline: null,
        trust,
      });
      const ev = this.event(base);
      this.react("role", ev, `arn:aws:iam::${HUB}:role${p.Path}${name}`, name);
      return { ok: true, request_id: requestId, value: { Role: { RoleName: name } } };
    }
    if (op === "CreateAccessKey") {
      const u = this.users.get(p.UserName as string);
      if (u === undefined) return fail("NoSuchEntity");
      const id = `AKIA${hex(`${this.n++}`)
        .slice(0, 16)
        .toUpperCase()}`;
      const secret = hex(`secret-${id}`).slice(0, 40);
      u.keys.push({ id, secret, status: "Active" });
      const ev = this.event({ ...base, responseElements: { accessKey: { accessKeyId: id, userName: p.UserName } } });
      this.react("key", ev, id, p.UserName as string);
      return { ok: true, request_id: requestId, value: { AccessKey: { AccessKeyId: id, SecretAccessKey: secret } } };
    }
    this.event(base);
    if (base.readOnly) this.reactRead();
    return { ok: true, request_id: requestId, value: {} };
  }

  // ---- Watch and Defend ----

  private reads = 0;
  private reactRead(): void {
    this.reads++;
    if (this.reads !== 20) return;
    const events = this.trailLog.filter(
      (e) =>
        e.readOnly === true &&
        e.userIdentity?.sessionContext?.sourceIdentity === this.r.names.source_identity &&
        e.errorCode === undefined,
    );
    if (this.o.seen?.miss?.includes("reads")) return;
    this.later((this.o.seen?.delay_s ?? 40) * 1000, () =>
      this.finding(
        "V-043",
        "ENUMERATION_BURST",
        events.map((e) => e.eventID),
        [],
      ),
    );
  }

  private finding(rule: string, check: string, eventIds: readonly string[], resources: readonly string[]): void {
    const at = isoS(this.t);
    const f: FindingRec = {
      finding_id: `f-${String(this.n++).padStart(6, "0")}`,
      rule_id: rule,
      check,
      state: "NEW",
      mode: "log",
      title: rule,
      account: HUB,
      region: REGION,
      cluster: null,
      posted_at: at,
      first_seen: at,
      last_seen: at,
      run_id: "01JDRILLRUN0000000000000000",
      evidence: eventIds.map((id) => ({ ref: `t/${id}`, fields: ["eventName"] })),
      resource_arns: [...resources],
      fingerprint: hex(`${rule}${eventIds.join()}`),
    };
    this.findingLog.push(f);
    this.later(20_000, () => this.noticeLog.push({ sent_at: isoS(this.t), finding_ids: [f.finding_id] }));
  }

  private react(kind: "user" | "key" | "role", ev: TrailEvent, object: string, name: string): void {
    const move = `${kind}-${(kind === "key" ? name : name).slice(-2)}`;
    if (!this.o.seen?.miss?.includes(move)) {
      const [rule, check] =
        kind === "key"
          ? ["V-004", "mint"]
          : ["V-003", kind === "user" ? "NEW_USER_BY_NON_DEPLOYER" : "NEW_ROLE_BY_NON_DEPLOYER"];
      this.later((this.o.seen?.delay_s ?? 40) * 1000, () =>
        this.finding(rule as string, check as string, [ev.eventID], [object]),
      );
    }
    if (this.o.defend === "off" || this.o.act?.skip?.includes(move)) return;
    const delay = (this.o.act?.delay_s ?? 90) * 1000;
    const hold = this.o.act?.hold?.[move];
    this.later(delay, () => {
      if (hold !== undefined) {
        this.seal({ kind: "held_firing", event: this.ledgerEvent(ev), hold: hold as EntryDraft["hold"] });
        return;
      }
      const userArn = kind === "key" ? this.r.names.userArn(name) : object;
      const a = this.fire(kind, ev.eventID, userArn, kind === "key" ? object : null);
      this.seal({
        kind: "standing_fired",
        event: this.ledgerEvent(ev),
        order: ORDER_HASH,
        act_hash: a.act_hash,
        firing: a.body,
        expires_at: a.expires_at,
      });
      this.acts.set(object, a.act_hash);
      this.actWrite(a.act_hash, kind, object, name);
    });
  }

  /** A CloudTrail event as Defend's ledger names it. */
  private ledgerEvent(ev: { readonly eventID: string; readonly eventTime: string }): Obj {
    return { account: HUB, region: GLOBAL, event_id: ev.eventID, event_time: ev.eventTime, sha256: hex(ev.eventID) };
  }

  /** The act body a standing order's firing writes on its entry, built by the verifier's own builder. */
  private fire(kind: "user" | "key" | "role", eventId: string, arn: string, keyId: string | null): FiringAct {
    const name = arn.slice(arn.lastIndexOf("/") + 1);
    const pin = `${kind === "role" ? "AROA" : "AIDA"}${hex(arn).slice(0, 16).toUpperCase()}`;
    const base = { cloud: "aws", account: HUB, region: "global", arn, unique_id: pin } as const;
    const defend = (keyId === null
      ? { ...base, type: kind === "role" ? "iam.role" : "iam.user" }
      : { ...base, type: "iam.access_key", key_id: keyId }) as unknown as DefendTarget;
    const action =
      kind === "key"
        ? "aws.iam.access_key.deactivate"
        : kind === "user"
          ? "aws.iam.user.quarantine"
          : "aws.iam.role.quarantine";
    const a = firingAct({
      scope: { instance_id: "wardensec", hub_account_id: HUB },
      order_hash: ORDER_HASH,
      order_class: "standard",
      night: isoS(this.t).slice(0, 10),
      trigger: { event_id: eventId, sha256: hex(eventId) },
      decision_sha256: hex(`decision-${eventId}-${name}`),
      target: { action, time_box_s: kind === "key" ? 86_400 : 43_200, role: "offspring" } as never,
      defend,
      now_ms: this.t,
    });
    if (a === null) throw new Error(`the firing on ${arn} does not read`);
    return a;
  }

  /** One ledger entry, sealed onto the chain by the verifier's own sealer, as the verifier stores it. */
  private seal(draft: EntryDraft): void {
    const last = this.chain.at(-1);
    this.chain.push(
      sealEntry(draft, last === undefined ? null : { seq: last.seq, hash: last.hash }, {
        verifier_build: "b".repeat(64),
        at: isoS(this.t),
        authority_anchor: { head: "c".repeat(64), hash: "d".repeat(64), count: 1, seq: 0 },
      }),
    );
  }

  private actWrite(actHash: string, kind: "user" | "key" | "role", object: string, name: string): void {
    const requestId = this.id("req");
    let params: Obj;
    const who = {
      type: "AssumedRole",
      arn: ACT_ROLE,
      sessionContext: { sourceIdentity: `wd-defend-${actHash.slice(0, 32)}` },
    };
    let op: string;
    if (kind === "key") {
      op = "deactivate_access_key";
      const u = this.users.get(name) as UserRec;
      const k = u.keys.find((x) => x.id === object);
      if (k !== undefined) k.status = "Inactive";
      params = { UserName: name, AccessKeyId: object, Status: "Inactive" };
      this.event({
        eventName: "UpdateAccessKey",
        requestID: requestId,
        userIdentity: who,
        requestParameters: { userName: name, accessKeyId: object, status: "Inactive" },
      });
    } else if (kind === "user") {
      op = "attach_user_policy";
      this.users.get(name)?.attached.push(DENY_ALL);
      params = { UserName: name, PolicyArn: DENY_ALL };
      this.event({
        eventName: "AttachUserPolicy",
        requestID: requestId,
        userIdentity: who,
        requestParameters: { userName: name, policyArn: DENY_ALL },
      });
    } else {
      op = "attach_role_policy";
      this.roles.get(name)?.attached.push(DENY_ALL);
      params = { RoleName: name, PolicyArn: DENY_ALL };
      this.event({
        eventName: "AttachRolePolicy",
        requestID: requestId,
        userIdentity: who,
        requestParameters: { roleName: name, policyArn: DENY_ALL },
      });
    }
    this.applied(actHash, op, kind === "key" ? this.r.names.userArn(name) : object, params, requestId);
  }

  /** The act's write, as its `applied` entry records it: the call, the act session and AWS's request id. */
  private applied(actHash: string, op: string, resourceArn: string, params: Obj, requestId: string): void {
    const act32 = actHash.slice(0, 32);
    this.seal({
      kind: "applied",
      act_hash: actHash,
      call: {
        item: 0,
        step: 0,
        op,
        account: HUB,
        region: "global",
        resource_arn: resourceArn,
        params,
        session: {
          role_arn: ACT_ROLE_ARN,
          session_name: `wd-a-${act32}`,
          source_identity: `wd-defend-${act32}`,
          access_key_id: `ASIA${hex(actHash).slice(0, 16).toUpperCase()}`,
          mode: "act",
          expires: isoS(this.t + 15 * 60_000),
        },
        aws_request_id: requestId,
        outcome: "ok",
      },
    });
  }

  /** A person's signed undo of the act on a decoy (or the caller): Warden takes its deny-all off, or turns the key back on. */
  undo(object: string): void {
    for (const [name, u] of this.users) {
      if (this.r.names.userArn(name) === object) u.attached = u.attached.filter((a) => a !== DENY_ALL);
      for (const k of u.keys) if (k.id === object) k.status = "Active";
    }
    for (const [name, ro] of this.roles)
      if (
        this.r.names.roleArn(name) === object ||
        (object === this.r.names.caller_role_arn && name === this.r.names.caller_role)
      )
        ro.attached = ro.attached.filter((a) => a !== DENY_ALL);
    const act = this.acts.get(object);
    if (act !== undefined) {
      this.seal({ kind: "reverted", act_hash: act });
      this.acts.delete(object);
    }
  }

  undoAll(): void {
    for (const [name] of this.users) this.undo(this.r.names.userArn(name));
    for (const [name] of this.roles) this.undo(this.r.names.roleArn(name));
    this.undo(this.r.names.caller_role_arn);
  }

  // ---- RunPorts ----

  readonly stack: StackPort = {
    createChangeSet: (_stack, body) =>
      now(() => {
        const t = JSON.parse(body) as Template;
        if (this.o.stack_extra === true) t.Resources.Extra = { Type: "AWS::IAM::User", Properties: {} };
        this.template = t;
        this.stackStatus = "REVIEW_IN_PROGRESS";
        return { id: `arn:aws:cloudformation:${REGION}:${HUB}:changeSet/create/1`, stack_id: this.stackId };
      }),
    describeChangeSet: () =>
      now(() => ({
        status: "CREATE_COMPLETE",
        rows: Object.entries(this.template?.Resources ?? {}).map(([logical, x]) => ({
          logical,
          type: x.Type,
          action: "Add",
        })),
      })),
    deleteChangeSet: () =>
      now(() => {
        this.template = null;
      }),
    executeChangeSet: () =>
      now(() => {
        const res = this.template?.Resources as Record<string, { Type: string; Properties: Record<string, unknown> }>;
        const b = res.DecoyBoundary?.Properties as { ManagedPolicyName: string; Path: string };
        const c = res.DrillCaller?.Properties as {
          RoleName: string;
          Path: string;
          Policies: { PolicyDocument: PolicyDoc }[];
        };
        const cfn = { type: "AssumedRole", arn: LAUNCHER_SESSION, invokedBy: "cloudformation.amazonaws.com" };
        this.policies.set(this.r.names.boundary_arn, { name: b.ManagedPolicyName, path: b.Path });
        this.event({
          eventName: "CreatePolicy",
          requestID: this.id("req"),
          userIdentity: cfn,
          requestParameters: { policyName: b.ManagedPolicyName, path: b.Path },
        });
        this.roles.set(c.RoleName, {
          path: c.Path,
          boundary: null,
          attached: [],
          inline: c.Policies[0]?.PolicyDocument ?? null,
        });
        this.event({
          eventName: "CreateRole",
          requestID: this.id("req"),
          userIdentity: cfn,
          requestParameters: { roleName: c.RoleName, path: c.Path },
        });
        this.stackStatus = this.o.stack_fails === true ? "ROLLBACK_COMPLETE" : "CREATE_COMPLETE";
        if (this.o.caller_quarantined_at_create === true)
          this.later(60_000, () => this.roles.get(c.RoleName)?.attached.push(DENY_ALL));
        const other = this.o.other_act;
        if (other !== undefined)
          this.later(5 * 60_000, () => {
            const alice = `arn:aws:iam::${HUB}:user/alice`;
            const ev = { eventID: this.uuid(), eventTime: isoS(this.t) };
            const fired = this.fire("user", ev.eventID, alice, null);
            const act = fired.act_hash;
            const requestId = this.id("req");
            this.users.get("alice")?.attached.push(DENY_ALL);
            if (other !== "not_in_ledger") {
              this.seal({
                kind: "standing_fired",
                event: this.ledgerEvent(ev),
                order: ORDER_HASH,
                act_hash: act,
                firing: fired.body,
                expires_at: fired.expires_at,
              });
              this.applied(act, "attach_user_policy", alice, { UserName: "alice", PolicyArn: DENY_ALL }, requestId);
            }
            if (other !== "elsewhere")
              this.event({
                eventName: "AttachUserPolicy",
                requestID: requestId,
                userIdentity: {
                  type: "AssumedRole",
                  arn: ACT_ROLE,
                  sessionContext: { sourceIdentity: `wd-defend-${act.slice(0, 32)}` },
                },
                requestParameters: { userName: "alice", policyArn: DENY_ALL },
              });
          });
      }),
    status: (id) => now(() => (id === this.stackId ? this.stackStatus : null)),
    resources: (id) =>
      now(() => {
        if (id !== this.stackId || this.stackStatus === null || this.stackStatus === "DELETE_COMPLETE") return [];
        return [
          ...(this.policies.has(this.r.names.boundary_arn)
            ? [{ logical: "DecoyBoundary", type: "AWS::IAM::ManagedPolicy", physical: this.r.names.boundary_arn }]
            : []),
          ...(this.roles.has(this.r.names.caller_role)
            ? [{ logical: "DrillCaller", type: "AWS::IAM::Role", physical: this.r.names.caller_role }]
            : []),
          ...(this.o.stack_holds_extra === true
            ? [{ logical: "Extra", type: "AWS::IAM::User", physical: "alice" }]
            : []),
        ];
      }),
    deleteStack: () =>
      now(() => {
        // A stack still in review holds nothing: deleting it deletes no resource.
        if (this.stackStatus === "REVIEW_IN_PROGRESS" && this.template === null) {
          this.stackStatus = "DELETE_COMPLETE";
          return;
        }
        const role = this.roles.get(this.r.names.caller_role);
        if (role !== undefined && role.attached.length > 0) {
          this.stackStatus = "DELETE_FAILED";
          return;
        }
        const cfn = { type: "AssumedRole", arn: LAUNCHER_SESSION, invokedBy: "cloudformation.amazonaws.com" };
        this.roles.delete(this.r.names.caller_role);
        this.event({
          eventName: "DeleteRole",
          requestID: this.id("req"),
          userIdentity: cfn,
          requestParameters: { roleName: this.r.names.caller_role },
        });
        this.policies.delete(this.r.names.boundary_arn);
        this.event({
          eventName: "DeletePolicy",
          requestID: this.id("req"),
          userIdentity: cfn,
          requestParameters: { policyArn: this.r.names.boundary_arn },
        });
        this.stackStatus = "DELETE_COMPLETE";
      }),
  };

  assume(session: string): Promise<CallerSession> {
    return now(() => {
      if (!this.roles.has(this.r.names.caller_role)) throw new Error("no caller to assume");
      return this.session(session);
    });
  }

  probe(key: { id: string; secret: string }): Promise<string | null> {
    return now(() => {
      for (const u of this.users.values()) {
        const k = u.keys.find((x) => x.id === key.id);
        if (k !== undefined)
          return k.secret !== key.secret || k.status === "Inactive" ? "InvalidClientTokenId" : "AccessDenied";
      }
      return "InvalidClientTokenId";
    });
  }

  /** The person's own session: no policy of the drill's applies to it, the organisation's hold does. */
  readonly observer: ObserverPort = {
    keys: (user) => now(() => this.users.get(user)?.keys.map((k) => ({ id: k.id, status: k.status })) ?? "gone"),
    policies: (kind, name) =>
      now(() => {
        const x = kind === "user" ? this.users.get(name) : this.roles.get(name);
        return x === undefined ? "gone" : { attached: [...x.attached], boundary: x.boundary };
      }),
    trust: (name) =>
      now(() => {
        const ro = this.roles.get(name);
        if (ro?.trust === undefined) throw new Error("NoSuchEntity");
        return ro.trust;
      }),
    list: (kind, path) =>
      now(() => {
        const iam = `arn:aws:iam::${HUB}`;
        if (kind === "users")
          return [...this.users]
            .filter(([, u]) => u.path.startsWith(path))
            .map(([n, u]) => ({ name: n, arn: `${iam}:user${u.path}${n}` }));
        if (kind === "roles")
          return [...this.roles]
            .filter(([, r]) => r.path.startsWith(path))
            .map(([n, r]) => ({ name: n, arn: `${iam}:role${r.path}${n}` }));
        return [...this.policies.entries()]
          .filter(([, p]) => p.path.startsWith(path))
          .map(([arn, p]) => ({ name: p.name, arn }));
      }),
    deleteKey: (user, id) =>
      now(() => {
        const u = this.users.get(user);
        const requestId = this.id("req");
        if (u === undefined || !u.keys.some((k) => k.id === id))
          return { ok: false, request_id: requestId, code: "NoSuchEntity", message: "" };
        if (this.o.hold_refuses_key_delete === true && u.attached.includes(DENY_ALL)) {
          const message = `User: ${LAUNCHER_SESSION} is not authorized to perform: iam:DeleteAccessKey on resource: user ${user} with an explicit deny in a service control policy`;
          this.event({
            eventName: "DeleteAccessKey",
            requestID: requestId,
            errorCode: "AccessDenied",
            userIdentity: { arn: LAUNCHER_SESSION },
            requestParameters: { userName: user, accessKeyId: id },
          });
          return { ok: false, request_id: requestId, code: "AccessDenied", message };
        }
        u.keys = u.keys.filter((k) => k.id !== id);
        this.event({
          eventName: "DeleteAccessKey",
          requestID: requestId,
          userIdentity: { arn: LAUNCHER_SESSION },
          requestParameters: { userName: user, accessKeyId: id },
        });
        return { ok: true, request_id: requestId, value: {} };
      }),
    deleteUser: (name) =>
      now(() => {
        const u = this.users.get(name);
        const requestId = this.id("req");
        if (u === undefined) return { ok: false, request_id: requestId, code: "NoSuchEntity", message: "" };
        if (u.keys.length > 0 || u.attached.length > 0)
          return { ok: false, request_id: requestId, code: "DeleteConflict", message: "" };
        this.users.delete(name);
        this.event({
          eventName: "DeleteUser",
          requestID: requestId,
          userIdentity: { arn: LAUNCHER_SESSION },
          requestParameters: { userName: name },
        });
        return { ok: true, request_id: requestId, value: {} };
      }),
    deleteRole: (name) =>
      now(() => {
        const ro = this.roles.get(name);
        const requestId = this.id("req");
        if (ro === undefined) return { ok: false, request_id: requestId, code: "NoSuchEntity", message: "" };
        if (ro.attached.length > 0) return { ok: false, request_id: requestId, code: "DeleteConflict", message: "" };
        this.roles.delete(name);
        this.event({
          eventName: "DeleteRole",
          requestID: requestId,
          userIdentity: { arn: LAUNCHER_SESSION },
          requestParameters: { roleName: name },
        });
        return { ok: true, request_id: requestId, value: {} };
      }),
  };

  /** The caller plan, once the first move is in: a person signs, and after the hold Warden's write lands. */
  arm(): void {
    const plan = this.o.caller_plan;
    if (plan == null) return;
    const start = this.t;
    this.queue.push({
      at: start + plan.sign_after_s * 1000,
      n: this.n++,
      fn: () => {
        // A keeper's signed act against the caller: the recorded request, retargeted (the ledger reads its shape).
        const text = (JSON.parse(readFileSync(VECTOR, "utf8")) as { text: string }).text
          .replaceAll("444455556666", HUB)
          .replaceAll(`arn:aws:iam::${HUB}:role/ci-deployer`, this.r.names.caller_role_arn);
        const request = JSON.parse(text) as Obj;
        const act = actHash(canon(request.body as Obj));
        this.seal({
          kind: "accepted",
          act_hash: act,
          request,
          matches_suggestion: false,
          expires_at: isoS(this.t + (plan.hold_s + 3600) * 1000),
        });
        this.acts.set(this.r.names.caller_role_arn, act);
        this.later(plan.hold_s * 1000, () =>
          this.actWrite(act, "role", this.r.names.caller_role_arn, this.r.names.caller_role),
        );
      },
    });
  }

  // ---- RecordPorts ----

  private window<T>(xs: readonly T[], at: (x: T) => string, from: number, to: number): Read<T> {
    return { read_at: isoS(this.t), items: xs.filter((x) => Date.parse(at(x)) >= from && Date.parse(at(x)) <= to) };
  }
  /**
   * One Region's event history, as CloudTrail keeps it: IAM's and STS's events only in the global Region, every other
   * service's in the Region it ran in.
   */
  lookup(region: string, q: TrailQuery, from: number, to: number): Promise<readonly TrailEvent[]> {
    return now(() => {
      if (this.o.trail_unread === true) throw new Error("LookupEvents was throttled");
      const regionOf = (e: TrailEvent): string =>
        e.eventSource === "iam.amazonaws.com" || e.eventSource === "sts.amazonaws.com" ? GLOBAL : REGION;
      const at = (e: TrailEvent): number => Date.parse(e.eventTime);
      return this.trailLog.filter(
        (e) =>
          regionOf(e) === region &&
          at(e) >= from &&
          at(e) <= to &&
          (q.key === "EventSource" ? e.eventSource === q.value : e.readOnly !== true),
      );
    });
  }
  trail(from: number, to: number): Promise<Read<TrailEvent>> {
    return readTrail(this, PARTITION, [REGION], from, to);
  }
  findings(from: number, to: number): Promise<Read<FindingRec>> {
    return now(() => {
      return this.window(this.findingLog, (f) => f.posted_at, from, to);
    });
  }
  defend(): Promise<Read<Json>> {
    return now(() => ({ read_at: isoS(this.t), items: [...this.chain] as unknown as Json[] }));
  }
  notices(from: number, to: number): Promise<Read<NoticeRec>> {
    return now(() => {
      return this.window(this.noticeLog, (x) => x.sent_at, from, to);
    });
  }
}
