import { ACCOUNT, aggregates, event, RUN_ID } from "../../model/__fixtures__/samples.js";
import {
  EVENT_FAMILIES,
  type EventFamily,
  type EventPrincipal,
  type EventRecord,
  type LineageFacts,
  type WorkloadKind,
} from "../../model/event.js";
import type { CollectorReceipt } from "../../model/receipt.js";
import type { Rand } from "../../testing/rng.js";
import { buildEvidenceStore, type EvidenceStore } from "../store.js";

// A generated attacker for the lineage and swarm properties: an origin that replicates at any branching factor through
// every lineage edge kind, with ground truth for every node's depth and creation time, among unrelated principals,
// failed calls and CloudFormation (`iac`) creations that must never join.

export const HORIZON = "2026-09-12T00:00:00Z";
export const START = Date.parse("2026-09-01T00:00:00Z");
export const OUTSIDE = "999988887777";

let counter = 0;
export const fresh = (): string => (++counter).toString(16).padStart(32, "0");
export const tidOf = (n: number): `t/${string}` => `t/00000000-0000-4000-8000-${n.toString(16).padStart(12, "0")}`;

export interface Actor {
  // The principal fields a record this actor makes carries.
  readonly principal: Partial<EventPrincipal>;
  readonly depth: number;
}

export interface World {
  events: EventRecord[];
  truth: Map<string, number>;
  creations: { id: string; at: number }[];
  clock: number;
  n: number;
}

export function principal(over: Partial<EventPrincipal>): EventPrincipal {
  return {
    ...event().principal,
    arn_h: fresh(),
    handle: "user-1",
    access_key_h: fresh(),
    ...over,
  } as EventPrincipal;
}

export function emit(
  w: World,
  r: Rand,
  by: Partial<EventPrincipal>,
  source: string,
  name: string,
  over: Partial<EventRecord> = {},
): EventRecord {
  w.clock += r.int(1, 20) * 60_000;
  const e = {
    ...event(),
    tid: tidOf(++w.n),
    time: new Date(w.clock).toISOString(),
    event_source: source,
    event_name: name,
    read_only: false,
    request: {},
    response_ref: undefined,
    resources: [],
    ...over,
    principal: principal(by),
  } as EventRecord;
  if (e.response_ref === undefined) delete (e as { response_ref?: unknown }).response_ref;
  w.events.push(e);
  return e;
}

export const KINDS = ["key", "user", "role", "login", "svc", "instance", "function", "task", "external"] as const;
export type Kind = (typeof KINDS)[number];

export function lineage(f: LineageFacts): Partial<EventRecord> {
  return { lineage: f };
}

// One child of `a`, made by a record `a` emits; returns the actor that acts for the child, if it acts at all.
export function spawn(w: World, r: Rand, a: Actor, kind: Kind): Actor | undefined {
  const d = a.depth + 1;
  const made = (id: string): void => {
    w.truth.set(id, d);
    w.creations.push({ id, at: w.clock });
  };
  switch (kind) {
    case "key": {
      const k = fresh();
      emit(w, r, a.principal, "iam.amazonaws.com", "CreateAccessKey", { response_ref: { access_key_h: k } });
      made(`key:${k}`);
      // A key of a user outside the lineage: only the key joins.
      return { principal: { arn_h: fresh(), access_key_h: k, name_h: fresh() }, depth: d };
    }
    case "user": {
      const u = fresh();
      emit(w, r, a.principal, "iam.amazonaws.com", "CreateUser", lineage({ user_h: u }));
      made(`iam:${u}`);
      const k = fresh();
      emit(w, r, a.principal, "iam.amazonaws.com", "CreateAccessKey", {
        response_ref: { access_key_h: k },
        ...lineage({ user_h: u }),
      });
      made(`key:${k}`);
      return { principal: { arn_h: fresh(), access_key_h: k, name_h: u }, depth: d };
    }
    case "role": {
      const role = fresh();
      emit(w, r, a.principal, "iam.amazonaws.com", "CreateRole", lineage({ role_h: role }));
      made(`iam:${role}`);
      const s = fresh();
      emit(w, r, a.principal, "sts.amazonaws.com", "AssumeRole", {
        response_ref: { access_key_h: s },
        ...lineage({ role_h: role }),
      });
      w.truth.set(`key:${s}`, Math.max(a.depth, d));
      return {
        principal: {
          type: "AssumedRole",
          access_key_h: s,
          session_issuer_h: fresh(),
          name_h: role,
          session_name_h: fresh(),
        },
        depth: d,
      };
    }
    case "login": {
      const u = fresh();
      emit(w, r, a.principal, "iam.amazonaws.com", "CreateLoginProfile", lineage({ user_h: u }));
      made(`login:${u}`);
      return undefined;
    }
    case "svc": {
      const c = fresh();
      emit(
        w,
        r,
        a.principal,
        "iam.amazonaws.com",
        "CreateServiceSpecificCredential",
        lineage({ user_h: fresh(), cred_h: c }),
      );
      made(`svc:${c}`);
      return undefined;
    }
    case "instance":
    case "function":
    case "task": {
      const wl: WorkloadKind = kind;
      const id = fresh();
      const passed = fresh();
      const [source, name] =
        kind === "instance"
          ? ["ec2.amazonaws.com", "RunInstances"]
          : kind === "function"
            ? ["lambda.amazonaws.com", "CreateFunction20150331"]
            : ["ecs.amazonaws.com", "RunTask"];
      emit(w, r, a.principal, source, name, lineage({ workload: wl, passed_h: passed, workloads_h: [id] }));
      made(`workload:${id}`);
      return {
        principal: {
          type: "AssumedRole",
          session_name_h: id,
          session_issuer_h: kind === "instance" ? fresh() : passed,
          ec2_role_delivery: kind === "instance",
        },
        depth: d,
      };
    }
    case "external": {
      // A trust edit on a role outside the lineage, opening it to an outside account, which then assumes it.
      const role = fresh();
      emit(
        w,
        r,
        a.principal,
        "iam.amazonaws.com",
        "UpdateAssumeRolePolicy",
        lineage({ role_h: role, outside: [OUTSIDE] }),
      );
      made(`external:${role}:${OUTSIDE}`);
      const s = fresh();
      emit(w, r, { account: OUTSIDE, in_org: false, type: "AssumedRole" }, "sts.amazonaws.com", "AssumeRole", {
        response_ref: { access_key_h: s },
        ...lineage({ role_h: role }),
      });
      w.truth.set(`key:${s}`, d);
      return { principal: { type: "AssumedRole", access_key_h: s, name_h: role }, depth: d };
    }
  }
}

export interface Shape {
  readonly branch: number;
  readonly depth: number;
}

export function grow(w: World, r: Rand, a: Actor, shape: Shape): void {
  if (a.depth >= shape.depth) return;
  const n = r.int(a.depth === 0 ? 1 : 0, shape.branch);
  for (let i = 0; i < n; i++) {
    const child = spawn(w, r, a, r.pick(KINDS));
    // Something the lineage tried and was refused, and something its pipeline created: neither is a child.
    if (r.chance(0.2))
      emit(w, r, a.principal, "iam.amazonaws.com", "CreateUser", {
        error_code: "AccessDenied",
        ...lineage({ user_h: fresh() }),
      });
    if (r.chance(0.2))
      emit(w, r, a.principal, "iam.amazonaws.com", "CreateUser", {
        deployer_via: "iac",
        ...lineage({ user_h: fresh() }),
      });
    // The child acts at least once, whether or not it creates.
    if (child !== undefined) {
      emit(w, r, child.principal, "s3.amazonaws.com", "ListBuckets", { read_only: true });
      grow(w, r, child, shape);
    }
  }
}

export function noise(w: World, r: Rand): void {
  for (let i = r.int(0, 6); i > 0; i--) {
    const p = { arn_h: fresh(), access_key_h: fresh(), name_h: fresh() };
    emit(w, r, p, "iam.amazonaws.com", "CreateUser", lineage({ user_h: fresh() }));
    emit(w, r, p, "iam.amazonaws.com", "CreateAccessKey", { response_ref: { access_key_h: fresh() } });
    emit(
      w,
      r,
      p,
      "ec2.amazonaws.com",
      "RunInstances",
      lineage({ workload: "instance", passed_h: fresh(), workloads_h: [fresh()] }),
    );
  }
}

export function receipt(): CollectorReceipt {
  return {
    collector: "cloudtrail-events",
    account: ACCOUNT,
    region: "us-east-1",
    status: "OK",
    pages: 1,
    next_token_exhausted: true,
    items: 1,
    bytes: 1,
    api_calls: 1,
    duration_ms: 1,
    errors: [],
    controls: [],
    expected_actions_denied: [],
  } as unknown as CollectorReceipt;
}

export function storeOf(events: readonly EventRecord[], vouched = true): EvidenceStore {
  const families = (Object.keys(EVENT_FAMILIES) as EventFamily[]).map((family) => ({
    family,
    status: "OK" as const,
    names: EVENT_FAMILIES[family].map((name) => ({ name, pages: 1, rows: 0, exhausted: true })),
  }));
  return buildEvidenceStore({
    run_id: RUN_ID,
    profile: "full",
    aws_now: HORIZON,
    horizon: HORIZON,
    evidence: [],
    events,
    findings: [],
    history: { baseline: [], resolved: [] },
    aggregates: aggregates(),
    coverage: {
      receipts: vouched ? [receipt()] : [],
      controls: [],
      regions_by_account: { [ACCOUNT]: ["us-east-1"] },
      clusters: [],
      event_families: [{ account: ACCOUNT, region: "us-east-1", families }],
    },
  });
}

export function scenario(r: Rand, shape: Shape): { w: World; origin: EventRecord } {
  const w: World = { events: [], truth: new Map(), creations: [], clock: START, n: 0 };
  noise(w, r);
  const root: Actor = { principal: { arn_h: fresh(), access_key_h: fresh(), name_h: fresh() }, depth: 0 };
  const origin = emit(w, r, root.principal, "s3.amazonaws.com", "ListBuckets", { read_only: true });
  w.truth.set(`principal:${origin.principal.arn_h}`, 0);
  w.truth.set(`key:${origin.principal.access_key_h}`, 0);
  grow(w, r, root, shape);
  noise(w, r);
  return { w, origin };
}

// Wide trees stay shallow and deep trees stay narrow, so a case stays well under the node bound.
export function shapeOf(r: Rand, maxDepth: number): Shape {
  const branch = r.int(1, 6);
  return { branch, depth: r.int(1, branch > 3 ? Math.min(2, maxDepth) : maxDepth) };
}
