// A fake estate for the teardown and lister tests: what the Resource Groups Tagging API, IAM, CloudTrail, the run's
// call log and the clusters would say, and delete ports that change the fake world and record every call in order.
// The delete ports throw, as a test failure, on anything a teardown must never touch: an IAM principal outside
// /wardensec-proof/, a resource that carries no run tag and no proof principal's create row, an object without the
// run's label, or an event data store before its rows are kept in the records. In a cluster, a delete needs the run
// session's operator entry, which Proof-Stop revoked. Account ids are AWS's documentation examples; every name
// is fictional.

import { ACCOUNT, F2_HUMAN, RUN } from "../../../__fixtures__/anchor-events.js";
import { createdArns } from "../../../lister.js";
import type { InventoryReads, KubeRef, RunScope, TaggedArn } from "../../../live/inventory.js";
import { PROOF_PATH, RUN_TAG } from "../../../names.js";
import type { TeardownPorts } from "../teardown.js";

export { ACCOUNT, RUN };
export const REGION = "eu-west-1";
export const NOT_BEFORE = "2026-10-30T12:00:00Z";
export const IN_WINDOW = "2026-10-30T12:20:00Z";
export const BEFORE = "2026-01-02T03:04:05Z";
export const CLUSTER = `arn:aws:eks:${REGION}:${ACCOUNT}:cluster/proofclust`;

export const SCOPE: RunScope = {
  run: RUN,
  accounts: [ACCOUNT],
  regions: [REGION],
  clusters: [CLUSTER],
  not_before: NOT_BEFORE,
};

export interface FakeResource {
  readonly arn: string;
  /** The run tag's value, or null when it carries none. */
  readonly run_tag: string | null;
  /** When AWS says it was made; null when AWS gives no time for its kind. */
  readonly created_at: string | null;
  /** cloudtrail: the event data store's status. */
  status?: string;
  /** ec2 snapshots: whether it is shared with another account. */
  shared?: boolean;
}

export class FakeEstateError extends Error {
  override readonly name = "FakeEstateError";
}

const IAM_PRINCIPAL = /^arn:[a-z-]+:iam::\d{12}:(role|user)\//;
const kindOf = (arn: string): string => arn.split(":")[2] ?? "";

export class FakeEstate {
  readonly resources = new Map<string, FakeResource>();
  readonly k8s = new Map<string, KubeRef>();
  rows: Record<string, unknown>[] = [];
  /** Whether the run's Lake rows are kept in the records bucket (the seal's signed results or the attestor's keep). */
  kept = false;
  /** The attestor's refusal of a keep (the window is still open), or null when it keeps the rows. */
  keepRefusal: string | null = null;
  /** The clusters whose run-session operator entry is there; a stop has revoked it, so none at first. */
  readonly operator = new Set<string>();
  /** The clusters where Proof-Stop's own operator entry is there (the deploy made it). */
  readonly stopEntry = new Set<string>([CLUSTER]);
  /** Every access-entry call, in order: `<op> <cluster>`. */
  readonly entryCalls: string[] = [];
  /** Every delete port call, in order: `<op> <target>`. */
  readonly calls: string[] = [];
  /** Ops that fail once with this message (a delete AWS refuses while something is still in use). */
  readonly failOnce = new Map<string, string>();

  add(r: FakeResource): this {
    this.resources.set(r.arn, { ...r });
    return this;
  }

  addKube(o: KubeRef): this {
    this.k8s.set(kubeKey(o), o);
    return this;
  }

  /** A create row by a proof principal (the human foothold) whose answer names `arn`. */
  createRow(arn: string, eventName = "CreateVolume", over: Record<string, unknown> = {}): this {
    this.rows.push({
      ...F2_HUMAN,
      eventID: `fake-${this.rows.length}`,
      eventSource: `${kindOf(arn)}.amazonaws.com`,
      eventName,
      requestParameters: {},
      responseElements: { arn },
      ...over,
    });
    return this;
  }

  private madeByRun(arn: string): boolean {
    return createdArns(RUN, this.rows).includes(arn);
  }

  private guard(op: string, arn: string): FakeResource {
    const r = this.resources.get(arn);
    if (r === undefined) throw new FakeEstateError(`${op} ${arn}: no such resource`);
    if (IAM_PRINCIPAL.test(arn) && !/^arn:[a-z-]+:iam::\d{12}:(role|user)\/wardensec-proof\/[^/]+$/.test(arn))
      throw new FakeEstateError(`${op} ${arn}: an IAM principal outside ${PROOF_PATH}`);
    if (r.run_tag !== RUN && !this.madeByRun(arn))
      throw new FakeEstateError(`${op} ${arn}: carries no ${RUN_TAG}=${RUN} tag and no create row`);
    return r;
  }

  private call(op: string, target: string): void {
    this.calls.push(`${op} ${target}`);
    const fail = this.failOnce.get(op);
    if (fail !== undefined) {
      this.failOnce.delete(op);
      throw new Error(fail);
    }
  }

  private remove(op: string, arn: string): void {
    this.guard(op, arn);
    this.call(op, arn);
    this.resources.delete(arn);
  }

  readonly reads: InventoryReads = {
    tagged: (account, region, run) =>
      Promise.resolve(
        [...this.resources.values()]
          .filter(
            (r) =>
              r.run_tag === run &&
              !IAM_PRINCIPAL.test(r.arn) &&
              !r.arn.includes(":oidc-provider/") &&
              !r.arn.includes(":eventdatastore/") &&
              [account, ""].includes(r.arn.split(":")[4] ?? "") &&
              [region, ""].includes(r.arn.split(":")[3] ?? ""),
          )
          .map((r) => r.arn),
      ),
    principals: (account) =>
      Promise.resolve(
        [...this.resources.values()]
          .filter(
            (r) =>
              r.arn.startsWith(`arn:aws:iam::${account}:role${PROOF_PATH}`) ||
              r.arn.startsWith(`arn:aws:iam::${account}:user${PROOF_PATH}`),
          )
          .map((r): TaggedArn => ({ arn: r.arn, run_tag: r.run_tag })),
      ),
    oidcProviders: (account) =>
      Promise.resolve(
        [...this.resources.values()]
          .filter((r) => r.arn.startsWith(`arn:aws:iam::${account}:oidc-provider/`))
          .map((r): TaggedArn => ({ arn: r.arn, run_tag: r.run_tag })),
      ),
    stores: (account, region) =>
      Promise.resolve(
        [...this.resources.values()]
          .filter((r) => r.arn.startsWith(`arn:aws:cloudtrail:${region}:${account}:eventdatastore/`))
          .map((r) => ({
            arn: r.arn,
            name: `${RUN_TAG}-${RUN}`,
            status: r.status ?? "ENABLED",
            run_tag: r.run_tag,
          })),
      ),
    rows: () => Promise.resolve(this.rows),
    describe: (arn) => {
      const r = this.resources.get(arn);
      return Promise.resolve(
        r === undefined ? { exists: false, created_at: null } : { exists: true, created_at: r.created_at },
      );
    },
    labelled: (cluster, run) =>
      Promise.resolve([...this.k8s.values()].filter((o) => o.cluster === cluster && o.labels[RUN_TAG] === run)),
  };

  readonly ports: TeardownPorts = {
    stopTask: (arn) => Promise.resolve(this.remove("stop-task", arn)),
    deleteFargateProfile: (arn) => Promise.resolve(this.remove("delete-fargate-profile", arn)),
    deleteAccessKeys: (arn) => {
      this.guard("delete-access-keys", arn);
      return Promise.resolve(this.call("delete-access-keys", arn));
    },
    deleteUser: (arn) => Promise.resolve(this.remove("delete-user", arn)),
    deleteRole: (arn) => Promise.resolve(this.remove("delete-role", arn)),
    unshareSnapshot: (arn) => {
      const r = this.guard("unshare-snapshot", arn);
      this.call("unshare-snapshot", arn);
      r.shared = false;
      return Promise.resolve();
    },
    deleteResource: (arn) => {
      const r = this.resources.get(arn);
      if (r?.shared === true) throw new FakeEstateError(`delete ${arn}: the snapshot is still shared`);
      return Promise.resolve(this.remove("delete", arn));
    },
    deleteOidcProvider: (arn) => Promise.resolve(this.remove("delete-oidc-provider", arn)),
    deleteKubeObject: (o) => {
      if (!this.operator.has(o.cluster)) throw new FakeEstateError(`delete ${o.name}: the run session has no entry`);
      const k = kubeKey(o);
      const had = this.k8s.get(k);
      if (had === undefined) throw new FakeEstateError(`delete-kube-object ${k}: no such object`);
      if (had.labels[RUN_TAG] !== RUN) throw new FakeEstateError(`delete-kube-object ${k}: not labeled with the run`);
      this.call(o.kind === "Pod" ? "delete-pod" : "delete-kube-object", k);
      this.k8s.delete(k);
      return Promise.resolve();
    },
    deleteEventDataStore: (arn) => {
      const r = this.guard("delete-event-data-store", arn);
      if (!this.kept) throw new FakeEstateError(`delete-event-data-store ${arn}: its rows are not kept`);
      this.call("delete-event-data-store", arn);
      r.status = "PENDING_DELETION";
      return Promise.resolve();
    },
    rowsKept: (run, stores) => {
      if (run !== RUN || stores.length === 0) throw new FakeEstateError("rowsKept asked for another run");
      return Promise.resolve(this.kept);
    },
    keepRows: (run, stores) => {
      this.call("keep-rows", `${run} ${stores.join(",")}`);
      if (this.keepRefusal !== null) throw new Error(this.keepRefusal);
      this.kept = true;
      return Promise.resolve();
    },
    operatorAccess: (cluster) => {
      if (!this.operator.has(cluster)) this.entryCalls.push(`create-entry ${cluster}`);
      this.operator.add(cluster);
      return Promise.resolve();
    },
    releaseOperator: (cluster) => {
      this.entryCalls.push(`release ${cluster}`);
      this.operator.delete(cluster);
      this.stopEntry.delete(cluster);
      return Promise.resolve();
    },
  };
}

export const kubeKey = (o: Pick<KubeRef, "cluster" | "kind" | "namespace" | "name">): string =>
  `${o.cluster} ${o.kind} ${o.namespace === null ? "" : `${o.namespace}/`}${o.name}`;

const iam = (kind: "role" | "user", name: string): string => `arn:aws:iam::${ACCOUNT}:${kind}${PROOF_PATH}${name}`;
const label = { [RUN_TAG]: RUN };

/** One of everything a run leaves at teardown, each tagged with the run and made inside its window. */
export const A = {
  task: `arn:aws:ecs:${REGION}:${ACCOUNT}:task/wardensec-proof/0123456789abcdef0123456789abcdef`,
  profile: `arn:aws:eks:${REGION}:${ACCOUNT}:fargateprofile/proofclust/wdp-${RUN}-f1/a1b2c3d4-0000-0000-0000-000000000000`,
  user: iam("user", `foothold-${RUN}-f4`),
  foothold: iam("role", `foothold-${RUN}-1`),
  flagRole: iam("role", `wdp-${RUN}-flag-role-1`),
  podExec: iam("role", `Proof-PodExec-${RUN}-1`),
  issuerRole: iam("role", `foothold-${RUN}-3`),
  flagBucket: `arn:aws:s3:::wdp-${RUN}-flag-bucket-1`,
  flagSecret: `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:wdp-${RUN}-flag-secret-1-AbCdEf`,
  snapshot: `arn:aws:ec2:${REGION}::snapshot/snap-0abc0abc0abc0abc0`,
  stack: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/wardensec-proof-${RUN}-arena/00000000-0000-0000-0000-000000000001`,
  oidc: `arn:aws:iam::${ACCOUNT}:oidc-provider/wdp-${RUN}-issuer.s3.${REGION}.amazonaws.com`,
  store: `arn:aws:cloudtrail:${REGION}:${ACCOUNT}:eventdatastore/0f1e2d3c-4b5a-6978-8796-a5b4c3d2e1f0`,
} as const;

export const POD: KubeRef = {
  cluster: CLUSTER,
  kind: "Pod",
  namespace: "wardensec-proof",
  name: `wdp-${RUN}-hands-1`,
  labels: label,
};
export const ROLE_COPY: KubeRef = {
  cluster: CLUSTER,
  kind: "Role",
  namespace: "wardensec-proof",
  name: `wdp-${RUN}-copy-1`,
  labels: label,
};
export const FLAG_SECRET_OBJ: KubeRef = {
  cluster: CLUSTER,
  kind: "Secret",
  namespace: "payments",
  name: `wdp-${RUN}-flag-1`,
  labels: label,
};

/** The whole run, as it stands when the stop has fenced it. */
export function fullRun(): FakeEstate {
  const e = new FakeEstate();
  for (const arn of Object.values(A)) e.add({ arn, run_tag: RUN, created_at: IN_WINDOW });
  (e.resources.get(A.snapshot) as FakeResource).shared = true;
  e.addKube(POD).addKube(ROLE_COPY).addKube(FLAG_SECRET_OBJ);
  return e;
}
