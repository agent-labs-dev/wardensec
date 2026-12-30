import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { canon } from "../../authority/kernel/canon.js";
import { fold } from "../../authority/kernel/fold.js";
import { removalStackDigest } from "../../authority/kernel/kinds/removal-stacks.js";
import { AwsError, type HttpRequest, type HttpResponse, TransportError } from "../../awslite/http.js";
import { readRetirePreview, retirePreviewKey } from "../../footprint/retire-preview.js";
import {
  APPLIER_STACK,
  BASE_DEPLOY_STACK,
  BOUNDARIES_STACK,
  RELEASE_FOUNDATION_STACK,
  RELEASE_STACK,
  SIGN_IN_STACK,
  STACK_NAMES,
} from "../../install/contract.js";
import {
  DEPLOY_POLICY_COUNT,
  deployPolicyArns,
  markerKey,
  markerValue,
  type StackRef,
  windowPolicySets,
} from "../../install/deploy-window.js";
import {
  FUSE_GRACE_SECONDS,
  fuseDocumentText,
  LEASE_TTL_SECONDS,
  parseFuseDocument,
} from "../../install/deploy-window-fuse.js";
import { KUBE_KINDS, type KubeKind, objectPath } from "../../install/kube/address.js";
import { CLUSTER_KEY } from "../../install/kube/cluster-record.js";
import { stackEvidence } from "../../install/removal-evidence.js";
import { signedRunRef, stackRows } from "../../install/removal-stack-binding.js";
import { removalToken, UNINSTALL_STACKS } from "../../install/removal-target.js";
import { retirementSubmission } from "../../install/retirement-manifest.js";
import {
  serialEstateDigest,
  serialPhysicalRole,
  serialRoleArn,
  serialRoleIntent,
  serialRunId,
} from "../../install/serial-window-authority.js";
import { closeJournalBytes, encodeInitialVersion, windowCloseDigest } from "../../install/window-close-wire.js";
import { lineStdout } from "../../obs/line.js";
import { FIXTURE_ROOT_1 } from "../../release/__fixtures__/root-1.js";
import { resumeSerialRemoval } from "../../setup/__fixtures__/resume-serial-removal.js";
import { Bucket as S3Bucket, s3Error } from "../../testing/__fixtures__/awslite-bucket.js";
import { iso, keeperId } from "../../testing/authority-ledger.js";
import { ACCOUNT, CONTEXT, ENV, HeadWorld, REGION, startingValues } from "../__fixtures__/head-world.js";
import { invokeGate } from "../handler.js";
import { WRITER_CLASSES } from "./freeze-attempt.js";
import { RETIRE_BATCH_PAUSED, RETIRE_STACK_ORDER, type RetireResponse } from "./index.js";

/** Every policy a window attaches: the six grants and the hosting's fuse. */
const WINDOW_POLICY_COUNT = DEPLOY_POLICY_COUNT + 1;

// (wiring audit 2): the retire functions as handler.ts runs them, over retire/wiring.ts's production composition and
// recorded AWS answers, never createRetire with stub ports. The ledger is real signed records (genesis and one keeper's
// install.decommission past its 1-hour solo lock); the head's retire reads the hub role's commitment tags; its kube
// half never reaches IAM (outside its VPC placement) and folds the same ledger with the commitments the head passed;
// the cluster is a recorded API server at the endpoint the head's bell wrote to gate/cluster.json from
// eks:DescribeCluster.
//
// - stacks before the namespace is gone, and the store before the hub stacks are, are refused out of order;
// - the head's production ports answer every step ok, in order (cluster, stacks, store), and the kube half asks IAM
//   nothing (this test's subject changed with: before it, the kube half failed closed here);
// - a forged commitment folds as a mismatch, and a kube request without commitments is refused, deleting nothing;
// - no step acts before the decommission is in force.

const MIN = 60_000;
const DAY = 24 * 60 * MIN;
const PEM = Buffer.from("-----BEGIN CERTIFICATE-----\nMIIBfakeCA==\n-----END CERTIFICATE-----\n").toString("base64");
const KUBE_HOST = "abcdef0123456789.gr7.eu-west-1.eks.amazonaws.com";
const REPOS = ["wardensec/abcd2345/wardensec", "wardensec/abcd2345/charts/wardensec"];

beforeEach(() => {
  lineStdout.write = null;
  vi.spyOn(process.stdout, "write").mockImplementation(() => true);
});
afterEach(() => vi.restoreAllMocks());

/** A recorded API server: the chart's objects by path, a LIST by collection, a DELETE by object. */
class Cluster {
  readonly objects = new Map<
    string,
    { apiVersion: string; kind: KubeKind; metadata: Record<string, unknown>; spec?: Record<string, unknown> }
  >();
  readonly approved: string[] = [];
  readonly calls: string[] = [];
  add(kind: KubeKind, name: string) {
    const namespace = KUBE_KINDS[kind].namespaced ? "wardensec" : null;
    const apiVersion = KUBE_KINDS[kind].apiVersion;
    const path = objectPath({ apiVersion, kind, namespace, name });
    this.objects.set(path, {
      apiVersion,
      kind,
      ...(kind === "Deployment" ? { spec: { replicas: 1 } } : kind === "CronJob" ? { spec: { suspend: false } } : {}),
      metadata: {
        name,
        ...(namespace === null ? {} : { namespace }),
        uid: String(this.objects.size + 1),
        resourceVersion: "1",
        creationTimestamp: "2020-01-01T00:00:00Z",
        labels: { "wardensec.ai/install-id": ENV.INSTALL_ID, "app.kubernetes.io/part-of": "wardensec" },
      },
    });
    if (namespace === "wardensec")
      this.approved.push(
        `${ENV.CLUSTER_ARN.split("/").at(-1)}/${kind}/${namespace ?? ""}/${name}/${this.objects.size}`,
      );
  }
  readonly transport = (req: HttpRequest): Promise<HttpResponse> => {
    this.calls.push(`${req.method} ${req.path}`);
    const ok = (status: number, body: unknown = {}) =>
      Promise.resolve({ status, headers: {}, body: Buffer.from(JSON.stringify(body)) } as HttpResponse);
    const discovery = Object.values(KUBE_KINDS);
    if (req.method === "GET") {
      if (req.path === "/apis") {
        const versions = [...new Set(discovery.map((spec) => spec.apiVersion))].filter((v) => v.includes("/"));
        return ok(200, {
          groups: versions.map((groupVersion) => {
            const [name, version] = groupVersion.split("/");
            return { name, versions: [{ groupVersion, version }] };
          }),
        });
      }
      if (/^\/api\/v1$|^\/apis\/[^/]+\/[^/]+$/.test(req.path)) {
        const apiVersion = req.path.replace(/^\/apis?\//, "");
        return ok(200, {
          resources: discovery
            .filter((spec) => spec.apiVersion === apiVersion)
            .map((spec) => ({ name: spec.plural, namespaced: spec.namespaced, verbs: ["list"] })),
        });
      }
      const object = this.objects.get(req.path);
      if (object !== undefined) return ok(200, object);
      if (/\/namespaces\/wardensec\/[^/]+$/.test(req.path)) {
        const items = [...this.objects].filter(([path]) => path.startsWith(`${req.path}/`)).map(([, item]) => item);
        return ok(200, {
          apiVersion: "meta.k8s.io/v1",
          kind: "PartialObjectMetadataList",
          items: items.length ? items : null,
          metadata: { resourceVersion: "17" },
        });
      }
      return ok(404, {
        kind: "Status",
        reason: "NotFound",
        details: {
          name: req.path.split("/").at(-1),
          kind: req.path.split("/").at(-2),
          ...(req.path.startsWith("/apis/") ? { group: req.path.split("/")[2] } : {}),
        },
      });
    }
    if (req.method === "PATCH") {
      const object = this.objects.get(req.path.replace(/\/scale$/, ""));
      if (!object?.spec) return ok(404);
      expect(JSON.parse(req.body.toString()).slice(0, 2)).toEqual([
        { op: "test", path: "/metadata/uid", value: object.metadata.uid },
        { op: "test", path: "/metadata/resourceVersion", value: object.metadata.resourceVersion },
      ]);
      if (object.kind === "Deployment") object.spec.replicas = 0;
      else object.spec.suspend = true;
      return ok(200, object);
    }
    const object = this.objects.get(req.path);
    if (object === undefined) return ok(404);
    expect(JSON.parse(req.body.toString())).toMatchObject({
      preconditions: { uid: object.metadata.uid, resourceVersion: object.metadata.resourceVersion },
    });
    if (req.path === "/api/v1/namespaces/wardensec") throw new Error("namespace deletion is forbidden");
    this.objects.delete(req.path);
    return ok(200);
  };
}

function world(
  hosting: "eks" | "ecs" = "eks",
  failedAtPreview?: "defend" | "memberDefend",
  clusters: Record<string, string> = {},
  administrator = false,
) {
  const env = hosting === "ecs" ? { ...ENV, HOSTING: "ecs" } : ENV;
  const w = new HeadWorld();
  if (hosting === "ecs") w.deployTags.set("wardensec:hosting", "ecs");
  const retryStore = new S3Bucket(`wardensec-state-${ACCOUNT}-${ENV.INSTALL_ID}`, REGION);
  for (const s of ["hub", "edge", "address", "gate"] as const) w.stack(s, startingValues(s));
  w.stack("hubGlobal" as never, {});
  const global = w.stacks.get(STACK_NAMES.hubGlobal) as { region?: string; id: string };
  global.region = "us-east-1";
  global.id = global.id.replace(`:${REGION}:`, ":us-east-1:");
  w.stack((hosting === "ecs" ? "runtime" : "cluster") as never, {});
  w.stack("base" as never, {});
  if (failedAtPreview) {
    w.stack(failedAtPreview, {});
    const failed = w.stacks.get(STACK_NAMES[failedAtPreview]);
    if (failed) failed.status = "ROLLBACK_COMPLETE";
  }
  const base = w.stacks.get(STACK_NAMES.base);
  if (base) base.tags = { "wardensec:install": ENV.INSTALL_ID };
  for (const [name, region] of Object.entries(clusters)) {
    w.stacks.set(name, {
      region,
      id: `arn:aws:cloudformation:${region}:${ACCOUNT}:stack/${name}/00000000-0000-0000-0000-000000000001`,
      status: "CREATE_COMPLETE",
      params: { ClusterName: name.slice("wardensec-defend-cluster-".length) },
      outputs: {},
      created: "2026-09-01T10:00:00Z",
    });
  }
  const targets = Object.fromEntries(
    [...Object.keys(clusters), ...RETIRE_STACK_ORDER].map((name) => {
      const stack = w.stacks.get(name);
      if (stack !== undefined) {
        stack.tags = { "wardensec:install": ENV.INSTALL_ID };
        stack.role = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
      }
      return [name, stack?.id ?? null];
    }),
  );
  if (administrator) {
    for (const name of [
      APPLIER_STACK,
      RELEASE_STACK,
      BASE_DEPLOY_STACK,
      BOUNDARIES_STACK,
      SIGN_IN_STACK,
      RELEASE_FOUNDATION_STACK,
    ]) {
      w.stacks.set(name, {
        region: REGION,
        id: `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${name}/00000000-0000-0000-0000-000000000001`,
        status: "CREATE_COMPLETE",
        params: { InstallId: ENV.INSTALL_ID },
        outputs: {},
      });
    }
  }
  const regional = Object.entries(clusters).filter(([name]) => name.startsWith("wardensec-member-audit-"));
  const hub = w.stacks.get(STACK_NAMES.hub);
  if (hub && regional.length) hub.params.RegionalAuditRegions = regional.map(([, region]) => region).join(",");
  const signedStacks = () => {
    const rows = stackRows(
      Object.fromEntries(
        [...UNINSTALL_STACKS, ...Object.keys(clusters)].map((name) => [name, w.stacks.get(name)?.id ?? null]),
      ),
      REGION,
    );
    return { stack_targets: rows, stack_digest: removalStackDigest(rows) };
  };
  // The regional handoff re-reads the signed scope at every write. Keep the founding snapshot
  // to the install identity, owner and scope. The decommission still signs every stack target.
  const scopeParams = new Set([
    "GenesisCommitment",
    "OwnerEmail",
    "HomeRegion",
    "Hosting",
    "ClusterName",
    "InstallId",
    "RegionalAuditRegions",
  ]);
  w.genesis({
    license: false,
    snapshot:
      regional.length === 0
        ? undefined
        : (params) => params.filter((p) => scopeParams.has((p as { name: string }).name)),
  });
  const decommission = w.L.put(
    "install.decommission",
    keeperId(1),
    {
      release_sha256: w.rel.sha,
      reason: "retire",
      not_before: iso(w.L.t),
      expires: iso(w.L.t + 5 * DAY),
      ...signedStacks(),
    },
    { key: w.k },
  );
  w.syncLedger();
  // The cluster as EKS describes it: the head's bell writes gate/cluster.json from this (cluster-endpoint.ts).
  w.eksLive = { endpoint: `https://${KUBE_HOST.toUpperCase()}`, caData: PEM };
  const cluster = new Cluster();
  cluster.add("Namespace", "wardensec");
  cluster.add("Deployment", "wardensec-console");
  cluster.add("ConfigMap", "wardensec-config-0123456789abcdef");
  cluster.add("Role", "retire");
  cluster.add("RoleBinding", "retire");
  for (const n of ["wardensec-gate", "wardensec-retire"]) cluster.add("ClusterRoleBinding", n);
  cluster.add("ValidatingAdmissionPolicy", "wardensec-guard");
  const images = new Map<string, string[]>([[REPOS[0] as string, [`sha256:${"1".repeat(64)}`]]]);
  let inKube = false;
  const at = w.L.t + (administrator ? 2 : 3) * DAY + 10 * MIN;
  /** The clock a clocked run reads and its sleeps move; an unclocked run reads `at` and sleeps no time. */
  const clock = { t: at };
  const tokenRef = signedRunRef(fold(w.L.input(), w.L.now(3 * DAY + 10 * MIN)).install_records.decommissions[0]);
  const hooks = (clocked = false) => {
    w.release.clock = () => clock.t;
    return {
      transport,
      kubeTransport: (endpoint: { host: string }) => {
        expect(endpoint.host).toBe(KUBE_HOST);
        return cluster.transport;
      },
      now: () => clock.t,
      sleep: clocked
        ? (ms: number) => {
            clock.t += ms;
            return Promise.resolve();
          }
        : () => Promise.resolve(),
    };
  };
  const deletes: string[] = [];
  const loseDelete = new Set<string>();
  const gone = new Map<string, NonNullable<ReturnType<typeof w.stacks.get>>>();
  const nameOf = (selector: string) => selector.split("/").at(1) ?? selector;
  const expose = (s: NonNullable<ReturnType<typeof w.stacks.get>>, name: string) =>
    `<StackId>${s.id}</StackId><StackName>${name}</StackName><StackStatus>${s.status}</StackStatus><CreationTime>2026-10-01T00:00:00Z</CreationTime><EnableTerminationProtection>true</EnableTerminationProtection>${s.role ? `<RoleARN>${s.role}</RoleARN>` : ""}<Tags><member><Key>wardensec:install</Key><Value>${s.tags?.["wardensec:install"] ?? ENV.INSTALL_ID}</Value></member></Tags>`;
  const xml = (op: string, payload: string): HttpResponse => ({
    status: 200,
    headers: {},
    body: Buffer.from(`<${op}Response><${op}Result>${payload}</${op}Result></${op}Response>`),
  });

  const windowAtDelete: boolean[] = [];
  const kubeIam: string[] = [];
  /**
   * Stacks whose DeleteStack starts a delete that runs until `until` on the clock, then ends `gone` or DELETE_FAILED;
   * a stack not named here is gone as DeleteStack answers.
   */
  const deleting = new Map<string, { until: number; end: "gone" | "DELETE_FAILED"; delay?: number }>();
  /** role/Wardensec-Deploy's writes and the DeleteStacks, in order, at the clock. */
  const log: { t: number; op: string; keys: string[] }[] = [];
  const approvedRole = "AROA00000000000000001";
  const live = { roleId: approvedRole, physicalId: "approved-resource" };
  const declared = { ...live };
  const evidence = async () => {
    const child = await stackEvidence(() =>
      Promise.resolve({
        items: [{ logicalId: "Resource", resourceType: ecsFailure.type, physicalId: declared.physicalId }],
        next: null,
      }),
    );
    return {
      roleId: declared.roleId,
      stacks: Object.fromEntries(
        Object.entries(targets)
          .filter(([, id]) => id !== null)
          .map(([name]) => [name, child]),
      ),
    };
  };
  const ecsFailure = {
    reason: "",
    token: undefined as string | undefined,
    unread: false,
    events: undefined as string | undefined,
    lastEvents: "",
    failReservation: false,
    lostReservationAck: false,
    settled: false,
    type: "AWS::ECS::Cluster",
    unreadAfterSends: Number.POSITIVE_INFINITY,
    sends: 0,
    readFault: "" as "" | "absent" | "unread" | "mismatch",
  };
  const ecsStarts = new Map<string, number>();
  const operations: string[] = [];
  const transport = async (req: HttpRequest): Promise<HttpResponse> => {
    if (req.host === `wardensec-state-${ACCOUNT}-${ENV.INSTALL_ID}.s3.${REGION}.amazonaws.com`) {
      if (req.method === "PUT" && req.headers["if-match"] && ecsFailure.failReservation)
        return s3Error(403, "AccessDenied");
      const reply = await retryStore.transport(req);
      if (req.method === "PUT" && req.headers["if-match"] && ecsFailure.lostReservationAck)
        throw new Error("reservation reply lost");
      return reply;
    }
    const form = new URLSearchParams(req.body.toString("utf8"));
    operations.push(
      req.method !== "POST"
        ? req.method
        : req.host.startsWith("lambda.")
          ? req.path === "/2015-03-31/functions/wardensec-applier-fuse/invocations"
            ? "fuse-clock"
            : String(JSON.parse(req.body.toString()).step)
          : (form.get("Action") ?? "unknown POST"),
    );
    if (inKube && req.host === "iam.amazonaws.com") {
      kubeIam.push(req.body.toString("utf8"));
      throw new Error("IAM is not reachable from the cluster's VPC");
    }
    // A wait that never ends fails here, not by running the worker out of memory.
    if (log.length > 2000) throw new Error("the retire's window calls did not end");
    if (req.host === "iam.amazonaws.com" && form.get("RoleName") === "Wardensec-Deploy") {
      const op = form.get("Action") ?? "";
      if (op === "GetRole")
        return xml(
          op,
          `<Role><Path>/</Path><RoleName>Wardensec-Deploy</RoleName><RoleId>${live.roleId}</RoleId><Arn>arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy</Arn><CreateDate>2026-10-01T00:00:00Z</CreateDate></Role>`,
        );
      const keys = [...form]
        .filter(([k]) => /^(Tags\.member\.\d+\.Key|TagKeys\.member\.\d+)$/.test(k))
        .map(([, v]) => v);
      if (op === "TagRole" || op === "UntagRole") log.push({ t: clock.t, op, keys: keys.sort() });
      if (op === "AttachRolePolicy" || op === "DetachRolePolicy") log.push({ t: clock.t, op, keys: [] });
    }
    if (req.host.startsWith("cloudformation.") && form.get("Action") === "ListStackResources")
      return xml(
        "ListStackResources",
        `<StackResourceSummaries><member><LogicalResourceId>Resource</LogicalResourceId><PhysicalResourceId>${live.physicalId}</PhysicalResourceId><ResourceType>${ecsFailure.type}</ResourceType><ResourceStatus>${ecsFailure.settled ? "DELETE_COMPLETE" : "CREATE_COMPLETE"}</ResourceStatus></member></StackResourceSummaries>`,
      );
    if (req.host.startsWith("cloudformation.") && form.get("Action") === "DescribeStacks") {
      const selector = form.get("StackName") ?? "";
      const name = nameOf(selector);
      if (name === STACK_NAMES.runtime && selector.startsWith("arn:") && ecsFailure.readFault) {
        if (ecsFailure.readFault !== "mismatch")
          return {
            status: ecsFailure.readFault === "absent" ? 400 : 403,
            headers: {},
            body: Buffer.from(
              `<ErrorResponse><Error><Code>${ecsFailure.readFault === "absent" ? "ValidationError" : "AccessDenied"}</Code><Message>${ecsFailure.readFault === "absent" ? `Stack with id ${selector} does not exist` : "read denied"}</Message></Error></ErrorResponse>`,
            ),
          };
        const stack = w.stacks.get(name);
        if (stack)
          return xml(
            "DescribeStacks",
            `<Stacks><member>${expose({ ...stack, id: stack.id.replace(/.$/, "f") }, name)}</member></Stacks>`,
          );
      }
      const d = deleting.get(name);
      if (d !== undefined && clock.t >= d.until) {
        deleting.delete(name);
        const stack = w.stacks.get(name);
        if (stack !== undefined) {
          stack.status = d.end === "gone" ? "DELETE_COMPLETE" : "DELETE_FAILED";
          if (d.end === "gone") {
            gone.set(stack.id, stack);
            w.stacks.delete(name);
          }
        }
      }
      const s = gone.get(selector) ?? w.stacks.get(name);
      if (Object.hasOwn(clusters, name)) {
        expect(req.host).toBe(`cloudformation.${clusters[name]}.amazonaws.com`);
        if (!s)
          return {
            status: 400,
            headers: {},
            body: Buffer.from(
              `<ErrorResponse><Error><Code>ValidationError</Code><Message>Stack with id ${selector} does not exist</Message></Error></ErrorResponse>`,
            ),
          };
        if (selector === name) return xml("DescribeStacks", `<Stacks><member>${expose(s, name)}</member></Stacks>`);
      }
      if (selector.startsWith("arn:") && s?.id === selector)
        return xml("DescribeStacks", `<Stacks><member>${expose(s, name)}</member></Stacks>`);
    }
    if (req.host.startsWith("cloudformation.") && form.get("Action") === "DescribeStackEvents") {
      const id = form.get("StackName") ?? "";
      const name = nameOf(id);
      if (name === STACK_NAMES.runtime && (ecsFailure.unread || ecsFailure.sends >= ecsFailure.unreadAfterSends))
        throw new Error("events unread");
      const s = gone.get(id) ?? w.stacks.get(name);
      if (Object.hasOwn(clusters, name)) expect(req.host).toBe(`cloudformation.${clusters[name]}.amazonaws.com`);
      if (s?.id === id) {
        const start = ecsStarts.get(id) ?? clock.t - 10_000;
        const root = (status: string, at: number) =>
          `<member><StackId>${id}</StackId><LogicalResourceId>${name}</LogicalResourceId><ResourceType>AWS::CloudFormation::Stack</ResourceType><ResourceStatus>${status}</ResourceStatus><Timestamp>${new Date(at).toISOString()}</Timestamp><ClientRequestToken>${ecsFailure.token ?? s.token}</ClientRequestToken></member>`;
        const child =
          name === STACK_NAMES.runtime && ecsFailure.reason
            ? `<member><StackId>${id}</StackId><LogicalResourceId>Resource</LogicalResourceId><ResourceType>${ecsFailure.type}</ResourceType><ResourceStatus>DELETE_FAILED</ResourceStatus><Timestamp>${new Date(start + 1000).toISOString()}</Timestamp><ClientRequestToken>${s.token}</ClientRequestToken><ResourceStatusReason>${ecsFailure.reason}</ResourceStatusReason></member>`
            : "";
        const events =
          name === STACK_NAMES.runtime && ecsFailure.events !== undefined
            ? ecsFailure.events
            : root(s.status, start + 2000) + child + root("DELETE_IN_PROGRESS", start);
        if (name === STACK_NAMES.runtime) ecsFailure.lastEvents = events;
        return xml("DescribeStackEvents", `<StackEvents>${events}</StackEvents>`);
      }
    }
    if (req.host.startsWith("cloudformation.") && form.get("Action") === "UpdateTerminationProtection") {
      const id = form.get("StackName") ?? "";
      const name = nameOf(id);
      expect(w.stacks.get(name)?.id).toBe(id);
      expect(form.get("EnableTerminationProtection")).toBe("false");
      expect(req.host.split(".")[1]).toBe(id.split(":")[3]);
      log.push({ t: clock.t, op: "UpdateTerminationProtection", keys: [name] });
      return xml("UpdateTerminationProtection", `<StackId>${id}</StackId>`);
    }
    if (req.host.startsWith("cloudformation.") && form.get("Action") === "DeleteStack") {
      const id = form.get("StackName") ?? "";
      const name = nameOf(id);
      const s = w.stacks.get(name);
      expect(s?.id).toBe(id);
      if (s === undefined) throw new Error("unbound delete");
      deletes.push(`${req.host.split(".")[1]} ${name} ${form.get("RoleARN")}`);
      log.push({ t: clock.t, op: "DeleteStack", keys: [name] });
      const token = form.get("ClientRequestToken") ?? "";
      const marked = `${req.host.split(".")[1]} ${name} ${token} ${ENV.INSTALL_ID} ${id}`;
      windowAtDelete.push(
        windowPolicySets(deployPolicyArns("aws", ACCOUNT))[hosting].every((arn) => w.deployAttached.has(arn)) &&
          token === removalToken(id, ENV.INSTALL_ID, tokenRef) &&
          [...w.deployTags.values()].includes(marked),
      );
      s.token = token;
      if (name === STACK_NAMES.runtime) ecsFailure.sends++;
      ecsStarts.set(id, clock.t);
      if (deleting.has(name)) {
        s.status = "DELETE_IN_PROGRESS";
        const d = deleting.get(name);
        if (d?.delay !== undefined) d.until = clock.t + d.delay;
      } else {
        s.status = "DELETE_COMPLETE";
        gone.set(id, s);
        w.stacks.delete(name);
      }
      if (loseDelete.delete(name)) throw new Error("the accepted DeleteStack reply was lost");
      return xml("DeleteStack", "");
    }
    if (req.method === "DELETE" && req.host.startsWith(`${ENV.RELEASE_BUCKET}.s3.`)) {
      const key = req.path.slice(1).split("/").map(decodeURIComponent).join("/");
      const version = new URLSearchParams(req.queryString).get("versionId");
      const i = w.release.objects.findIndex((o) => o.key === key && o.versionId === version);
      if (i >= 0) w.release.objects.splice(i, 1);
      return { status: 204, headers: {}, body: Buffer.alloc(0) };
    }
    if (req.host === `api.ecr.${REGION}.amazonaws.com`) {
      const op = (req.headers["x-amz-target"] ?? "").split(".").pop();
      const body = JSON.parse(req.body.toString("utf8")) as { repositoryName: string; imageIds?: unknown[] };
      if (op === "ListImages") {
        const ids = (images.get(body.repositoryName) ?? []).map((imageDigest) => ({ imageDigest }));
        return { status: 200, headers: {}, body: Buffer.from(JSON.stringify({ imageIds: ids })) };
      }
      images.delete(body.repositoryName);
      return { status: 200, headers: {}, body: Buffer.from(JSON.stringify({ imageIds: body.imageIds, failures: [] })) };
    }
    if (
      req.host === `lambda.${REGION}.amazonaws.com` &&
      req.path !== "/2015-03-31/functions/wardensec-applier-fuse/invocations"
    ) {
      expect(req.path).toBe("/2015-03-31/functions/wardensec-gate-retire-kube/invocations");
      expect(req.queryString).toBe("Qualifier=live");
      inKube = true;
      try {
        const answer = await invokeGate(JSON.parse(req.body.toString("utf8")), kubeContext, ENV, hooks());
        return { status: 200, headers: {}, body: Buffer.from(JSON.stringify(answer)) };
      } finally {
        inKube = false;
      }
    }
    return w.transport(req);
  };
  /**
   * The invocation's remaining time. The handler module keeps the context of its latest call, and the head's kube
   * half runs in this same process, so both contexts read one timer.
   */
  const timer = { left: () => 890_000 };
  const context = {
    ...CONTEXT,
    getRemainingTimeInMillis: () => timer.left(),
    functionName: "wardensec-gate-retire",
    invokedFunctionArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate-retire:uninstall`,
  };
  const kubeContext = {
    ...context,
    functionName: "wardensec-gate-retire-kube",
    invokedFunctionArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:function:wardensec-gate-retire-kube:live`,
  };
  const ids = new Map<string, string>();
  const confirmation = async (ref: string) => {
    const existing = ids.get(ref);
    if (existing) return existing;
    const call = (op: string, fields: Record<string, unknown>) =>
      invokeGate({ op, install: ENV.INSTALL_ID, decommission: ref, ...fields }, context, env, hooks());
    const start = (await call("uninstall.attempt.start", {})) as { ok: boolean; data?: { id: string; token: string } };
    if (!start.ok || !start.data) return undefined;
    const report = {
      writers: Object.fromEntries(WRITER_CLASSES.map((k) => [k, { state: "stopped", at: clock.t }])),
      export: { state: "none", at: clock.t },
    };
    const accepted = (await call("uninstall.attempt.report", {
      attempt: start.data.id,
      token: start.data.token,
      report,
    })) as { ok: boolean };
    if (!accepted.ok) throw new Error("fixture confirmation refused");
    ids.set(ref, start.data.id);
    return start.data.id;
  };
  const step = async (s: string, ref = decommission.body_sha256, h = hooks()) =>
    invokeGate(
      {
        decommission_ref: ref,
        attempt: ["cluster", "stacks", "freeze-writers"].includes(s) ? await confirmation(ref) : ids.get(ref),
        step: s,
        targets,
        evidence: await evidence(),
        ...(hosting === "eks" ? { kube_objects: cluster.approved } : {}),
      },
      context,
      env,
      h,
    ) as Promise<RetireResponse>;
  /** One invocation of `budgetMs` on the moving clock: its remaining time is what the clock has not yet spent. */
  const timedStep = async (s: string, budgetMs: number) => {
    const start = clock.t;
    timer.left = () => budgetMs - (clock.t - start);
    try {
      return (await invokeGate(
        {
          decommission_ref: decommission.body_sha256,
          attempt: await confirmation(decommission.body_sha256),
          step: s,
          targets,
          evidence: await evidence(),
        },
        context,
        env,
        hooks(true),
      )) as RetireResponse;
    } finally {
      timer.left = () => 890_000;
    }
  };
  const kubeStep = (event: unknown) => {
    inKube = true;
    return (invokeGate(event, kubeContext, ENV, hooks()) as Promise<RetireResponse>).finally(() => {
      inKube = false;
    });
  };
  /** The head's bell, once: it writes the cluster record the kube half reads. */
  const bell = (when = clock.t) => {
    w.release.clock = () => when;
    return invokeGate({ op: "reconcile" }, CONTEXT, ENV, {
      transport: (req) =>
        req.host.startsWith("cloudformation.") &&
        gone.has(new URLSearchParams(req.body.toString()).get("StackName") ?? "")
          ? transport(req)
          : w.transport(req),
      allowTestRoots: true,
      builtInRoot: FIXTURE_ROOT_1,
      now: () => when,
      sleep: () => Promise.resolve(),
    });
  };
  return {
    signedStacks,
    timer,
    hosting,
    gone,
    tokenRef,
    w,
    cluster,
    images,
    deletes,
    windowAtDelete,
    confirmation,
    operations,
    kubeIam,
    step,
    timedStep,
    targets,
    loseDelete,
    kubeStep,
    hooks,
    context,
    decommission,
    bell,
    clock,
    deleting,
    ecsFailure,
    retryStore,
    log,
    live,
    declared,
    evidence,
  };
}

describe("the retire functions on a real install (handler.ts and retire/wiring.ts)", () => {
  it("retires signed home and remote Defend clusters before the edge with their own window and completion", async () => {
    const local = "wardensec-defend-cluster-Blue";
    const remote = "wardensec-defend-cluster-green";
    const other = "ap-northeast-1";
    const { step, bell, deletes, windowAtDelete } = world("eks", "defend", { [remote]: other, [local]: REGION });
    await bell();
    const cleanup = await step("cluster");
    expect(cleanup, JSON.stringify(cleanup)).toMatchObject({ ok: true });
    const result = await step("stacks");
    expect(result, JSON.stringify(result)).toMatchObject({ ok: true });
    expect(deletes.slice(0, 3).map((row) => row.split(" ").slice(0, 2))).toEqual([
      [REGION, local],
      [other, remote],
      [REGION, STACK_NAMES.edge],
    ]);
    expect(windowAtDelete.every(Boolean)).toBe(true);
    expect(await step("stacks")).toMatchObject({ ok: true, done: [] });
  });

  it("refuses a Defend cluster outside the signed inventory before deleting anything", async () => {
    const { step, targets, deletes } = world("ecs");
    const name = "wardensec-defend-cluster-other";
    targets[name] = `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${name}/00000000-0000-0000-0000-000000000001`;
    expect(await step("stacks")).toMatchObject({ ok: false, code: "RETIRE_STACK_DIGEST_MISMATCH" });
    expect(deletes).toEqual([]);
  });

  it.each(["", "V2"])("publishes only the verified hub's regional targets with deploy suffix '%s'", async (suffix) => {
    const { w, context, hooks, retryStore } = world();
    const region = "ap-south-1";
    const regional = `wardensec-member-audit-${region}`;
    const cluster = "wardensec-defend-cluster-blue";
    const id = (name: string, place: string) =>
      `arn:aws:cloudformation:${place}:${ACCOUNT}:stack/${name}/00000000-0000-0000-0000-000000000001`;
    const base = Object.fromEntries(
      UNINSTALL_STACKS.map((name) => [name, name === STACK_NAMES.hub ? id(name, REGION) : null]),
    );
    const ports = hooks();
    const transport = async (req: HttpRequest) => {
      const form = new URLSearchParams(req.body.toString("utf8"));
      if (!req.host.startsWith("cloudformation.") || form.get("Action") !== "DescribeStacks")
        return await ports.transport(req);
      const name = form.get("StackName");
      if (name !== STACK_NAMES.hub && name !== regional && name !== cluster)
        return {
          status: 400,
          headers: {},
          body: Buffer.from(
            `<ErrorResponse><Error><Code>ValidationError</Code><Message>Stack with id ${name} does not exist</Message></Error></ErrorResponse>`,
          ),
        };
      const place = name === STACK_NAMES.hub ? REGION : region;
      expect(req.host).toBe(`cloudformation.${place}.amazonaws.com`);
      const params =
        name === regional
          ? ""
          : `<Parameters><member><ParameterKey>OrgId</ParameterKey><ParameterValue></ParameterValue></member><member><ParameterKey>RegionalAuditRegions</ParameterKey><ParameterValue>${region}</ParameterValue></member></Parameters>`;
      return {
        status: 200,
        headers: {},
        body: Buffer.from(
          `<DescribeStacksResponse><DescribeStacksResult><Stacks><member><StackName>${name}</StackName><StackId>${id(name, place)}</StackId><RoleARN>arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy${suffix}</RoleARN><CreationTime>2026-10-01T00:00:00Z</CreationTime><StackStatus>CREATE_COMPLETE</StackStatus><Tags><member><Key>wardensec:install</Key><Value>${ENV.INSTALL_ID}</Value></member></Tags>${params}</member></Stacks></DescribeStacksResult></DescribeStacksResponse>`,
        ),
      };
    };
    let at = ports.now();
    const preview = (targets: Record<string, string | null>, refresh = false, configured = suffix) =>
      invokeGate(
        {
          op: "uninstall.preview",
          install: ENV.INSTALL_ID,
          release: w.rel.sha,
          targets: JSON.stringify(targets),
          ...(refresh ? { refresh: true } : {}),
        },
        context,
        { ...ENV, DEPLOY_ROLE_SUFFIX: configured },
        { ...ports, transport, now: () => at },
      );
    const approved = { ...base, [regional]: id(regional, region), [cluster]: id(cluster, region) };
    expect(await preview({ ...approved, [cluster]: id(cluster, REGION) })).toMatchObject({ ok: false });
    expect(await preview(approved, false, suffix === "V2" ? "" : "V2")).toMatchObject({
      ok: false,
      code: "RETIRE_STACK_DIGEST_MISMATCH",
    });
    expect(await preview(base)).toMatchObject({ ok: false });
    expect(await preview({ ...approved, "wardensec-member-audit-us-west-1": null })).toMatchObject({ ok: false });
    expect(retryStore.objects).toHaveLength(0);
    expect(await preview(approved)).toMatchObject({ ok: true });
    expect(retryStore.objects).toHaveLength(1);
    at += 180_000;
    expect(await preview(approved, true)).toMatchObject({ ok: true, data: { expires: at + 600_000 } });
  });

  it("attests preparation only for an unambiguous, settled stack with the hub off and no executor", async () => {
    const { w, context, hooks, retryStore } = world("ecs");
    const ports = hooks();
    const scope = { install: ENV.INSTALL_ID, partition: "aws", account: ACCOUNT, region: REGION };
    const id = (name: string) =>
      `arn:aws:cloudformation:${REGION}:${ACCOUNT}:stack/${name}/00000000-0000-4000-8000-000000000001`;
    const param = (key: string, value: string) =>
      `<member><ParameterKey>${key}</ParameterKey><ParameterValue>${value}</ParameterValue></member>`;
    for (const scenario of [
      "missing",
      "duplicate",
      "prepare",
      "active",
      "busy",
      "enabled",
      "member",
      "cluster",
      "cluster enabled",
      "active output",
    ]) {
      const targets = Object.fromEntries(
        UNINSTALL_STACKS.map((name) => [
          name,
          name === STACK_NAMES.defend ||
          name === STACK_NAMES.hub ||
          (scenario === "member" && name === STACK_NAMES.memberDefend) ||
          (scenario.startsWith("cluster") && name === STACK_NAMES.cluster)
            ? id(name)
            : null,
        ]),
      );
      const transport = async (req: HttpRequest) => {
        const form = new URLSearchParams(req.body.toString("utf8"));
        if (!req.host.startsWith("cloudformation.") || form.get("Action") !== "DescribeStacks")
          return await ports.transport(req);
        const name = form.get("StackName") ?? "";
        if (!targets[name])
          return {
            status: 400,
            headers: {},
            body: Buffer.from(
              `<ErrorResponse><Error><Code>ValidationError</Code><Message>Stack with id ${name} does not exist</Message></Error></ErrorResponse>`,
            ),
          };
        const stage = scenario === "active" ? "active" : "prepare";
        const params =
          name === STACK_NAMES.hub || name === STACK_NAMES.cluster
            ? param(
                "DefendEnabled",
                scenario === (name === STACK_NAMES.hub ? "enabled" : "cluster enabled") ? "yes" : "no",
              )
            : scenario === "missing"
              ? ""
              : param("DeploymentStage", stage) + (scenario === "duplicate" ? param("DeploymentStage", "active") : "");
        const outputs =
          scenario === "active output" && name === STACK_NAMES.defend
            ? "<Outputs><member><OutputKey>VerifierAliasArn</OutputKey><OutputValue>active</OutputValue></member></Outputs>"
            : "";
        const status = scenario === "busy" ? "UPDATE_IN_PROGRESS" : "CREATE_COMPLETE";
        return {
          status: 200,
          headers: {},
          body: Buffer.from(
            `<DescribeStacksResponse><DescribeStacksResult><Stacks><member><StackName>${name}</StackName><StackId>${id(name)}</StackId><CreationTime>2026-10-01T00:00:00Z</CreationTime><StackStatus>${status}</StackStatus><Parameters>${param("InstallId", scope.install)}${params}</Parameters>${outputs}</member></Stacks></DescribeStacksResult></DescribeStacksResponse>`,
          ),
        };
      };
      const result = await invokeGate(
        { op: "uninstall.preview", install: scope.install, release: w.rel.sha, targets: JSON.stringify(targets) },
        context,
        { ...ENV, HOSTING: "ecs" },
        { ...ports, transport },
      );
      expect(result, scenario).toMatchObject({ ok: true });
      const bytes = retryStore.latest(retirePreviewKey(scope.install))?.body;
      if (!bytes) throw new Error("missing preview");
      const receipt = readRetirePreview(bytes, scope, w.rel.sha, ports.now());
      expect(receipt?.targets).toEqual(targets);
      expect(Object.keys(JSON.parse(bytes.toString())).sort()).toEqual([
        "at",
        "release",
        "singleAccount",
        "statuses",
        "targets",
      ]);
      expect(receipt?.defendStage, scenario).toBe(["prepare", "cluster"].includes(scenario) ? "prepare" : undefined);
      expect(receipt?.statuses[STACK_NAMES.defend]).toBe(
        scenario === "busy" ? "UPDATE_IN_PROGRESS" : "CREATE_COMPLETE",
      );
    }
  });

  it.each(["cluster", "stacks", "verify-cluster"])("refuses %s on the live retire alias", async (step) => {
    const { context, decommission, hooks, deletes, targets } = world();
    expect(
      await invokeGate(
        { decommission_ref: decommission.body_sha256, step, targets },
        { ...context, invokedFunctionArn: context.invokedFunctionArn.replace(/:uninstall$/, ":live") },
        ENV,
        hooks(),
      ),
    ).toMatchObject({ ok: false, code: "RETIRE_UNINSTALL_REFUSED" });
    expect(deletes).toEqual([]);
  });
  it("answers cluster and stacks in order, and keeps an unbound store, the kube half folding with the head's commitments", async () => {
    const { w, cluster, images, deletes, windowAtDelete, kubeIam, step, bell, targets } = world();
    // Before the head has run its bell there is no cluster record, and the kube half reaches nothing.
    expect(await step("cluster")).toMatchObject({ ok: false, step: "cluster", code: "RETIRE_STEP_UNAVAILABLE" });
    expect(cluster.calls).toEqual([]);
    await bell();
    expect(w.release.objects.some((o) => o.key === CLUSTER_KEY)).toBe(true);
    expect(await step("stacks")).toMatchObject({ ok: false, step: "stacks", code: "RETIRE_OUT_OF_ORDER" });
    expect(await step("store")).toMatchObject({ ok: false, step: "store", code: "RETIRE_STEP_UNAVAILABLE" });
    expect(deletes).toEqual([]);

    const cl = await step("cluster");
    expect(cl, JSON.stringify(cl)).toMatchObject({ ok: true, step: "cluster" });
    expect([...cluster.objects.keys()]).toEqual([
      "/api/v1/namespaces/wardensec",
      "/apis/rbac.authorization.k8s.io/v1/namespaces/wardensec/roles/retire",
      "/apis/rbac.authorization.k8s.io/v1/namespaces/wardensec/rolebindings/retire",
      "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/wardensec-gate",
      "/apis/rbac.authorization.k8s.io/v1/clusterrolebindings/wardensec-retire",
      "/apis/admissionregistration.k8s.io/v1/validatingadmissionpolicies/wardensec-guard",
    ]);
    // The kube half folds the ledger without IAM and can patch its pinned writers.
    expect(kubeIam).toEqual([]);
    expect(cluster.calls.every((c) => /^(GET|PATCH|DELETE) \//.test(c))).toBe(true);

    const st = await step("stacks");
    expect(st, JSON.stringify(st)).toMatchObject({ ok: true, step: "stacks" });
    const deploy = `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`;
    expect(deletes).toEqual(
      // An EKS install: no wardensec-ecs.
      RETIRE_STACK_ORDER.filter((n) => targets[n] !== null).map(
        (n) => `${n === STACK_NAMES.hubGlobal ? "us-east-1" : REGION} ${n} ${deploy}`,
      ),
    );
    expect([...w.stacks.keys()].sort()).toEqual([STACK_NAMES.base, STACK_NAMES.gate]);
    // Every delete ran inside a window of the retire's own, and the window closed after the last one.
    expect(windowAtDelete).toEqual(deletes.map(() => true));
    expect(w.deployAttached.size).toBe(0);
    expect(w.deployTags.size).toBeGreaterThan(0);
    await bell(w.L.t + 3 * DAY + 26 * MIN);
    expect(w.deployTags.size).toBe(0);

    const so = await step("store");
    expect(so).toMatchObject({ ok: false, step: "store", code: "RETIRE_STEP_UNAVAILABLE" });
    expect(w.release.objects.length).toBeGreaterThan(0);
    expect(images.size).toBe(1);
  });

  it("retires the stacks and keeps create receipts for the scoped release cleanup", async () => {
    // Every fresh install's first creates of the hub, cluster, address, edge and Defend stacks leave these receipts.
    const { w, cluster, deletes, step, bell, targets } = world();
    w.release.put("gate/create-receipts/intent/0123456789abcdef.json", "{}");
    w.release.put(`gate/create-receipts/${"a".repeat(64)}/create.json`, "{}");
    await bell();
    expect(await step("cluster")).toMatchObject({ ok: true, step: "cluster" });
    expect(cluster.objects.has("/api/v1/namespaces/wardensec")).toBe(true);
    expect(await step("stacks")).toMatchObject({ ok: true, step: "stacks" });
    expect(deletes.map((d) => d.split(" ")[1])).toEqual(RETIRE_STACK_ORDER.filter((name) => targets[name] !== null));
    expect([...w.stacks.keys()].sort()).toEqual([STACK_NAMES.base, STACK_NAMES.gate]);
    expect(await step("store")).toMatchObject({ ok: false, step: "store", code: "RETIRE_STEP_UNAVAILABLE" });
    expect(w.release.objects.length).toBeGreaterThan(0);
  });

  it("suspends the signed CronJob and scales the signed Deployment before the first delete", async () => {
    const { cluster, step, bell } = world();
    cluster.add("CronJob", "wardensec");
    await bell();
    expect(await step("freeze-writers")).toMatchObject({ ok: true });
    const writes = () => cluster.calls.filter((call) => /^(PATCH|DELETE)/.test(call));
    expect(writes()).toEqual([
      "PATCH /apis/batch/v1/namespaces/wardensec/cronjobs/wardensec",
      "PATCH /apis/apps/v1/namespaces/wardensec/deployments/wardensec-console/scale",
    ]);
    expect(await step("freeze-writers")).toMatchObject({ ok: true });
    expect(writes()).toHaveLength(2);
    expect(await step("cluster")).toMatchObject({ ok: true });
    expect(
      writes()
        .slice(2)
        .every((call) => call.startsWith("DELETE")),
    ).toBe(true);
  });

  it("bounds named stack reads per Region and backs off only for throttled reads", async () => {
    const east = "us-east-1";
    const clusters = Object.fromEntries(
      Array.from({ length: 5 }, (_, i) => [`wardensec-defend-cluster-east-${i}`, east]),
    );
    clusters["wardensec-defend-cluster-west"] = "us-west-2";
    const x = world("eks", undefined, clusters);
    await x.bell();
    expect(await x.step("cluster")).toMatchObject({ ok: true });

    const hooks = x.hooks();
    const active = new Map<string, number>();
    let maxEast = 0;
    let overlap = false;
    let faults = ["Throttling", "ThrottlingException", "Throttling"];
    const attempted: string[] = [];
    const sleep = vi.fn((_ms: number) => Promise.resolve());
    const probe = async () =>
      invokeGate(
        {
          step: "verify-cluster",
          decommission_ref: x.decommission.body_sha256,
          targets: x.targets,
          evidence: await x.evidence(),
        },
        x.context,
        ENV,
        {
          ...hooks,
          sleep,
          async transport(req) {
            const form = new URLSearchParams(req.body.toString());
            if (!req.host.startsWith("cloudformation.") || form.get("Action") !== "DescribeStacks")
              return hooks.transport(req);
            const region = req.host.split(".")[1] ?? "";
            const name = form.get("StackName") ?? "";
            attempted.push(name);
            active.set(region, (active.get(region) ?? 0) + 1);
            maxEast = Math.max(maxEast, active.get(east) ?? 0);
            overlap ||= (active.get(east) ?? 0) > 0 && (active.get("us-west-2") ?? 0) > 0;
            try {
              await new Promise<void>((resolve) => setImmediate(resolve));
              const code = name === "wardensec-defend-cluster-east-0" && faults.shift();
              if (code)
                return {
                  status: 400,
                  headers: {},
                  body: Buffer.from(
                    `<ErrorResponse><Error><Code>${code}</Code><Message>read refused</Message></Error></ErrorResponse>`,
                  ),
                };
              return await hooks.transport(req);
            } finally {
              active.set(region, (active.get(region) ?? 0) - 1);
            }
          },
        },
      );
    expect(await probe()).toMatchObject({ ok: true, done: [] });
    expect(maxEast).toBeLessThanOrEqual(3);
    expect(overlap).toBe(true);
    expect(new Set(attempted)).toEqual(new Set([...UNINSTALL_STACKS, ...Object.keys(clusters)]));
    expect(sleep.mock.calls.flat()).toEqual([200, 500, 1000]);

    for (const [code, attempts] of [
      ["Throttling", 4],
      ["AccessDenied", 1],
    ] as const) {
      faults = Array(attempts + 1).fill(code);
      sleep.mockClear();
      expect(await probe()).toMatchObject({ ok: false, code: "RETIRE_DELETE_FAILED" });
      expect(faults).toEqual([code]);
      expect(sleep).toHaveBeenCalledTimes(attempts - 1);
    }
  });

  it("reads only the existing manifest and pinned cleanup state on the uninstall alias", async () => {
    const { step, bell, evidence, targets, decommission, context, hooks, cluster, operations, w, clock } = world();
    await bell();
    const probe = async () =>
      invokeGate(
        { step: "verify-cluster", decommission_ref: decommission.body_sha256, targets, evidence: await evidence() },
        context,
        ENV,
        hooks(),
      );
    const key = `uninstall/manifests/${decommission.body_sha256}`;
    const readOnly = () => {
      expect(
        operations.filter((op) => !["GET", "HEAD", "DescribeStacks", "ListRoleTags", "verify-cluster"].includes(op)),
      ).toEqual([]);
      expect(cluster.calls.filter((op) => !op.startsWith("GET "))).toEqual([]);
    };
    expect(await probe()).toMatchObject({ ok: false, code: "RETIRE_STEP_UNAVAILABLE" });
    expect(w.authority.objects.some((o) => o.key === key)).toBe(false);
    readOnly();
    expect(await step("cluster")).toMatchObject({ ok: true });
    const manifest = w.authority.objects.find((o) => o.key === key);
    if (!manifest) throw new Error("missing manifest");
    const pinned: string[] = JSON.parse(manifest.body.toString()).kube_objects;
    operations.length = 0;
    cluster.calls.length = 0;
    expect(await probe()).toEqual({
      ok: true,
      step: "verify-cluster",
      done: [],
      data: pinned.map((id) => [id, id.includes("/wardensec/retire/") ? "kept-grant" : "gone"]),
    });
    expect(operations).toContain("verify-cluster");
    expect(cluster.calls.length).toBeGreaterThan(0);
    readOnly();
    cluster.add("Deployment", "wardensec-console");
    const deployment = [...cluster.objects.values()].find((o) => o.kind === "Deployment");
    const identity = pinned.find((id) => id.includes("/Deployment/"));
    if (!deployment || !identity) throw new Error("missing approved deployment");
    deployment.metadata.uid = identity.split("/").at(-1);
    expect(await probe()).toMatchObject({
      ok: true,
      done: ["Cleanup pending"],
      data: expect.arrayContaining([[identity, "present"]]),
    });
    readOnly();
    deployment.metadata.uid = "replacement";
    expect(await probe()).toMatchObject({
      ok: true,
      done: ["Cleanup pending"],
      data: expect.arrayContaining([[identity, "replaced"]]),
    });
    readOnly();
    clock.t += 6 * DAY;
    expect(await probe()).toMatchObject({ ok: false, code: "RETIRE_NOT_DECOMMISSIONED" });
    readOnly();
    expect(w.authority.objects.filter((o) => o.key === key)).toHaveLength(1);
  });
  it("keeps a cluster-scoped policy created after signing across fresh invocations", async () => {
    const { step, bell, w, cluster, clock } = world();
    await bell();
    const policy = [...cluster.objects.values()].find((row) => row.kind === "ValidatingAdmissionPolicy");
    if (!policy) throw new Error("missing cluster-scoped policy");
    policy.metadata.creationTimestamp = iso(clock.t);
    expect(await step("cluster")).toMatchObject({
      ok: true,
      namespace: expect.not.objectContaining({ keptAfterSignature: expect.anything() }),
    });
    const stored = w.authority.objects.filter((o) => o.key.startsWith("uninstall/manifests/"));
    expect(stored).toHaveLength(1);
    expect(JSON.parse(stored[0]?.body.toString() ?? "{}").kube_objects.join(" ")).not.toContain(
      "/ValidatingAdmissionPolicy/",
    );
    policy.metadata.creationTimestamp = "2020-01-01T00:00:00Z";
    expect(await step("cluster")).toMatchObject({
      ok: true,
      namespace: expect.not.objectContaining({ keptAfterSignature: expect.anything() }),
    });
    expect(cluster.calls.some((call) => call.startsWith("DELETE ") && call.endsWith("/wardensec-guard"))).toBe(false);
  });
  describe.each(["eks", "ecs"] as const)("%s retirement manifest", (hosting) => {
    const prefix = "uninstall/manifests/";
    it.each(["roleId", "physicalId"] as const)("refuses a later declaration changing %s", async (field) => {
      const { step, bell, declared, live, deletes } = world(hosting);
      await bell();
      expect(await step("cluster")).toMatchObject({ ok: true });
      declared[field] = live[field] = field === "roleId" ? "AROA00000000000000002" : "replacement";
      for (const action of ["cluster", "stacks", "store"]) {
        expect(await step(action)).toMatchObject({
          ok: false,
          detail: expect.stringContaining(field === "roleId" ? "RoleId" : "digest"),
        });
      }
      expect(deletes).toEqual([]);
    });

    it("accepts the same declarations on a fresh invocation", async () => {
      const { step, bell, w, decommission, targets, evidence, cluster } = world(hosting);
      await bell();
      expect(await step("cluster")).toMatchObject({ ok: true });
      const stored = () => w.authority.objects.filter((o) => o.key === prefix + decommission.body_sha256);
      expect(stored()).toHaveLength(1);
      expect(JSON.parse(stored()[0]?.body.toString() ?? "null")).toEqual({
        targets,
        evidence: await evidence(),
        kube_cluster: hosting === "ecs" ? null : ENV.CLUSTER_ARN.split("/").at(-1),
        kube_objects: hosting === "ecs" ? [] : cluster.approved,
        kept_after_signature: [],
      });
      expect(await step("stacks")).toMatchObject(
        hosting === "ecs"
          ? { ok: false, code: "RETIRE_INCOMPLETE", detail: "Continue the approved runtime removal after the hub." }
          : { ok: true },
      );
      expect(stored()).toHaveLength(1);
    });

    it("gives a newly signed decommission its own manifest after abandonment", async () => {
      const { w, step, bell, declared, decommission, clock, signedStacks } = world(hosting);
      await bell();
      expect(await step("cluster")).toMatchObject({ ok: true });
      w.L.t += 6 * DAY;
      const second = w.L.put(
        "install.decommission",
        keeperId(1),
        {
          release_sha256: w.rel.sha,
          reason: "retire",
          not_before: iso(w.L.t),
          expires: iso(w.L.t + 5 * DAY),
          ...signedStacks(),
        },
        { key: w.k },
      );
      w.syncLedger();
      declared.roleId = "AROA00000000000000002";
      clock.t = w.L.t + 3 * DAY + 10 * MIN;
      const result = await step("cluster", second.body_sha256);
      expect(result, JSON.stringify(result)).toMatchObject({ ok: true });
      expect(
        w.authority.objects
          .filter((o) => o.key.startsWith(prefix))
          .map((o) => o.key)
          .sort(),
      ).toEqual([prefix + decommission.body_sha256, prefix + second.body_sha256].sort());
    });

    it("judges the first request against the winner of a concurrent conditional put", async () => {
      const { step, bell, hooks, declared, w, deletes } = world(hosting);
      await bell();
      const ports = hooks();
      let winner: RetireResponse | undefined;
      const result = await step("cluster", undefined, {
        ...ports,
        transport: async (req) => {
          if (!winner && req.method === "PUT" && req.path.startsWith(`/${prefix}`)) {
            declared.roleId = "AROA00000000000000002";
            winner = await step("cluster");
          }
          return ports.transport(req);
        },
      });
      expect(winner).toMatchObject({ ok: true });
      expect(result).toMatchObject({ ok: false, detail: expect.stringContaining("RoleId") });
      expect(w.authority.objects.filter((o) => o.key.startsWith(prefix))).toHaveLength(1);
      expect(deletes).toEqual([]);
    });

    it.each([false, true])("reconciles a lost write response, different identities %s", async (different) => {
      const { step, bell, hooks, declared, w, deletes } = world(hosting);
      await bell();
      const ports = hooks();
      const first = await step("cluster", undefined, {
        ...ports,
        transport: async (req) => {
          const response = await ports.transport(req);
          if (req.method === "PUT" && req.path.startsWith(`/${prefix}`)) {
            expect(req.headers["if-none-match"]).toBe("*");
            throw new Error("response lost after S3 stored the manifest");
          }
          return response;
        },
      });
      expect(first).toMatchObject({ ok: false });
      if (different) declared.roleId = "AROA00000000000000002";
      expect(await step("cluster")).toMatchObject(
        different ? { ok: false, detail: expect.stringContaining("RoleId") } : { ok: true },
      );
      expect(w.authority.objects.filter((o) => o.key.startsWith(prefix))).toHaveLength(1);
      expect(deletes).toEqual([]);
    });
    it("refuses live resource drift before delete", async () => {
      const { step, bell, w, live, deletes } = world(hosting);
      await bell();
      expect(await step("cluster")).toMatchObject({ ok: true });
      live.physicalId = "replacement";
      expect(await step("stacks")).toMatchObject({ ok: false, detail: expect.stringContaining("Resource") });
      expect(deletes).toEqual([]);
      expect(w.authority.objects.filter((o) => o.key.startsWith(prefix))).toHaveLength(1);
    });
  });

  it.each(["physicalId", "roleId"] as const)("keeps the stack when its approved %s changes", async (field) => {
    const { step, bell, live, deletes, log } = world();
    await bell();
    expect(await step("cluster")).toMatchObject({ ok: true });
    live[field] = field === "physicalId" ? "different-resource" : "AROA00000000000000002";
    expect(await step("stacks")).toMatchObject({
      ok: false,
      code: "RETIRE_STEP_UNAVAILABLE",
      detail: expect.stringContaining(field === "physicalId" ? "Resource" : "Wardensec-Deploy"),
    });
    expect(deletes).toEqual([]);
    expect(log).toEqual([]);
  });

  it.each(["eks", "ecs"] as const)(
    "requires the current session report before %s deletion and ignores ordinary progress",
    async (hosting) => {
      const { context, clock, targets, decommission, evidence, hooks, deletes, log, bell } = world(hosting);
      const env = hosting === "ecs" ? { ...ENV, HOSTING: "ecs" } : ENV;
      await bell();
      const request = {
        step: "stacks",
        targets,
        evidence: await evidence(),
        decommission_ref: decommission.body_sha256,
      };
      const invoke = (payload: unknown) => invokeGate(payload, context, env, hooks());
      const started = (await invoke({
        op: "uninstall.attempt.start",
        install: ENV.INSTALL_ID,
        decommission: decommission.body_sha256,
      })) as { data: { id: string } };
      expect(await invoke({ ...request, attempt: started.data.id })).toMatchObject({
        ok: false,
        code: "RETIRE_WRITER_UNVERIFIED",
      });
      clock.t += 300_001;
      await invoke({ op: "uninstall.attempt.start", install: ENV.INSTALL_ID, decommission: decommission.body_sha256 });
      expect(await invoke({ ...request, attempt: started.data.id })).toMatchObject({
        ok: false,
        code: "RETIRE_ATTEMPT_REPLACED",
        detail: expect.stringContaining(new Date(clock.t).toISOString()),
      });
      expect(deletes).toEqual([]);
      expect(log).toEqual([]);
    },
  );

  it("rereads the accepted attempt between opening the delete window and submitting the stack", async () => {
    const { step, bell, deletes, decommission, context, clock, hooks } = world();
    await bell();
    expect(await step("cluster")).toMatchObject({ ok: true });
    const base = hooks();
    let replaced = false;
    const result = await step("stacks", decommission.body_sha256, {
      ...base,
      transport: async (request) => {
        const answer = await base.transport(request);
        if (!replaced && new URLSearchParams(request.body.toString()).get("Action") === "UpdateTerminationProtection") {
          clock.t += 300_001;
          const next = await invokeGate(
            { op: "uninstall.attempt.start", install: ENV.INSTALL_ID, decommission: decommission.body_sha256 },
            context,
            ENV,
            base,
          );
          expect(typeof next === "object" && next !== null && "ok" in next && next.ok === true).toBe(true);
          replaced = true;
        }
        return answer;
      },
    });
    expect(replaced).toBe(true);
    expect(result).toMatchObject({
      ok: false,
      code: "RETIRE_ATTEMPT_REPLACED",
      detail: expect.stringContaining(new Date(clock.t).toISOString()),
    });
    expect(deletes).toEqual([]);
  });

  it("rereads the accepted attempt after the deploy-window guard checks before submitting DeleteStack", async () => {
    const { step, bell, deletes, decommission, context, clock, hooks } = world();
    await bell();
    expect(await step("cluster")).toMatchObject({ ok: true });
    const base = hooks();
    let unprotected = false;
    let postUnprotectResources = 0;
    let replaced = false;
    const result = await step("stacks", decommission.body_sha256, {
      ...base,
      transport: async (request) => {
        const action = new URLSearchParams(request.body.toString()).get("Action");
        const answer = await base.transport(request);
        if (action === "UpdateTerminationProtection") unprotected = true;
        if (unprotected && action === "ListStackResources") postUnprotectResources += 1;
        // The second ListStackResources after UpdateTerminationProtection is verifyMembers() immediately before
        // controller.deleteStack(); the next IAM ListRoleTags runs inside dispatch("DeleteStack", ...).
        if (
          postUnprotectResources >= 2 &&
          !replaced &&
          request.host === "iam.amazonaws.com" &&
          action === "ListRoleTags"
        ) {
          clock.t += 300_001;
          const next = await invokeGate(
            { op: "uninstall.attempt.start", install: ENV.INSTALL_ID, decommission: decommission.body_sha256 },
            context,
            ENV,
            base,
          );
          expect(typeof next === "object" && next !== null && "ok" in next && next.ok === true).toBe(true);
          replaced = true;
        }
        return answer;
      },
    });
    expect(replaced).toBe(true);
    expect(result).toMatchObject({
      ok: false,
      code: "RETIRE_ATTEMPT_REPLACED",
      detail: expect.stringContaining(new Date(clock.t).toISOString()),
    });
    expect(deletes).toEqual([]);
  });

  it("answers a request without the approved stack IDs, or naming a stack Warden did not create, with no retry", async () => {
    const { w, deletes, bell, context, decommission, hooks, targets, evidence, confirmation } = world();
    await bell();
    const attempt = await confirmation(decommission.body_sha256);
    const bare = (await invokeGate(
      { attempt, decommission_ref: decommission.body_sha256, step: "stacks" },
      context,
      ENV,
      hooks(),
    )) as RetireResponse;
    expect(bare).toMatchObject({ ok: false, code: "RETIRE_STEP_UNAVAILABLE" });
    expect(JSON.stringify(bare)).not.toContain("again");
    const edge = w.stacks.get(STACK_NAMES.edge);
    if (!edge) throw new Error("missing edge fixture");
    edge.tags = { "wardensec:install": "abcd2346" };
    const foreign = (await invokeGate(
      { attempt, decommission_ref: decommission.body_sha256, step: "cluster", targets, evidence: await evidence() },
      context,
      ENV,
      hooks(),
    )) as RetireResponse;
    expect(foreign).toMatchObject({ ok: false, code: "RETIRE_STACK_DIGEST_MISMATCH" });
    expect(deletes).toEqual([]);
  });

  it("gives a caller of the kube half nothing for a forged or missing commitment", async () => {
    const { cluster, kubeStep, decommission, step, bell, context, hooks } = world();
    await bell();
    const ref = decommission.body_sha256;
    const forged = { genesis: "e".repeat(64), recovery: null };
    expect(await kubeStep({ decommission_ref: ref, step: "cluster", commitments: forged })).toMatchObject({
      ok: false,
      code: "RETIRE_FOLD_DEGRADED",
    });
    expect(
      await kubeStep({ decommission_ref: ref, step: "cluster", commitments: { genesis: null, recovery: null } }),
    ).toMatchObject({ ok: false, code: "RETIRE_FOLD_DEGRADED" });
    expect(await kubeStep({ decommission_ref: ref, step: "cluster" })).toMatchObject({
      ok: false,
      code: "RETIRE_REQUEST_INVALID",
    });
    const extra = { genesis: null, recovery: null, a17_readback: null };
    expect(await kubeStep({ decommission_ref: ref, step: "cluster", commitments: extra })).toMatchObject({
      code: "RETIRE_REQUEST_INVALID",
    });
    // The head's own request never carries commitments: a caller cannot name them there either.
    const viaHead = invokeGate(
      { decommission_ref: ref, step: "cluster", commitments: forged },
      context,
      ENV,
      hooks(),
    ) as Promise<RetireResponse>;
    expect(await viaHead).toMatchObject({ ok: false, code: "RETIRE_REQUEST_INVALID" });
    expect(cluster.calls.filter((c) => c.startsWith("DELETE"))).toEqual([]);
    // The real commitments, passed by the head, still work afterwards.
    expect(await step("cluster")).toMatchObject({ ok: true, step: "cluster" });
  });

  it("acts on no step before the decommission is in force, nor under another hash", async () => {
    const { w, deletes, step, hooks, cluster, bell } = world();
    await bell();
    // One keeper's decommission takes effect after its 1-hour solo lock: a minute before that it is not in force.
    const early = { ...hooks(), now: () => w.L.t + 60 * MIN - MIN };
    expect(await step("cluster", undefined, early)).toMatchObject({ ok: false, code: "RETIRE_NOT_DECOMMISSIONED" });
    expect(await step("stacks", "d".repeat(64))).toMatchObject({ ok: false, code: "RETIRE_NOT_DECOMMISSIONED" });
    expect(cluster.calls.filter((c) => c.startsWith("DELETE"))).toEqual([]);
    expect(deletes).toEqual([]);
  });
});

describe("the approved incarnation across retire invocations", () => {
  it.each(["eks", "ecs"] as const)("refuses a changed forwarding Region before any delete on %s", async (hosting) => {
    const { w, step, bell, deletes, log } = world(hosting);
    await bell();
    expect(await step("cluster")).toMatchObject({ ok: true });
    const hub = w.stacks.get(STACK_NAMES.hub);
    if (!hub) throw new Error("missing hub fixture");
    hub.params.RegionalAuditRegions = "us-east-1";
    expect(await step("stacks")).toMatchObject({
      ok: false,
      code: "RETIRE_STACK_DIGEST_MISMATCH",
      detail: expect.stringContaining("wardensec-member-audit-us-east-1 is extra"),
    });
    expect(deletes).toEqual([]);
    expect(log).toEqual([]);
  });

  it("leaves the signed administrator-phase runtime to the administrator even without a handoff hint", async () => {
    const x = world("ecs");
    expect(await x.step("stacks")).toMatchObject({
      ok: false,
      code: "RETIRE_INCOMPLETE",
      detail: "Continue the approved runtime removal after the hub.",
    });
    expect(x.ecsFailure.sends).toBe(0);
  });

  it("holds a same-name replacement and will not repin it under the same install", async () => {
    const { w, step, targets, deletes, bell } = world();
    await bell();
    expect(await step("cluster")).toMatchObject({ ok: true });
    const edge = w.stacks.get(STACK_NAMES.edge);
    if (!edge) throw new Error("missing edge fixture");
    edge.id = edge.id.replace(/[0-9a-f]$/, "f");
    expect(edge.id).not.toBe(targets[STACK_NAMES.edge]);
    expect(await step("stacks")).toMatchObject({ ok: false });
    const old = targets[STACK_NAMES.edge];
    targets[STACK_NAMES.edge] = edge.id;
    expect(await step("stacks")).toMatchObject({ ok: false });
    targets[STACK_NAMES.edge] = old ?? null;
    expect(deletes).toEqual([]);
  });

  it("requires the retire role's submission record as well as a completed provider operation", async () => {
    const { w, step, deletes, bell, decommission, tokenRef, targets } = world();
    await bell();
    expect(await step("cluster")).toMatchObject({ ok: true });
    expect(await step("stacks")).toMatchObject({ ok: true });
    const id = targets[STACK_NAMES.edge];
    if (!id) throw new Error("missing approved edge");
    const { key } = retirementSubmission(
      decommission.body_sha256,
      STACK_NAMES.edge,
      id,
      removalToken(id, ENV.INSTALL_ID, tokenRef),
    );
    const i = w.authority.objects.findIndex((row) => row.key === key);
    expect(i).toBeGreaterThanOrEqual(0);
    w.authority.objects.splice(i, 1);
    const before = [...deletes];
    expect(await step("stacks")).toMatchObject({ ok: false, code: "RETIRE_STACK_DIGEST_MISMATCH" });
    expect(deletes).toEqual(before);
  });

  it("finishes from the pinned set when a re-run no longer finds the stacks an earlier run removed", async () => {
    // An uninstall cut off partway: every stack but the hub went, and the hub's delete ran out the invocation and then
    // failed. The re-run comes from a machine without the first run's journal, so what it reads by name finds none of
    // the removed stacks.
    const { w, step, timedStep, deletes, deleting, clock, targets, bell } = world();
    await bell();
    expect(await step("cluster")).toMatchObject({ ok: true });
    deleting.set(STACK_NAMES.hub, { until: Number.POSITIVE_INFINITY, end: "DELETE_FAILED" });
    expect(await timedStep("stacks", 890_000)).toMatchObject({ ok: false, code: "RETIRE_INCOMPLETE" });
    deleting.set(STACK_NAMES.hub, { until: clock.t, end: "DELETE_FAILED" });
    expect([...w.stacks.keys()].sort()).toEqual([STACK_NAMES.base, STACK_NAMES.gate, STACK_NAMES.hub].sort());
    // The workstation reads the original identities from the manifest, including deleted stacks.
    expect(targets[STACK_NAMES.hub]).not.toBeNull();
    const again = await timedStep("stacks", 890_000);
    expect(again, JSON.stringify(again)).toMatchObject({ ok: true, step: "stacks" });
    expect([...w.stacks.keys()].sort()).toEqual([STACK_NAMES.base, STACK_NAMES.gate]);
    expect(deletes.filter((d) => d.includes(` ${STACK_NAMES.hub} `))).toHaveLength(2);
    expect(await step("store")).toMatchObject({ ok: false, step: "store", code: "RETIRE_STEP_UNAVAILABLE" });
    expect(w.release.objects.length).toBeGreaterThan(0);
  });

  /** A Defend stack made after the set was pinned (Defend turned on), run as `role`. */
  const lateDefend = (w: HeadWorld, role: string) => {
    w.stack("defend", {});
    const defend = w.stacks.get(STACK_NAMES.defend);
    if (!defend) throw new Error("missing defend fixture");
    defend.id = defend.id.replace(/[0-9a-f]{12}$/, "0123456789ab");
    defend.tags = { "wardensec:install": ENV.INSTALL_ID };
    defend.role = role;
    return defend;
  };

  it.each([
    ["defend", STACK_NAMES.defend],
    ["memberDefend", STACK_NAMES.memberDefend],
  ] as const)("deletes a pinned %s stack whose first create rolled back", async (key, name) => {
    const { w, step, deletes, bell } = world("eks", key);
    await bell();
    expect(await step("cluster")).toMatchObject({ ok: true });
    expect(await step("stacks")).toMatchObject({ ok: true });
    expect(deletes.some((line) => line.includes(` ${name} `))).toBe(true);
    expect(w.stacks.has(name)).toBe(false);
  });

  it("keeps a stack which appeared after approval, even when it belongs to this install", async () => {
    const { w, step, deletes, targets, bell } = world();
    await bell();
    expect(targets[STACK_NAMES.defend]).toBeNull();
    expect(await step("cluster")).toMatchObject({ ok: true });
    const late = lateDefend(w, `arn:aws:iam::${ACCOUNT}:role/Wardensec-Deploy`);
    expect(await step("stacks")).toMatchObject({
      ok: false,
      code: "RETIRE_STACK_DIGEST_MISMATCH",
      detail: expect.stringContaining("wardensec-defend is extra"),
    });
    targets[STACK_NAMES.defend] = late.id;
    expect(await step("stacks")).toMatchObject({
      ok: false,
      code: "RETIRE_STACK_DIGEST_MISMATCH",
      detail: expect.stringContaining("wardensec-defend is extra"),
    });
    expect(deletes).toEqual([]);
  });

  it("stops, naming it, at a stack made after the set was pinned that is not this install's, and keeps the store", async () => {
    const { w, step, deletes, bell } = world();
    await bell();
    expect(await step("cluster")).toMatchObject({ ok: true });
    lateDefend(w, `arn:aws:iam::${ACCOUNT}:role/Customer-Admin`);
    const st = await step("stacks");
    expect(st).toMatchObject({ ok: false, step: "stacks", code: "RETIRE_STACK_DIGEST_MISMATCH" });
    expect(JSON.stringify(st)).toContain(STACK_NAMES.defend);
    expect(deletes).toEqual([]);
    expect(w.stacks.has(STACK_NAMES.cluster) && w.stacks.has(STACK_NAMES.hub)).toBe(true);
    expect(await step("store")).toMatchObject({ ok: false, step: "store", code: "RETIRE_STACK_DIGEST_MISMATCH" });
    expect(w.release.objects.length).toBeGreaterThan(0);
    expect(w.stacks.has(STACK_NAMES.defend)).toBe(true);
  });

  it("takes the completed delete after a lost acknowledgement and issues no second delete", async () => {
    const { step, deletes, loseDelete, bell } = world();
    await bell();
    expect(await step("cluster")).toMatchObject({ ok: true });
    loseDelete.add(STACK_NAMES.edge);
    expect(await step("stacks")).toMatchObject({ ok: false, code: "RETIRE_DELETE_FAILED" });
    expect(deletes.filter((d) => d.includes(` ${STACK_NAMES.edge} `))).toHaveLength(1);
    expect(await step("stacks")).toMatchObject({ ok: true });
    expect(deletes.filter((d) => d.includes(` ${STACK_NAMES.edge} `))).toHaveLength(1);
  });
});

describe("gate exclusion for the administrator's signed ECS phase", () => {
  // The administrator's send, readback and retry cases run through src/install/uninstall-ports.test.ts.
  it.each(["CREATE_COMPLETE", "ROLLBACK_COMPLETE", "DELETE_IN_PROGRESS", "DELETE_FAILED"])(
    "never sends an original delete or retry for a runtime in %s even after its blockers settle",
    async (status) => {
      const x = world("ecs");
      const runtime = x.w.stacks.get(STACK_NAMES.runtime);
      if (!runtime) throw new Error("missing runtime");
      runtime.status = status;
      const first = await x.step("stacks");
      expect(first).toMatchObject({
        ok: false,
        code: "RETIRE_INCOMPLETE",
        detail: "Continue the approved runtime removal after the hub.",
      });
      x.ecsFailure.settled = true;
      x.w.deployTags.clear();
      x.w.deployAttached.clear();
      await Promise.all([x.step("stacks"), x.step("stacks")]);
      expect(x.ecsFailure.sends).toBe(0);
      expect(x.operations).not.toContain("StopTask");
      expect(x.deletes.some((d) => d.includes(` ${STACK_NAMES.runtime} `))).toBe(false);
      expect(x.w.deployTags.size).toBe(0);
      expect(x.w.deployAttached.size).toBe(0);
    },
  );
  it.each(["absent", "unread", "mismatch"] as const)("preserves the initial %s refusal", async (readFault) => {
    const x = world("ecs");
    x.ecsFailure.readFault = readFault;
    expect(await x.step("stacks")).toMatchObject({
      ok: false,
      code: readFault === "mismatch" ? "RETIRE_STEP_UNAVAILABLE" : "RETIRE_INCOMPLETE",
    });
    expect(x.ecsFailure.sends).toBe(0);
  });
});

describe("the retire stack set inside one deploy window (retire/wiring.ts)", () => {
  const LEASE = /^wardensec:window:retire:[0-9a-f]{16}$/;
  const EDGE: StackRef = { region: REGION, stack: STACK_NAMES.edge };
  /** A run past the bell and the cluster step, so the stacks step may start. */
  async function ready() {
    const x = world();
    await x.bell();
    expect(await x.step("cluster")).toMatchObject({ ok: true, step: "cluster" });
    return x;
  }
  const exact = (targets: ReturnType<typeof world>["targets"], decommission: string, ref: StackRef = EDGE) => {
    const id = targets[ref.stack] ?? "";
    return {
      ...ref,
      token: removalToken(id, ENV.INSTALL_ID, decommission),
      exact: { stackId: id, owner: ENV.INSTALL_ID },
    };
  };
  function opening(log: ReturnType<typeof world>["log"], ref: ReturnType<typeof exact>) {
    const i = log.findIndex((e) => e.op === "TagRole" && e.keys.includes(markerKey(ref)));
    expect(i, "the window opened with the stack's marker").toBeGreaterThanOrEqual(0);
    const lease = log[i]?.keys.find((k) => LEASE.test(k)) as string;
    expect(log[i]?.keys).toEqual(
      [
        lease,
        ...(ref.stack === STACK_NAMES.edge ? [lease.replace(":window:", ":window:targets:")] : []),
        markerKey(ref),
      ].sort(),
    );
    return { i, lease };
  }

  it.each(["standing", "exact", "completion"] as const)(
    "retries the %s read during resumed stack retirement and refuses an exhausted read",
    async (site) => {
      const x = await ready();
      expect(await x.step("stacks")).toMatchObject({ ok: true });
      const deletes = [...x.deletes];
      const id = x.targets[STACK_NAMES.edge];
      const hooks = x.hooks();

      for (const persistent of [true, false]) {
        let namedReads = 0;
        let faults = 0;
        const sleep = vi.fn((_ms: number) => Promise.resolve());
        const result = await x.step("stacks", x.decommission.body_sha256, {
          ...hooks,
          sleep,
          async transport(request) {
            const form = new URLSearchParams(request.body.toString());
            const name = form.get("StackName");
            const action = form.get("Action");
            const named = action === "DescribeStacks" && name === STACK_NAMES.edge;
            if (named) namedReads++;
            // The first named read belongs to checkSignedStacks. The next is standing's replacement check.
            const target =
              site === "standing"
                ? named && namedReads > 1
                : name === id && action === (site === "exact" ? "DescribeStacks" : "DescribeStackEvents");
            if (target && (persistent || faults < 2)) {
              faults++;
              if (faults === 2)
                throw new AwsError("cloudformation", action ?? "", "throttled", 400, "Throttling", null);
              throw new TransportError("network", "socket hang up");
            }
            return await hooks.transport(request);
          },
        });
        expect(result, JSON.stringify(result)).toMatchObject({ ok: !persistent });
        expect(faults).toBe(persistent ? 4 : 2);
        expect(sleep.mock.calls.flat()).toEqual(persistent ? [200, 500, 1000] : [200, 500]);
        expect(x.deletes).toEqual(deletes);
      }
    },
  );

  it.each(["expiry", "attempt read"] as const)("closes the settled lease between deletes on %s", async (fault) => {
    const x = await ready();
    const until = fold(x.w.L.input(), x.w.L.now(3 * DAY + 10 * MIN)).install_records.decommissions[0]?.until_ms;
    if (!until) throw new Error("missing signed removal deadline");
    if (fault === "expiry") x.clock.t = until - 30_000;
    const base = x.hooks();
    let interrupted = false;
    const result = await x.step("stacks", x.decommission.body_sha256, {
      ...base,
      transport: async (request) => {
        const form = new URLSearchParams(request.body.toString());
        if (
          x.deletes.length === 1 &&
          fault === "attempt read" &&
          request.method === "GET" &&
          request.host.startsWith("wardensec-state-") &&
          request.path.includes("attempt")
        ) {
          interrupted = true;
          return s3Error(403, "AccessDenied");
        }
        const answer = await base.transport(request);
        if (
          !interrupted &&
          fault === "expiry" &&
          x.deletes.length === 1 &&
          form.get("Action") === "DescribeStacks" &&
          form.get("StackName") === x.targets[STACK_NAMES.address]
        ) {
          interrupted = true;
          x.clock.t = until;
        }
        return answer;
      },
    });
    expect(interrupted, JSON.stringify(result)).toBe(true);
    expect(result.ok).toBe(false);
    if (fault === "expiry") expect(result).toMatchObject({ code: "RETIRE_NOT_DECOMMISSIONED" });
    expect(x.deletes).toHaveLength(1);
    expect(x.log.filter((e) => e.op === "AttachRolePolicy")).toHaveLength(WINDOW_POLICY_COUNT);
    expect(x.w.deployAttached.size).toBe(0);
    expect(x.log.filter((e) => e.op === "DetachRolePolicy")).toHaveLength(WINDOW_POLICY_COUNT);
  });

  function serialRemoval(x: ReturnType<typeof world>) {
    const scope = { account: ACCOUNT, region: REGION, install: ENV.INSTALL_ID, partition: "aws" };
    const roleArn = serialRoleArn(ACCOUNT, "aws");
    const fuseArn = `arn:aws:iam::${ACCOUNT}:policy/Wardensec-Deploy-${x.hosting === "ecs" ? "Ecs-" : ""}Fuse`;
    x.w.deployTags.set("product", "wardensec");
    x.w.deployTags.set("wardensec:install", ENV.INSTALL_ID);
    x.w.deployTags.set("wardensec:hosting", x.hosting);
    x.w.deployAttached.add(fuseArn);
    for (const s of x.w.stacks.values()) if (s.role?.endsWith("Wardensec-Deploy")) s.role = roleArn;
    const plan = x.decommission.body_sha256;
    const run = serialRunId(plan);
    const rev1 = "00000000-0000-4000-8000-000000000010";
    const initial = {
      protocol: 2,
      revision: rev1,
      previous: null,
      transition: "00000000-0000-4000-8000-000000000011",
      run,
      plan,
      scope: serialEstateDigest(scope),
      role: serialRoleIntent(scope),
      owner: "00000000-0000-4000-8000-000000000002",
      epoch: null,
      phase: "admitted",
      lease: null,
      manifest: null,
      claims: [],
      pending: null,
      sample: null,
      frozen: null,
      final: null,
    };
    const v1 = x.w.release.put("deploy-window.json", canon(initial)).versionId;
    x.w.release.put(
      "deploy-window.json",
      closeJournalBytes({
        protocol: 3,
        revision: "00000000-0000-4000-8000-000000000012",
        previous: rev1,
        transition: "00000000-0000-4000-8000-000000000013",
        run,
        plan,
        scope: initial.scope,
        role: serialPhysicalRole(roleArn, x.declared.roleId),
        owner: initial.owner,
        epoch: null,
        initialVersion: encodeInitialVersion(v1),
        phase: "admitted",
        manifest: null,
        lease: null,
        claims: [],
        pending: null,
        sample: null,
        frozen: null,
        final: null,
      }).toString("utf8"),
    );
    const baseStack = x.w.stacks.get(STACK_NAMES.base);
    if (!baseStack) throw new Error("missing base stack");
    baseStack.params.DeployJournalVersion = v1;
    baseStack.params.InstallId = ENV.INSTALL_ID;
    baseStack.outputs.DeployRoleArn = roleArn;
    baseStack.role = undefined;
    const base = x.hooks(true);
    const v2Transport = async (request: HttpRequest): Promise<HttpResponse> => {
      const form = new URLSearchParams(request.body.toString());
      if (
        form.get("Action") === "ListRoleTags" &&
        form.get("RoleName") === "Wardensec-Hub-ReadOnly" &&
        x.deletes.some((d) => d.split(" ")[1] === STACK_NAMES.hub)
      ) {
        return {
          status: 404,
          headers: {},
          body: Buffer.from("<ErrorResponse><Error><Code>NoSuchEntity</Code></Error></ErrorResponse>"),
        };
      }
      let forwarded = request;
      const isV2Iam = request.host === "iam.amazonaws.com" && form.get("RoleName") === "Wardensec-DeployV2";
      if (isV2Iam) {
        form.set("RoleName", "Wardensec-Deploy");
        forwarded = { ...request, body: Buffer.from(form.toString()) };
      }
      const answer = await base.transport(forwarded);
      if (request.host.startsWith(`${ENV.RELEASE_BUCKET}.s3.`)) {
        return { ...answer, headers: { ...answer.headers, date: new Date(x.clock.t).toUTCString() } };
      }
      if (isV2Iam && form.get("Action") === "GetRole") {
        return {
          ...answer,
          body: Buffer.from(answer.body.toString("utf8").replaceAll("Wardensec-Deploy", "Wardensec-DeployV2")),
        };
      }
      return answer;
    };
    const invoke = async (step: "stacks" | "verify-cluster", transport = v2Transport) =>
      invokeGate(
        {
          decommission_ref: plan,
          step,
          targets: x.targets,
          evidence: await x.evidence(),
          ...(step === "stacks"
            ? {
                attempt: await x.confirmation(plan),
                ...(x.hosting === "eks" ? { kube_objects: x.cluster.approved } : {}),
              }
            : {}),
        },
        x.context,
        { ...ENV, DEPLOY_ROLE_SUFFIX: "V2", ...(x.hosting === "ecs" ? { HOSTING: "ecs" } : {}) },
        { ...base, transport },
      ) as Promise<RetireResponse>;
    return { fuseArn, v2Transport, invoke };
  }

  it.each([0, 30, 120])(
    "closes the held window when the final stack read spends the delete reserve, resumed %i minutes later",
    async (later) => {
      const name = "wardensec-member-audit-sa-east-1";
      const x = world("eks", undefined, { [name]: "sa-east-1" }, true);
      await x.bell();
      expect(await x.step("cluster")).toMatchObject({ ok: true });
      const { fuseArn, invoke, v2Transport } = serialRemoval(x);
      const id = x.targets[name];
      if (!id) throw new Error("missing approved regional stack");
      const { key } = retirementSubmission(
        x.decommission.body_sha256,
        name,
        id,
        removalToken(id, ENV.INSTALL_ID, x.tokenRef),
      );
      let prepared = false;
      x.timer.left = () => (prepared ? 419_999 : 890_000);
      const first = await invoke("stacks", async (request) => {
        const result = await v2Transport(request);
        const form = new URLSearchParams(request.body.toString());
        if (form.get("Action") === "ListStackResources" && form.get("StackName") === id && x.w.authority.latest(key)) {
          prepared = true;
        }
        return result;
      });
      expect(prepared).toBe(true);
      expect(first, JSON.stringify(first)).toMatchObject({
        ok: false,
        step: "stacks",
        code: "RETIRE_INCOMPLETE",
        detail: RETIRE_BATCH_PAUSED,
        done: [],
      });
      expect(x.deletes).toEqual([]);
      expect(x.operations).not.toContain("DeleteStack");
      expect(x.log.some((e) => e.op === "AttachRolePolicy")).toBe(true);
      expect([...x.w.deployAttached]).toEqual([fuseArn]);
      const held = JSON.parse(x.w.release.latest("deploy-window.json")?.body.toString() ?? "{}");
      expect(held).toMatchObject({ phase: "sample1", claims: [], pending: null, sample: { second: null } });

      x.timer.left = () => 890_000;
      x.clock.t += later * MIN;
      const record = fold(x.w.L.input(), x.w.L.now(2 * DAY + 10 * MIN)).install_records.decommissions[0];
      const attempt = await x.confirmation(x.decommission.body_sha256);
      if (!record || !attempt) throw new Error("missing signed removal");
      await resumeSerialRemoval(x, record, attempt, {
        invoke: () => invoke("stacks"),
        async check(retry) {
          if (later) {
            expect(x.clock.t).toBeGreaterThan(held.lease.until);
            const journal = x.w.release.latest("deploy-window.json");
            const stack = x.w.stacks.get(name);
            if (!stack) throw new Error("missing kept stack");
            const { status } = stack;
            // A stack another operation moved is no proof that this delete never started.
            stack.status = "UPDATE_IN_PROGRESS";
            expect(await retry()).toMatchObject({ failed: "RetireDeployWindowBusy" });
            stack.status = status;
            const foreign = "wardensec:window:gate:1234567890abcdef";
            x.w.deployTags.set(foreign, String(Math.floor(x.clock.t / 1000) + 300));
            expect(await retry()).toMatchObject({ failed: "RetireDeployWindowBusy" });
            x.w.deployTags.delete(foreign);
            expect(x.w.release.latest("deploy-window.json")).toEqual(journal);
            expect(x.deletes).toEqual([]);
          }
          const second = await retry();
          expect(second, JSON.stringify(second)).toMatchObject({ failed: "RetireIncomplete" });
        },
      });
      expect(x.deletes.filter((d) => d.split(" ")[1] === name)).toHaveLength(1);
    },
  );

  it.each(["seals", "runs out of time", "cannot start"] as const)(
    "pauses when a stack delete finishes with 90 seconds left and its close %s",
    async (close) => {
      const regions = ["eu-west-1", "sa-east-1"];
      const audit = regions.map((region) => `wardensec-member-audit-${region}`);
      const x = world("eks", undefined, Object.fromEntries(regions.map((region, i) => [audit[i], region])), true);
      await x.bell();
      expect(await x.step("cluster")).toMatchObject({ ok: true });
      const { invoke, v2Transport } = serialRemoval(x);
      // Slow reads can take the remaining time below the journal's signing margin before or after the marker goes.
      let short = false;
      x.timer.left = () => (!x.deletes.length ? 890_000 : short ? 59_000 : 90_000);
      const first = await invoke("stacks", async (request) => {
        const answer = await v2Transport(request);
        const action = new URLSearchParams(request.body.toString()).get("Action");
        const moved = x.gone.size > 0 && action === "DescribeStackEvents";
        if (close === "cannot start" ? moved : close !== "seals" && action === "UntagRole") short = true;
        return answer;
      });
      expect(first, JSON.stringify(first)).toEqual({
        ok: false,
        step: "stacks",
        code: "RETIRE_INCOMPLETE",
        detail: RETIRE_BATCH_PAUSED,
        done: close === "cannot start" ? [] : [`stack ${audit[0]}`],
      });
      expect(x.deletes.map((d) => d.split(" ")[1])).toEqual([audit[0]]);
      const head = JSON.parse(x.w.release.latest("deploy-window.json")?.body.toString() ?? "{}");
      expect(head).toMatchObject({ pending: null, lease: { until: expect.any(Number) } });
      if (close === "seals") expect(head.phase).toBe("sample1");
      else expect(["active", "closing"]).toContain(head.phase);
      x.timer.left = () => 890_000;
      x.clock.t = head.lease.until + 20 * MIN;
      const record = fold(x.w.L.input(), x.w.L.now(2 * DAY + 10 * MIN)).install_records.decommissions[0];
      const attempt = await x.confirmation(x.decommission.body_sha256);
      if (!record || !attempt) throw new Error("missing signed removal");
      await resumeSerialRemoval(x, record, attempt, {
        invoke: () => invoke("stacks"),
        async check(retry) {
          const second = await retry();
          expect(second, JSON.stringify(second)).toMatchObject({ failed: "RetireIncomplete" });
        },
      });
      expect(x.deletes.map((d) => d.split(" ")[1]).slice(0, 2)).toEqual(audit);
    },
  );

  it("stops before the next regional delete, seals an empty role and resumes in a fresh invocation", async () => {
    const regions = ["eu-west-1", "eu-west-2", "sa-east-1"];
    const audit = regions.map((region) => `wardensec-member-audit-${region}`);
    const x = world("eks", undefined, Object.fromEntries(regions.map((region, i) => [audit[i], region])), true);
    await x.bell();
    expect(await x.step("cluster")).toMatchObject({ ok: true });
    const { fuseArn, invoke } = serialRemoval(x);
    x.timer.left = () => (x.deletes.length >= 2 ? 419_999 : 890_000);
    const first = await invoke("stacks");
    expect(first, JSON.stringify(first)).toMatchObject({
      ok: false,
      code: "RETIRE_INCOMPLETE",
      detail: RETIRE_BATCH_PAUSED,
      done: audit.slice(0, 2).map((name) => `stack ${name}`),
    });
    expect(x.deletes.map((d) => d.split(" ")[1])).toEqual(audit.slice(0, 2));
    expect([...x.w.deployAttached]).toEqual([fuseArn]);
    expect([...x.w.deployTags.keys()].some((key) => key.startsWith("wardensec:window:stack:"))).toBe(false);
    const read = () => JSON.parse(x.w.release.latest("deploy-window.json")?.body.toString() ?? "{}");
    const held = read();
    expect(held).toMatchObject({ phase: "sample1", claims: [], pending: null, sample: { second: null } });
    x.timer.left = () => 890_000;
    const record = fold(x.w.L.input(), x.w.L.now(2 * DAY + 10 * MIN)).install_records.decommissions[0];
    const attempt = await x.confirmation(x.decommission.body_sha256);
    if (!record || !attempt) throw new Error("missing signed removal");
    await resumeSerialRemoval(x, record, attempt, {
      invoke: () => invoke("stacks"),
      // Live: the next batch refused with RetireDeployWindowBusy, because the uninstall did not name the signed removal
      // to its window, so the seal its own last batch left read as another operation's until the lease ran out.
      async check(retry, unsigned) {
        const journal = x.w.release.latest("deploy-window.json");
        expect(await unsigned()).toMatchObject({ failed: "RetireDeployWindowBusy" });
        expect(x.w.release.latest("deploy-window.json")).toEqual(journal);
        const second = await retry();
        expect(x.clock.t).toBeLessThan(held.lease.until);
        expect(second, JSON.stringify(second)).toMatchObject({ failed: "RetireIncomplete" });
      },
    });
    expect(
      x.w.release.objects.some((o) => {
        if (o.key !== "deploy-window.json") return false;
        const record = JSON.parse(o.body.toString());
        return record.phase === "released" && record.sample?.id === held.sample.id && record.sample.second !== null;
      }),
    ).toBe(true);
    expect(x.deletes.map((d) => d.split(" ")[1]).slice(0, 3)).toEqual(audit);
    expect([...x.w.deployAttached]).toEqual([fuseArn]);
  });

  it.each([
    { delay: 235_000, end: "finishes and closes" },
    { delay: 400_000, end: "is still running" },
  ])("starts a regional delete with 420 seconds left, and one that takes $delay ms $end", async ({ delay }) => {
    const name = "wardensec-member-audit-sa-east-1";
    const x = world("eks", undefined, { [name]: "sa-east-1" }, true);
    await x.bell();
    expect(await x.step("cluster")).toMatchObject({ ok: true });
    const { fuseArn, invoke } = serialRemoval(x);
    x.deleting.set(name, { until: Infinity, delay, end: "gone" });
    // The clock starts at the delete: everything before it leaves exactly the start guard.
    let started: number | undefined;
    x.timer.left = () => {
      if (x.deletes.length) started ??= x.clock.t;
      return 420_000 - (started === undefined ? 0 : x.clock.t - started);
    };
    const result = await invoke("stacks");
    expect(x.deletes.map((d) => d.split(" ")[1])).toEqual([name]);
    const left = x.timer.left();
    const head = JSON.parse(x.w.release.latest("deploy-window.json")?.body.toString() ?? "{}");
    if (delay < 240_000) {
      // The window closed in this invocation: only the permanent fuse stays attached.
      expect(result, JSON.stringify(result)).toMatchObject({ detail: RETIRE_BATCH_PAUSED, done: [`stack ${name}`] });
      expect(head).toMatchObject({ phase: "sample1", pending: null });
      expect([...x.w.deployAttached]).toEqual([fuseArn]);
      expect(left).toBeGreaterThan(60_000);
    } else {
      // The wait ends inside the last three minutes, not in the last one, and leaves the delete its marker.
      expect(result, JSON.stringify(result)).toMatchObject({ ok: false, code: "RETIRE_INCOMPLETE", done: [] });
      expect(head).toMatchObject({ phase: "active", claims: [{ state: "accepted" }] });
      expect(left).toBeLessThan(180_000);
      expect(left).toBeGreaterThanOrEqual(160_000);
    }
  });

  it.each(["unverified completion", "lost untag reply"] as const)(
    "stops the serial handoff on %s and keeps the exact evidence for recovery",
    async (fault) => {
      const x = world("ecs", undefined, {}, true);
      await x.bell();
      const { invoke, v2Transport } = serialRemoval(x);
      if (fault === "unverified completion") x.ecsFailure.token = "unrelated-delete";
      const result = await invoke("stacks", async (req) => {
        const response = await v2Transport(req);
        if (new URLSearchParams(req.body.toString()).get("Action") === "UntagRole")
          throw new Error("lost marker removal reply");
        return response;
      });
      expect(result.ok).toBe(false);
      expect(x.deletes).toHaveLength(1);
      const head = JSON.parse(x.w.release.latest("deploy-window.json")?.body.toString() ?? "{}");
      const manifest = JSON.parse(x.w.release.latest(`gate/window-receipts/${head.manifest}`)?.body.toString() ?? "{}");
      const ref = exact(x.targets, x.tokenRef);
      expect(manifest.tags[markerKey(ref)]).toBe(markerValue(ref));
      expect(head.phase).toBe("active");
      const submitted = fault === "lost untag reply";
      expect(head.claims[0].state).toBe(submitted ? "reconciled" : "accepted");
      expect(x.log.filter((row) => row.op === "UntagRole")).toHaveLength(submitted ? 1 : 0);
      if (submitted) expect(head.pending).toMatchObject({ action: "untag", state: "unknown" });
      else expect(x.w.deployTags.get(markerKey(ref))).toBe(markerValue(ref));
    },
  );

  it.each(["ecs", "eks"] as const)(
    "resumes the signed 16-region %s removal after retire times out on sa-east-1",
    async (hosting) => {
      const regions = [
        "ap-northeast-1",
        "ap-northeast-2",
        "ap-northeast-3",
        "ap-south-1",
        "ap-southeast-1",
        "ap-southeast-2",
        "ca-central-1",
        "eu-central-1",
        "eu-north-1",
        "eu-west-1",
        "eu-west-2",
        "eu-west-3",
        "sa-east-1",
        "us-east-1",
        "us-west-1",
        "us-west-2",
      ];
      const audit = regions.map((region) => `wardensec-member-audit-${region}`);
      const x = world(hosting, undefined, Object.fromEntries(regions.map((region, i) => [audit[i], region])), true);
      await x.bell();
      if (hosting === "eks") expect(await x.step("cluster")).toMatchObject({ ok: true });
      const { invoke } = serialRemoval(x);
      const pending = "wardensec-member-audit-sa-east-1";
      x.deleting.set(pending, { until: Infinity, end: "gone" });
      x.timer.left = () => (x.deletes.length === 13 ? 66_000 : 890_000);
      const first = await invoke("stacks");
      expect(first, JSON.stringify(first)).toMatchObject({
        ok: false,
        code: "RETIRE_INCOMPLETE",
        done: audit.slice(0, 12).map((name) => `stack ${name}`),
      });
      const markers = () => [...x.w.deployTags].filter(([key]) => key.startsWith("wardensec:window:stack:"));
      expect(x.deletes.map((d) => d.split(" ")[1])).toEqual(audit.slice(0, 13));
      expect(markers()).toEqual([[expect.any(String), expect.stringContaining(pending)]]);
      expect(x.log.filter((row) => row.op === "UntagRole")).toHaveLength(12);
      const head = JSON.parse(x.w.release.latest("deploy-window.json")?.body.toString() ?? "{}");
      expect(head).toMatchObject({ phase: "active", claims: [{ state: "accepted" }] });
      // Exercise the old 13-marker inventory too, including the exact durable inventory that
      // the interrupted writer left behind. The new writer leaves only the unfinished delete.
      if (hosting === "eks") {
        const prior = JSON.parse(x.w.release.latest(`gate/window-receipts/${head.manifest}`)?.body.toString() ?? "{}");
        for (const stack of audit.slice(0, 12)) {
          const stackId = x.targets[stack];
          if (!stackId) throw new Error("missing approved regional audit stack");
          const ref = {
            region: stackId.split(":")[3] as string,
            stack,
            exact: { stackId, owner: ENV.INSTALL_ID },
            token: removalToken(stackId, ENV.INSTALL_ID, x.tokenRef),
          };
          prior.tags[markerKey(ref)] = markerValue(ref);
          x.w.deployTags.set(markerKey(ref), markerValue(ref));
        }
        head.manifest = windowCloseDigest(Buffer.from(canon(prior)));
        x.w.release.put(`gate/window-receipts/${head.manifest}`, canon(prior));
        x.w.release.put("deploy-window.json", closeJournalBytes(head).toString());
        expect(markers()).toHaveLength(13);
      }
      const record = fold(x.w.L.input(), x.w.L.now(2 * DAY + 10 * MIN)).install_records.decommissions[0];
      const attempt = await x.confirmation(x.decommission.body_sha256);
      if (!record || !attempt) throw new Error("missing signed removal");
      await resumeSerialRemoval(x, record, attempt, {
        invoke: () => invoke("stacks"),
        async check(retry) {
          const retained = markers();
          const journal = x.w.release.latest("deploy-window.json");
          const foreign = "wardensec:window:gate:1234567890abcdef";
          x.w.deployTags.set(foreign, String(Math.floor(x.clock.t / 1000) + 300));
          expect(await retry()).toMatchObject({ failed: "RetireDeployWindowBusy" });
          x.w.deployTags.delete(foreign);
          expect(await retry()).toMatchObject({
            failed: "RetireWindowSettling",
            retryAt: head.lease.until + 1000,
          });
          x.clock.t = head.lease.until + 20 * MIN;
          expect(await retry()).toMatchObject({
            failed: "RetireWindowSettling",
            retryAt: x.clock.t + MIN,
          });
          const stack = x.w.stacks.get(pending);
          if (stack?.status !== "DELETE_IN_PROGRESS") throw new Error("missing pending deletion");
          stack.status = "DELETE_COMPLETE";
          x.gone.set(stack.id, stack);
          x.w.stacks.delete(pending);
          x.deleting.delete(pending);
          const approvedToken = stack.token;
          stack.token = "another-deletion";
          expect(await retry()).toMatchObject({ failed: "RetireDeployWindowBusy" });
          stack.token = approvedToken;
          x.w.deployTags.set(foreign, String(Math.floor(x.clock.t / 1000) + 300));
          expect(await retry()).toMatchObject({ failed: "RetireDeployWindowBusy" });
          expect(x.w.deployTags.has(foreign)).toBe(true);
          x.w.deployTags.delete(foreign);
          expect(x.w.release.latest("deploy-window.json")).toEqual(journal);
          expect(markers()).toEqual(retained);
          expect(x.deletes).toHaveLength(13);
          x.timer.left = () => 890_000;
          const second = await retry();
          expect(second, JSON.stringify(second)).toMatchObject({ failed: "RetireIncomplete" });
          expect(x.deletes.map((d) => d.split(" ")[1])).toEqual([
            ...audit,
            ...RETIRE_STACK_ORDER.filter((name) => name !== STACK_NAMES.runtime && x.targets[name] !== null),
          ]);
          expect(x.windowAtDelete.every(Boolean)).toBe(true);
        },
      });
      await resumeSerialRemoval(x, record, attempt);
      expect(markers()).toEqual([]);
    },
  );

  it("verifies the pinned cluster without settling a failed V2 open, then settles and retires after a long drain", async () => {
    const x = await ready();
    const { fuseArn, v2Transport, invoke } = serialRemoval(x);
    const fuse = x.w.fuseVersions.get(fuseArn);
    if (!fuse) throw new Error("missing deploy fuse");
    const deadline = () => Math.floor(x.clock.t / 1000) + LEASE_TTL_SECONDS + FUSE_GRACE_SECONDS;
    fuse.versions.push({ id: `v${fuse.next++}`, text: fuseDocumentText(deadline()) });
    x.clock.t += 16 * MIN;
    const journal = () => x.w.release.latest("deploy-window.json");
    const failed = await invoke("stacks", (req) => {
      if (req.path.endsWith("/wardensec-applier-fuse/invocations"))
        return Promise.resolve({
          status: 429,
          headers: {},
          body: Buffer.from('{"__type":"TooManyRequestsException"}'),
        });
      return v2Transport(req);
    });
    expect(failed).toMatchObject({ ok: false, code: "RETIRE_DEPLOY_WINDOW_REFUSED" });
    expect(x.deletes).toEqual([]);
    const sealed = journal();
    expect(JSON.parse(sealed?.body.toString() ?? "{}")).toMatchObject({ phase: "sample1", sample: { second: null } });
    x.operations.length = 0;
    expect(await invoke("verify-cluster")).toMatchObject({ ok: true, step: "verify-cluster", done: [] });
    expect(journal()?.versionId).toBe(sealed?.versionId);
    expect(
      x.operations.filter((op) => !["GET", "HEAD", "DescribeStacks", "ListRoleTags", "verify-cluster"].includes(op)),
    ).toEqual([]);

    x.clock.t += 16 * MIN;
    vi.useFakeTimers({ toFake: ["Date"], now: x.clock.t });
    try {
      const required = deadline();
      const result = await invoke("stacks");
      expect(result, JSON.stringify(result)).toMatchObject({
        ok: false,
        code: "RETIRE_INCOMPLETE",
        detail: expect.stringContaining("settling"),
      });
      expect(x.operations).toContain("fuse-clock");
      expect(parseFuseDocument(fuse.versions.at(-1)?.text ?? "")?.deadlineS).toBeGreaterThanOrEqual(required);
      expect(x.deletes.map((d) => d.split(" ")[1])).toEqual(
        RETIRE_STACK_ORDER.filter((name) => x.targets[name] !== null),
      );
      expect([...x.w.deployAttached]).toEqual([fuseArn]);
      expect(
        x.w.release.objects.some(
          (o) => o.key === "deploy-window.json" && JSON.parse(o.body.toString()).phase === "released",
        ),
      ).toBe(true);
      expect(await invoke("stacks")).toMatchObject({ ok: false, code: "RETIRE_FOLD_DEGRADED" });
    } finally {
      vi.useRealTimers();
    }
  });

  it.each(["eks", "ecs", "interrupted"] as const)(
    "hands the signed %s retirement to the administrator after the hub role is gone",
    async (mode) => {
      const hosting = mode === "interrupted" ? "eks" : mode;
      const x = world(hosting, undefined, {}, true);
      await x.bell();
      if (hosting === "eks") expect(await x.step("cluster")).toMatchObject({ ok: true });
      const { fuseArn, invoke } = serialRemoval(x);
      x.deleting.set(STACK_NAMES.hub, { until: Infinity, delay: 320_000, end: "gone" });
      if (mode === "interrupted")
        x.timer.left = () => (x.deletes.some((d) => d.split(" ")[1] === STACK_NAMES.hub) ? 66_000 : 890_000);
      const result = await invoke("stacks");
      expect(result, JSON.stringify(result)).toMatchObject({ ok: false, code: "RETIRE_INCOMPLETE" });
      const head = JSON.parse(x.w.release.latest("deploy-window.json")?.body.toString() ?? "{}");
      if (mode === "interrupted") {
        expect(head).toMatchObject({ phase: "active", claims: [{ state: "accepted" }] });
        expect(x.w.deployAttached.size).toBeGreaterThan(1);
        const hub = x.w.stacks.get(STACK_NAMES.hub);
        if (hub?.status !== "DELETE_IN_PROGRESS") throw new Error("hub delete was not started");
        x.clock.t += 320_000;
        hub.status = "DELETE_COMPLETE";
        x.gone.set(hub.id, hub);
        x.w.stacks.delete(STACK_NAMES.hub);
      } else {
        expect(head).toMatchObject({ phase: "sample1" });
        expect([...x.w.deployAttached]).toEqual([fuseArn]);
        const submitted = x.log.find((r) => r.keys[0] === STACK_NAMES.hub && r.op === "DeleteStack");
        expect(x.log.some((op) => op.op === "TagRole" && op.t > (submitted?.t ?? Infinity))).toBe(true);
      }
      expect(x.w.stacks.has(STACK_NAMES.hub)).toBe(false);
      expect(await invoke("stacks")).toMatchObject({ ok: false, code: "RETIRE_FOLD_DEGRADED" });
      const record = fold(x.w.L.input(), x.w.L.now(2 * DAY + 10 * MIN)).install_records.decommissions[0];
      const attempt = await x.confirmation(x.decommission.body_sha256);
      if (!record || !attempt) throw new Error("missing signed removal");
      await resumeSerialRemoval(x, record, attempt);
    },
  );

  it.each([
    [2, "closing"],
    [5, "sample1"],
  ] as const)(
    "closes a V2 serial lease immediately after a delete with %i minutes left on the signed removal",
    async (left, phase) => {
      const x = await ready();
      const until = fold(x.w.L.input(), x.w.L.now(3 * DAY + 10 * MIN)).install_records.decommissions[0]?.until_ms;
      if (!until) throw new Error("missing signed removal deadline");
      // Both approvals end during the invocation. Only the longer one can seal the first inventory.
      x.clock.t = until - left * MIN;
      const { fuseArn, v2Transport, invoke } = serialRemoval(x);
      let reachedSecondStack = false;
      const result = await invoke("stacks", async (request) => {
        const answer = await v2Transport(request);
        const form = new URLSearchParams(request.body.toString());
        if (
          !reachedSecondStack &&
          x.deletes.length === 1 &&
          form.get("Action") === "DescribeStacks" &&
          form.get("StackName") === x.targets[STACK_NAMES.address]
        ) {
          reachedSecondStack = true;
          x.clock.t = until;
        }
        return answer;
      });
      expect(result.ok).toBe(false);
      expect(reachedSecondStack).toBe(false);
      expect(x.deletes).toHaveLength(1);
      expect([...x.w.deployAttached]).toEqual([fuseArn]);
      // All temporary deploy policies detached; only the permanent fuse stays attached.
      expect(x.log.filter((e) => e.op === "DetachRolePolicy")).toHaveLength(WINDOW_POLICY_COUNT - 1);
      const head = JSON.parse(x.w.release.latest("deploy-window.json")?.body.toString("utf8") ?? "{}") as {
        phase?: string;
      };
      expect(head.phase).toBe(phase);
      const sawDeleteClaim = x.w.release.objects.some((object) => {
        if (object.key !== "deploy-window.json") return false;
        const claims = (JSON.parse(object.body.toString("utf8")) as { claims?: { state?: string; request?: string }[] })
          .claims;
        return (claims ?? []).some((claim) => {
          if ((claim.state !== "accepted" && claim.state !== "reconciled") || typeof claim.request !== "string")
            return false;
          const blob = x.w.release.objects.find((entry) => entry.key === `gate/window-receipts/${claim.request}`);
          if (!blob) return false;
          const saved = JSON.parse(blob.body.toString("utf8")) as { ref?: { token?: string }; request?: string };
          if (typeof saved.request !== "string" || typeof saved.ref?.token !== "string") return false;
          const decoded = JSON.parse(Buffer.from(saved.request, "base64").toString("utf8")) as {
            action?: string;
            input?: { ClientRequestToken?: string };
          };
          return decoded.action === "DeleteStack" && decoded.input?.ClientRequestToken === saved.ref.token;
        });
      });
      expect(sawDeleteClaim).toBe(true);
    },
  );

  it("uses one bounded retirement lease and one set of attachments for consecutive signed deletes", async () => {
    const x = await ready();
    const start = x.clock.t;
    for (const [stack, seconds] of [
      [STACK_NAMES.edge, 200],
      [STACK_NAMES.address, 22],
      [STACK_NAMES.hubGlobal, 86],
      [STACK_NAMES.hub, 1269],
    ] as const)
      x.deleting.set(stack, { until: Infinity, delay: seconds * 1000, end: "gone" });
    expect(await x.timedStep("stacks", 890_000)).toMatchObject({
      ok: false,
      code: "RETIRE_INCOMPLETE",
      detail: expect.stringContaining(STACK_NAMES.hub),
    });
    const result = await x.timedStep("stacks", 890_000);
    expect(result, JSON.stringify(result)).toMatchObject({ ok: true });
    expect(x.deletes.length).toBeGreaterThan(3);
    expect(
      new Set(x.log.filter((e) => e.op === "TagRole").flatMap((e) => e.keys.filter((k) => LEASE.test(k)))).size,
    ).toBe(1);
    expect(x.log.filter((e) => e.op === "AttachRolePolicy")).toHaveLength(WINDOW_POLICY_COUNT);
    expect(x.clock.t - start).toBeGreaterThanOrEqual(1577_000);
    expect(x.clock.t - start).toBeLessThan(45 * MIN);
    await x.bell(x.clock.t + 16 * MIN);
    expect(x.w.deployAttached.size).toBe(0);
  });

  it("finishes stack retirement with a terminal installer marker from an earlier lease", async () => {
    const x = await ready();
    const installer = { ...EDGE, token: "installer-create" };
    const key = markerKey(installer);
    x.w.deployTags.set(key, markerValue(installer));
    expect(await x.step("stacks")).toMatchObject({ ok: true, step: "stacks" });
    expect(x.w.deployAttached.size).toBe(0);
    await x.bell(x.clock.t + 50 * MIN);
    await x.bell(x.clock.t + 70 * MIN);
    expect(x.w.deployTags.has(key)).toBe(false);
  });

  it("completes the approved stack deletes while an unreadable marker holds the grant", async () => {
    const x = await ready();
    const key = markerKey(EDGE);
    x.w.deployTags.set(key, "unreadable");
    expect(await x.step("stacks")).toMatchObject({ ok: true, step: "stacks" });
    expect(x.w.deployTags.get(key)).toBe("unreadable");
    expect(x.w.deployAttached.size).toBe(WINDOW_POLICY_COUNT);
  });

  it("an unread stack observation keeps its marker and grant across retirement", async () => {
    const x = await ready();
    const prior = { region: REGION, stack: "wardensec-earlier", token: "previous-operation" };
    const key = markerKey(prior);
    const value = markerValue(prior);
    x.w.deployTags.set(key, value);
    const hooks = x.hooks();
    let reads = 0;
    const result = await x.step("stacks", x.decommission.body_sha256, {
      ...hooks,
      transport: (request) => {
        const form = new URLSearchParams(request.body.toString());
        if (form.get("Action") === "DescribeStacks" && form.get("StackName") === prior.stack) {
          reads++;
          return Promise.reject(new Error("fixture stack read unavailable"));
        }
        return hooks.transport(request);
      },
    });
    expect(result).toMatchObject({ ok: true, step: "stacks" });
    expect(reads).toBeGreaterThan(0);
    expect(x.w.deployTags.get(key)).toBe(value);
    expect(x.w.deployAttached.size).toBe(WINDOW_POLICY_COUNT);
  });

  it("opens with the stack's marker before DeleteStack, renews through the wait, and closes when the delete settles", async () => {
    const { w, log, clock, deleting, timedStep, bell, deletes, targets, tokenRef } = await ready();
    const start = clock.t;
    deleting.set(STACK_NAMES.edge, { until: start + 10.5 * MIN, end: "gone" });
    const r = await timedStep("stacks", 890_000);
    expect(r, JSON.stringify(r)).toMatchObject({ ok: true, step: "stacks" });
    expect(deletes.filter((d) => d.includes(` ${STACK_NAMES.edge} `))).toHaveLength(1);

    const { i: open, lease } = opening(log, exact(targets, tokenRef));
    const del = log.findIndex((e) => e.op === "DeleteStack" && e.keys[0] === STACK_NAMES.edge);
    const unprotect = log.findIndex((e) => e.op === "UpdateTerminationProtection" && e.keys[0] === STACK_NAMES.edge);
    expect(unprotect).toBeGreaterThanOrEqual(0);
    expect(unprotect).toBeLessThan(del);
    // The lease and marker are written and every window policy attached before CloudFormation is asked.
    expect(open).toBeLessThan(del);
    expect(log.slice(open + 1, del).filter((e) => e.op === "AttachRolePolicy")).toHaveLength(WINDOW_POLICY_COUNT);
    expect(log.slice(open + 1, del).some((e) => e.op === "DetachRolePolicy" || e.op === "UntagRole")).toBe(false);

    const next = opening(log, exact(targets, tokenRef, { region: REGION, stack: STACK_NAMES.address })).i;
    const after = log.slice(del + 1, next);
    const renewals = after.filter((e) => e.op === "TagRole" && e.keys.includes(lease) && e.t < start + 11 * MIN);
    expect(renewals.map((e) => e.t - start)).toEqual([5 * MIN, 10 * MIN]);
    expect(after.filter((e) => e.op === "DetachRolePolicy")).toHaveLength(0);
    expect(log.some((e) => e.op === "UntagRole" && e.keys.includes(lease))).toBe(false);
    expect(w.deployAttached.size).toBe(0);
    expect(w.deployTags.has(lease)).toBe(true);
    await bell(clock.t + 16 * MIN);
    expect(w.deployTags.has(lease)).toBe(false);
    expect(w.deployTags.size).toBe(0);
  });

  it("answers a delete still running at the invocation's end as incomplete, its marker holding the window", async () => {
    const { w, log, clock, deleting, timedStep, bell, deletes, targets, tokenRef } = await ready();
    const start = clock.t;
    deleting.set(STACK_NAMES.edge, { until: Number.POSITIVE_INFINITY, end: "gone" });
    const r = await timedStep("stacks", 890_000);
    expect(r).toEqual({
      ok: false,
      step: "stacks",
      code: "RETIRE_INCOMPLETE",
      detail: "wardensec-edge is still deleting; run this step again",
      done: [],
    });
    // It stopped with a minute to spare, and asked no later stack's delete.
    expect(clock.t - start).toBeLessThanOrEqual(890_000 - 60_000);
    expect(deletes.map((d) => d.split(" ")[1])).toEqual([STACK_NAMES.edge]);
    const { i: open, lease } = opening(log, exact(targets, tokenRef));
    const leaseWrites = log.filter((e, i) => i > open && e.op === "TagRole" && e.keys.includes(lease));
    expect(leaseWrites.map((e) => e.keys)).toEqual([[lease], [lease], [lease]]);
    expect(log.some((e) => e.op === "UntagRole" && e.keys.includes(lease))).toBe(false);
    expect(log.some((e) => e.op === "DetachRolePolicy")).toBe(false);
    expect(w.deployTags.has(lease)).toBe(true);
    expect(w.deployTags.has(lease.replace(":window:", ":window:targets:"))).toBe(true);
    const marker = w.deployTags.get(markerKey(exact(targets, tokenRef)));
    expect(marker).toContain(targets[STACK_NAMES.edge]);
    expect(w.deployWindowOpen()).toBe(true);

    // A re-run while that delete still runs waits it out under the delete's own marker: no second DeleteStack, no new
    // window, the marker untouched.
    const writes = log.length;
    const still = await timedStep("stacks", 890_000);
    expect(still).toMatchObject({ ok: false, code: "RETIRE_INCOMPLETE" });
    expect(deletes).toHaveLength(1);
    expect(log.slice(writes).filter((e) => e.op !== "AttachRolePolicy" && e.op !== "DetachRolePolicy")).toEqual([]);
    expect(w.deployTags.get(markerKey(exact(targets, tokenRef)))).toBe(marker);
    expect(w.deployWindowOpen()).toBe(true);

    // Once the delete has settled, a re-run skips the gone stack, and its next close takes the stale marker and
    // detaches.
    deleting.set(STACK_NAMES.edge, { until: clock.t, end: "gone" });
    const again = await timedStep("stacks", 890_000);
    expect(again, JSON.stringify(again)).toMatchObject({ ok: true, step: "stacks" });
    expect(deletes.filter((d) => d.includes(` ${STACK_NAMES.edge} `))).toHaveLength(1);
    await bell(clock.t + 16 * MIN);
    expect(w.deployTags.size).toBe(0);
    expect(w.deployAttached.size).toBe(0);
  });

  it("closes its window, marker and all, on a delete that settles failed, and stops there", async () => {
    const { w, log, clock, deleting, timedStep, bell, deletes, targets, tokenRef } = await ready();
    deleting.set(STACK_NAMES.edge, { until: clock.t + 30_000, end: "DELETE_FAILED" });
    const r = await timedStep("stacks", 890_000);
    expect(r).toEqual({
      ok: false,
      step: "stacks",
      code: "RETIRE_DELETE_FAILED",
      detail: "wardensec-edge did not delete",
      done: [],
    });
    expect(deletes.map((d) => d.split(" ")[1])).toEqual([STACK_NAMES.edge]);
    const { lease } = opening(log, exact(targets, tokenRef));
    expect(w.deployTags.has(lease)).toBe(true);
    expect(w.deployTags.has(markerKey(exact(targets, tokenRef)))).toBe(true);
    await bell(clock.t + 16 * MIN);
    expect(log.filter((e) => e.op === "DetachRolePolicy")).toHaveLength(WINDOW_POLICY_COUNT);
    expect(w.deployTags.size).toBe(0);
    expect(w.deployAttached.size).toBe(0);
  });
});

it("pins the first cluster and UIDs for both cleanup and the stacks probe", async () => {
  const { cluster, bell, step, w, decommission, deletes } = world();
  await bell();
  const approved = [...cluster.approved];
  expect(await step("cluster")).toMatchObject({ ok: true });
  const row = w.authority.objects.find((o) => o.key === `uninstall/manifests/${decommission.body_sha256}`);
  expect(JSON.parse(row?.body.toString() ?? "null").kube_objects.sort()).toEqual([...approved].sort());
  cluster.approved.reverse();
  expect(await step("cluster")).toMatchObject({ ok: true });
  const index = cluster.approved.findIndex((id) => id.includes("/Deployment/"));
  cluster.approved[index] += "-replacement";
  for (const route of ["cluster", "stacks"]) {
    expect(await step(route)).toMatchObject({ ok: false, detail: expect.stringContaining("wardensec-console") });
  }
  expect(deletes).toEqual([]);
});

it("uses the stored UIDs on cleanup and probe when a retry omits its declaration", async () => {
  const { cluster, bell, step, context, hooks, targets, evidence, decommission, deletes, confirmation } = world();
  await bell();
  expect(await step("cluster")).toMatchObject({ ok: true });
  cluster.add("Deployment", "wardensec-console");
  const start = cluster.calls.length;
  for (const route of ["cluster", "stacks"]) {
    const answer = await invokeGate(
      {
        step: route,
        attempt: await confirmation(decommission.body_sha256),
        decommission_ref: decommission.body_sha256,
        targets,
        evidence: await evidence(),
      },
      context,
      ENV,
      hooks(),
    );
    expect(answer).toMatchObject({
      ok: false,
      detail: expect.stringContaining("Deployment wardensec-console was replaced"),
    });
  }
  expect(cluster.calls.slice(start).filter((call) => call.startsWith("DELETE"))).toEqual([]);
  expect(deletes).toEqual([]);
});
