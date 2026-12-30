// The install inventory: every resource Warden runs, why it is there, what it costs, and what has drifted from what
// the adopted release says. An expected row in a place that was not read is `not_read`, never missing: only a read that
// answered can prove something is gone.

import type { Facts } from "../model/finding.js";
import { sha256Hex, Token } from "../model/primitives.js";
import { quarantineString } from "../normalise/untrusted.js";
import type { SelfSignal } from "../rules/types.js";
import { detailDeadline, newOutcome, optionalWrite } from "../state/optional-details.js";
import {
  type AwsPlace,
  type ExpectedRow,
  isAwsPlace,
  k8sKind,
  type Origin,
  type Part,
  type Place,
} from "./expected.js";
import { LISTING_BASIS, MANAGEMENT_BILL_NOTE, QUOTE_BASIS, regionalPriceSource } from "./list-prices.js";
import { arnName, arnResourceIs, kindOfArn, type LiveRead, type ParsedArn, parseArn } from "./live.js";
import { modelCeilingPrice, priceOf } from "./prices.js";
import {
  type FootprintRow,
  type InstallInventory,
  InventoryExtras,
  inventoryKey,
  type MissingRow,
  type RowState,
  StoredInventory,
  savedInventory,
} from "./record.js";
import { strandedCertificates } from "./stranded-certificate.js";

export {
  type FootprintRow,
  type InstallInventory,
  inventoryKey,
  type MissingRow,
  parseInventory,
  type RowState,
} from "./record.js";

export interface InventoryInput {
  readonly install_id: string;
  readonly at: string;
  readonly release: string;
  readonly expected: readonly ExpectedRow[];
  readonly live: LiveRead;
  /** The billed cost by the cost allocation tag over the last 30 days, when the customer turned it on. */
  readonly managementAccount?: boolean;
  readonly billed_last_30d?: number | null;
  /** The agents' daily model ceiling, shown as the most the models can cost. */
  readonly model_ceiling_day_usd?: number;
  readonly model_case_reserve_day_usd?: number;
}

export interface InventoryResult {
  readonly inventory: InstallInventory;
  readonly signals: readonly SelfSignal[];
}

// ---- shapes of what a read returned ----

const CFN_TYPE = /^AWS::[A-Za-z0-9]{1,64}::[A-Za-z0-9]{1,64}$/;
// A physical id AWS issued or a template named: printable ASCII, no spaces. Anything else is quarantined.
const PHYSICAL_ID = /^[\x21-\x7e]{1,512}$/;
const K8S_API_VERSION = /^([a-z0-9.-]{1,253}\/)?v[0-9]+((alpha|beta)[0-9]+)?$/;
const K8S_KIND_NAME = /^[A-Z][A-Za-z0-9]{0,62}$/;
// What a controller makes from a chart object: never a row, so never drift when a controller owns it.
const DERIVED_KINDS: ReadonlySet<string> = new Set([
  "Pod",
  "ReplicaSet",
  "Job",
  "ControllerRevision",
  "EndpointSlice",
  "Endpoints",
]);

/** IAM principals and policies, and the identity providers that mint principals: unexpected ones are high. */
export const IAM_IDENTITY_KINDS: ReadonlySet<string> = new Set([
  "AWS::IAM::Role",
  "AWS::IAM::User",
  "AWS::IAM::Group",
  "AWS::IAM::ManagedPolicy",
  "AWS::IAM::Policy",
  "AWS::IAM::RolePolicy",
  "AWS::IAM::UserPolicy",
  "AWS::IAM::GroupPolicy",
  "AWS::IAM::OIDCProvider",
  "AWS::IAM::SAMLProvider",
]);

// The ARN service of a CloudFormation namespace, where the two differ.
const ARN_SERVICE: Readonly<Record<string, string>> = {
  ElasticLoadBalancingV2: "elasticloadbalancing",
  Cognito: "cognito-idp",
  ServiceCatalogAppRegistry: "servicecatalog",
  AccessAnalyzer: "access-analyzer",
  CertificateManager: "acm",
  Route53Resolver: "route53resolver",
  CloudWatch: "cloudwatch",
};

function serviceOf(cfnType: string): string {
  const ns = cfnType.split("::")[1] ?? "";
  return Object.hasOwn(ARN_SERVICE, ns) ? (ARN_SERVICE[ns] as string) : ns.toLowerCase();
}

const quarantined = (s: string): string => {
  const q: string = quarantineString(s);
  return q.length === 0 ? "(empty)" : q;
};

// ---- matching ----

const placeKey = (p: Place): string => (isAwsPlace(p) ? `aws/${p.account}/${p.region}` : `k8s/${p.cluster}`);
const k8sKey = (cluster: string, apiVersion: string, kind: string, ns: string | null, name: string) =>
  `${cluster}|${apiVersion}|${kind}|${ns ?? ""}|${name}`;

/** Whether a tagged ARN names the AWS object a present row's physical id names. */
function arnIs(a: ParsedArn, row: { kind: string; id: string; place: Place }): boolean {
  if (!isAwsPlace(row.place)) return false;
  if (a.account !== "" && a.account !== row.place.account) return false;
  if (IAM_IDENTITY_KINDS.has(row.kind) || a.service === "iam") {
    if (kindOfArn(a) !== row.kind) return false;
  } else if (a.service !== serviceOf(row.kind)) return false;
  if (a.region === row.place.region && row.kind === "AWS::Events::Rule" && row.id.includes("|")) {
    return a.resource === `rule/${row.id.replace("|", "/")}`;
  }
  if (a.region === row.place.region && row.kind === "AWS::SQS::Queue") {
    const suffix = a.partition === "aws-cn" ? "amazonaws.com.cn" : "amazonaws.com";
    if (row.id === `https://sqs.${a.region}.${suffix}/${a.account}/${a.resource}`) return true;
  }
  return arnResourceIs(a, row.id, row.place.region);
}

function unexpectedRow(place: Place, kind: string, name: string, id: string, part: Part, origin: Origin): FootprintRow {
  const price = CFN_TYPE.test(kind) ? priceOf(kind, {}, isAwsPlace(place) ? place.region : undefined) : null;
  return {
    place,
    kind,
    name: quarantined(name),
    id: quarantined(id),
    part,
    origin,
    why: null,
    usd_month: price?.usd_month ?? null,
    usd_basis: price?.usd_basis ?? "not priced: no template declares it",
    uninstall: "keeper_task",
    state: "present",
    quarantined: true,
  };
}

function rowOf(e: ExpectedRow, id: string, state: RowState): FootprintRow {
  const { match: _match, ...rest } = e;
  return { ...rest, id, state, quarantined: false };
}

/** The inventory and its drift signals. Pure: the same expected rows and live read give the same inventory. */
export function buildInventory(input: InventoryInput): InventoryResult {
  const { live } = input;
  const rows: FootprintRow[] = [];
  const unexpected: FootprintRow[] = [];
  const missing: MissingRow[] = [];
  const present: FootprintRow[] = [];
  const unreadStacks = new Set(live.gaps.flatMap((g) => (g.source === "stack" ? [g.stack] : [])));
  const unreadClusters = new Set(live.gaps.flatMap((g) => (g.source === "k8s" ? [g.cluster] : [])));
  const miss = (e: ExpectedRow) => {
    const { match: _m, ...m } = e;
    missing.push(m);
  };

  // Stacks: each expected logical id against its stack's resources.
  const claimedLogical = new Set<string>();
  const partOfStack = new Map<string, Part>();
  for (const e of input.expected) {
    if (e.match.by !== "stack") continue;
    const { stack, logical_id } = e.match;
    partOfStack.set(stack, e.part);
    claimedLogical.add(`${stack}|${logical_id}`);
    if (unreadStacks.has(stack) || !live.stacks.has(stack)) {
      rows.push(rowOf(e, "", "not_read"));
      continue;
    }
    const resources = live.stacks.get(stack)?.resources ?? null;
    const r = resources?.find((x) => x.logical_id === logical_id && x.status !== "DELETE_COMPLETE");
    if (r === undefined) {
      miss(e);
      continue;
    }
    const id = r.physical_id ?? "";
    const row =
      id === "" || PHYSICAL_ID.test(id)
        ? rowOf(e, id, "present")
        : { ...rowOf(e, quarantined(id), "present"), quarantined: true };
    rows.push(row);
    present.push(row);
  }
  for (const [stack, { place, resources }] of live.stacks) {
    for (const r of resources ?? []) {
      if (r.status === "DELETE_COMPLETE" || claimedLogical.has(`${stack}|${r.logical_id}`)) continue;
      const kind = CFN_TYPE.test(r.type) ? r.type : "aws:unknown";
      const part = partOfStack.get(stack) ?? "install";
      unexpected.push(unexpectedRow(place, kind, r.logical_id, r.physical_id ?? "", part, `stack:${stack}`));
    }
  }

  // Kubernetes: each chart object and wd-quarantine policy against the labelled objects of its cluster.
  const liveK8s = new Map<
    string,
    { cluster: string; api_version: string; kind: string; ns: string | null; name: string }
  >();
  let pods = 0;
  for (const [cluster, objects] of live.k8s) {
    for (const o of objects) {
      if (o.kind === "Pod" && o.api_version === "v1") pods += 1;
      liveK8s.set(k8sKey(cluster, o.api_version, o.kind, o.namespace, o.name), {
        cluster,
        api_version: o.api_version,
        kind: o.kind,
        ns: o.namespace,
        name: o.name,
      });
    }
  }
  const claimedK8s = new Set<string>();
  for (const e of input.expected) {
    if (isAwsPlace(e.place)) continue;
    const { cluster, namespace } = e.place;
    let key: string;
    if (e.match.by === "k8s") key = k8sKey(cluster, e.match.api_version, e.match.kind, namespace, e.match.name);
    else if (e.match.by === "defend") {
      const [ns = "", name = ""] = e.match.id.split("/");
      key = k8sKey(cluster, "networking.k8s.io/v1", "NetworkPolicy", ns, name);
    } else continue;
    claimedK8s.add(key);
    const read = live.k8s.has(cluster) && !unreadClusters.has(cluster);
    const found = read && liveK8s.has(key);
    const id = e.match.by === "defend" ? e.match.id : `${namespace === null ? "" : `${namespace}/`}${e.name}`;
    if (found) {
      const row = rowOf(e, id, "present");
      rows.push(row);
      present.push(row);
    } else if (!read) rows.push(rowOf(e, id, e.match.by === "defend" ? "recorded" : "not_read"));
    else if (e.match.by === "defend") rows.push(rowOf(e, id, "recorded"));
    else miss(e);
  }
  for (const [key, o] of liveK8s) {
    if (claimedK8s.has(key) || DERIVED_KINDS.has(o.kind)) continue;
    const kind =
      K8S_API_VERSION.test(o.api_version) && K8S_KIND_NAME.test(o.kind)
        ? k8sKind(o.api_version, o.kind)
        : "k8s:unknown";
    const place: Place = { cluster: o.cluster, namespace: o.ns === null ? null : quarantined(o.ns) };
    unexpected.push(
      unexpectedRow(place, kind, o.name, `${o.ns === null ? "" : `${o.ns}/`}${o.name}`, "install", "install:label"),
    );
  }

  // Defend's AWS objects: recorded by the ledger; present when the tag search finds them.
  const defendAws = input.expected.filter((e) => e.match.by === "defend" && isAwsPlace(e.place));
  const defendRows = defendAws.map((e) => rowOf(e, e.match.by === "defend" ? e.match.id : "", "recorded"));

  // The tag search: anything carrying the install's tag that no present row and no Defend record accounts for.
  for (const { place, resources } of live.tagged) {
    for (const t of resources) {
      const a = parseArn(t.arn);
      if (a === null) {
        unexpected.push(unexpectedRow(place, "aws:unknown", t.arn, t.arn, "install", "install:tag"));
        continue;
      }
      if (a.service === "cloudformation" && /^stack\//.test(a.resource)) {
        const name = a.resource.split("/")[1] ?? "";
        if (live.stacks.has(name) || partOfStack.has(name)) continue;
      }
      const owner = t.taskOwner;
      const declared = (kind: string, id: string) =>
        present.some(
          (r) =>
            r.kind === kind &&
            r.id === id &&
            isAwsPlace(r.place) &&
            r.place.account === a.account &&
            r.place.region === a.region,
        );
      if (
        t.publicIp &&
        a.service === "ec2" &&
        a.resource.startsWith("elastic-ip/") &&
        declared("AWS::EC2::EIP", t.publicIp)
      )
        continue;
      if (
        owner &&
        declared("AWS::ECS::Cluster", owner.cluster) &&
        declared("AWS::ECS::TaskDefinition", owner.definition)
      )
        continue;
      // An EKS node group's instance, and the volumes and interfaces it launched with, are the node group's: they go
      // when the stack that declares the group deletes it.
      if (t.nodeGroupOwner && declared("AWS::EKS::Nodegroup", t.nodeGroupOwner)) continue;
      const known = [...present, ...defendRows].some((r) => arnIs(a, r));
      const defend = defendRows.findIndex((r) => arnIs(a, r));
      if (defend >= 0) defendRows[defend] = { ...(defendRows[defend] as FootprintRow), state: "present" };
      if (known) continue;
      const tagPlace: AwsPlace = {
        account: a.account === "" ? place.account : a.account,
        region: a.region === "" ? place.region : a.region,
      };
      unexpected.push(unexpectedRow(tagPlace, kindOfArn(a), arnName(a), t.arn, "install", "install:tag"));
    }
  }
  rows.push(...defendRows);

  const order = (a: { place: Place; kind: string; name: string }, b: typeof a) =>
    `${placeKey(a.place)}|${a.kind}|${a.name}`.localeCompare(`${placeKey(b.place)}|${b.kind}|${b.name}`);
  rows.sort(order);
  unexpected.sort(order);
  missing.sort(order);

  const aws = rows.filter((r) => isAwsPlace(r.place)).map((r) => r.place as AwsPlace);
  const usdFixed =
    rows.reduce((sum, r) => sum + (r.state === "present" ? Math.round((r.usd_month ?? 0) * 100) : 0), 0) / 100;
  const ceiling =
    input.model_ceiling_day_usd === undefined
      ? null
      : modelCeilingPrice(input.model_ceiling_day_usd, input.model_case_reserve_day_usd);
  const missingRate = rows.some(
    (r) =>
      r.state === "present" &&
      (r.usd_basis.startsWith("no list price available in ") ||
        ((r.kind === "AWS::ECS::Service" || r.kind === "AWS::EKS::Nodegroup") && r.usd_month === null)),
  );
  const scope =
    missingRate || live.gaps.length > 0
      ? " Incomplete subtotal. Resources with unavailable rates or in unread places are excluded."
      : "";
  const regions = [...new Set(aws.map(({ region }) => region))].sort();
  const listedRegions = regions.length > 3 ? "Regions listed in the inventory" : regions.join(", ") || "Region unread";
  const models =
    ceiling === null ? "" : ` Models: $${(ceiling.usd_month ?? 0).toFixed(2)} a month (${ceiling.usd_basis}).`;
  const app = rows.find((r) => r.part === "hub" && r.name === "Application" && r.state === "present");
  const appId = app === undefined ? null : applicationId(app.id);
  const stranded = [...live.stacks.values()].flatMap(({ resources }) =>
    strandedCertificates((resources ?? []).map((r) => ({ type: r.type, physicalId: r.physical_id, status: r.status }))),
  );

  const inventory: InstallInventory = {
    v: 1,
    install_id: input.install_id,
    at: input.at,
    release: input.release,
    rows,
    totals: {
      pods,
      stacks: [...live.stacks.values()].filter((s) => s.resources !== null).length,
      accounts: new Set(aws.map((p) => p.account)).size,
      regions: new Set(aws.map((p) => p.region)).size,
      usd_month_fixed: usdFixed,
      usd_month_usage_note: `${regionalPriceSource(listedRegions)}. ${QUOTE_BASIS}. ${LISTING_BASIS}.${scope}${models}${input.managementAccount ? ` ${MANAGEMENT_BILL_NOTE}` : ""}`,
      // The shipped inventory reader admits nonnegative costs. A net credit contributes no billed spend.
      usd_billed_last_30d: input.billed_last_30d == null ? null : Math.max(0, input.billed_last_30d),
    },
    drift: { unexpected, missing },
    ...(stranded.length === 0 ? {} : { stranded_certificates: stranded }),
    unread: live.gaps.map((g) =>
      g.source === "k8s"
        ? { source: "k8s" as const, place: { cluster: g.cluster, namespace: null } }
        : {
            source: g.source,
            place: g.place,
            ...(g.source === "stack" && g.stack.startsWith("wardensec-") ? { stack: g.stack } : {}),
            ...(g.source === "tag" && g.node_groups !== undefined ? { node_groups: g.node_groups } : {}),
          },
    ),
    application:
      app === undefined || appId === null || !isAwsPlace(app.place)
        ? null
        : { account: app.place.account, region: app.place.region, id: appId },
  };
  return { inventory, signals: driftSignals(inventory, hubAccount(input.expected)) };
}

/** An AppRegistry application id from the resource's physical id (its id or its ARN). */
function applicationId(physical: string): string | null {
  const id = /(?:^|\/applications\/)([a-z0-9]{26})$/.exec(physical)?.[1];
  return id ?? null;
}

function hubAccount(expected: readonly ExpectedRow[]): string | null {
  const hub = expected.find((e) => e.part === "hub" && isAwsPlace(e.place));
  return hub !== undefined && isAwsPlace(hub.place) ? hub.place.account : null;
}

// ---- drift signals ----

/**
 * A drift signal's subject, from a closed set: a kind the install's own templates and chart declare (the inventory's
 * own rows), else `aws:other` or `k8s:other`.
 */
function subjectOf(kind: string, place: Place, declared: ReadonlySet<string>): string {
  if ((declared.has(kind) || IAM_IDENTITY_KINDS.has(kind)) && Token.safeParse(kind).success) return kind;
  return isAwsPlace(place) ? "aws:other" : "k8s:other";
}

/** The FOOTPRINT_UNEXPECTED and FOOTPRINT_MISSING signals: one per code, place and kind, with the count. */
export function driftSignals(inv: InstallInventory, hub: string | null): SelfSignal[] {
  const out = new Map<string, SelfSignal & { facts: Facts }>();
  const declared = new Set([
    ...inv.rows.filter((r) => !r.quarantined).map((r) => r.kind),
    ...inv.drift.missing.map((r) => r.kind),
  ]);
  const add = (code: "FOOTPRINT_UNEXPECTED" | "FOOTPRINT_MISSING", r: { place: Place; kind: string }) => {
    const p = r.place;
    const account = isAwsPlace(p) ? p.account : hub;
    if (account === null || !/^[0-9]{12}$/.test(account)) return;
    const iam = code === "FOOTPRINT_UNEXPECTED" && IAM_IDENTITY_KINDS.has(r.kind);
    const subject = subjectOf(r.kind, p, declared);
    const key = `${code}|${placeKey(p)}|${subject}`;
    const prev = out.get(key);
    if (prev !== undefined) {
      prev.facts.count = (prev.facts.count as number) + 1;
      return;
    }
    const region = isAwsPlace(p) && /^[a-z]{2}(-[a-z]+)+-[0-9]$/.test(p.region) ? p.region : undefined;
    out.set(key, {
      code,
      account,
      ...(region === undefined ? {} : { region }),
      ...(isAwsPlace(p) ? {} : { cluster: p.cluster }),
      subject,
      facts: { count: 1, ...(code === "FOOTPRINT_UNEXPECTED" ? { iam_identity: iam } : {}) },
    });
  };
  for (const r of inv.drift.unexpected) add("FOOTPRINT_UNEXPECTED", r);
  for (const r of inv.drift.missing) add("FOOTPRINT_MISSING", r);
  return [...out.values()];
}

export interface WriteOnceStore {
  /** A conditional create. An existing object is idempotent only if its bytes were verified. */
  putIfAbsent(
    key: string,
    body: Uint8Array,
    metadata?: Record<string, string>,
  ): Promise<"written" | "idempotent" | "exists">;
}

/** Writes a run's inventory once; a second write for the run is refused by the store, never overwritten. */
export async function writeInventory(
  store: WriteOnceStore,
  runId: string,
  inv: InstallInventory,
): Promise<"written" | "exists"> {
  const { stranded_certificates, certificate_details_unread, inventory_listing_gap: _listingGap, ...base } = inv;
  if (!StoredInventory.safeParse(base).success) throw new TypeError("an inventory outside its own shape");
  const key = inventoryKey(runId);
  const bytes = new TextEncoder().encode(`${JSON.stringify(savedInventory(base))}\n`);
  const outcome = stranded_certificates?.length ? newOutcome(detailDeadline(), runId) : undefined;
  const reference =
    outcome?.reference ?? (certificate_details_unread ? `not saved: ${certificate_details_unread}` : "empty");
  const written = await store.putIfAbsent(key, bytes, { extras: reference });
  if (written === "written" && outcome && stranded_certificates?.length) {
    optionalWrite(
      async () => {
        const details = Buffer.from(JSON.stringify(InventoryExtras.parse({ stranded_certificates })));
        const digest = sha256Hex(details);
        const result = await store.putIfAbsent(`${key}.${digest}.extras.json`, details);
        return result === "exists" ? "refused" : digest;
      },
      (outcome) => store.putIfAbsent(`${key}.outcome.json`, Buffer.from(JSON.stringify(outcome))),
      outcome.deadline,
    );
  }
  return written === "written" ? "written" : "exists";
}
