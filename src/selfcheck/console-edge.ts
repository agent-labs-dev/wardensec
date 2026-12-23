import { DescribeSecretCommand, type SecretsManagerClient } from "@aws-sdk/client-secrets-manager";
import { z } from "zod";
import { albEniDescription, type EdgeSubnetPins, type EdgeSubnetView } from "../collectors/aws/ec2.js";
import { absorbSingle, callOnce, STOP_REASON } from "../collectors/aws/paginate.js";
import type { ScopeContext } from "../collectors/aws/types.js";
import { edgeBindingSubject, type TargetGroupBindingView } from "../collectors/k8s/targetgroupbindings.js";
import type { EdgeBindingPins } from "../collectors/k8s/types.js";
import { ReceiptBuilder } from "../collectors/receipt.js";
import type { LifecycleOutput } from "../diff/lifecycle.js";
import type { EdgeSelfCode } from "../install/contract.js";
import { type ConsoleConfig, consoleProvider, edgeArnParts } from "../model/config.js";
import { sameNameServerSet } from "../model/hostnames.js";
import type { CollectorReceipt, Finding, Token } from "../model/index.js";
import { tokenOr } from "../model/index.js";
import { SETUP_CHECK_API, setupUncheckedNote } from "../rules/selfcodes.js";
import type { SelfSignal } from "../rules/types.js";
import type { DelegationLookup, DelegationRead } from "./delegation.js";
import type { SelfCheckReceipt, SelfCheckStatus } from "./receipt.js";

// The scanner's checks of the console's AWS front door (item 5, stream H): CONSOLE_EDGE_BINDING, CONSOLE_EDGE_SUBNET,
// EDGE_DELEGATION_DRIFT and SETUP_PLANE_OPEN. A DNS failure is not a read of the estate: it is a sentence, never a
// finding.

const DAY_MS = 24 * 3600 * 1000;

const present = <T>(v: T | null | undefined): v is T => v !== undefined && v !== null;

export function albCognito(c: ConsoleConfig): boolean {
  return consoleProvider(c) === "alb-cognito";
}

// ---- what the collectors are asked to read ----

function bindingsPinned(c: ConsoleConfig): boolean {
  return albCognito(c) && (present(c.edge.tg_console_arn) || present(c.edge.tg_signer_arn));
}

export function edgeBindingPins(c: ConsoleConfig, namespace: string): EdgeBindingPins | undefined {
  if (!bindingsPinned(c)) return undefined;
  const { tg_console_arn: consoleArn, tg_signer_arn: signerArn } = c.edge;
  // `namespace` is the config's (the chart's, checked against the pod's), never the install id (because
  // instance_id is the install id, and pinning to it raised the install's own binding on every install).
  return { console_arn: consoleArn ?? null, signer_arn: signerArn ?? null, namespace };
}

interface SubnetScope {
  account: string;
  region: string;
  pins: EdgeSubnetPins;
}

function subnetScope(c: ConsoleConfig): SubnetScope | null {
  if (!albCognito(c)) return null;
  const { alb_arn: albArn, edge_subnet_cidrs: cidrs } = c.edge;
  if (!present(albArn) || !present(cidrs)) return null;
  const parts = edgeArnParts(albArn);
  const description = albEniDescription(albArn);
  if (parts === null || description === null) return null;
  return {
    account: parts.account,
    region: parts.region,
    pins: { subnet_cidrs: [...cidrs], alb_eni_description: description },
  };
}

// The ec2 option for one scope: set only on the account and region the load balancer's ARN names.
export function edgeSubnetPins(c: ConsoleConfig, account: string, region: string): EdgeSubnetPins | undefined {
  const where = subnetScope(c);
  return where !== null && where.account === account && where.region === region ? where.pins : undefined;
}

// Where the bootstrap secret lives: beside the load balancer, which is the edge stack's account and region.
function setupScope(c: ConsoleConfig, hubAccount: string, homeRegion: string): { account: string; region: string } {
  const parts = present(c.edge.alb_arn) ? edgeArnParts(c.edge.alb_arn) : null;
  return { account: parts?.account ?? hubAccount, region: parts?.region ?? homeRegion };
}

// ---- the setup plane, through DescribeSecret ----

export interface SetupSecretReads {
  describeSecret(input: { SecretId: string }): Promise<object>;
}

export function secretsManagerReads(client: SecretsManagerClient): SetupSecretReads {
  return { describeSecret: (input) => client.send(new DescribeSecretCommand(input)) };
}

export type SetupRead =
  | { status: "open"; created: string | null }
  | { status: "closed" }
  | { status: "unobserved"; reason: Token };

// Only the two dates are read. The secret's value is never asked for, and its other metadata is not kept.
const SecretDates = z.looseObject({ CreatedDate: z.date().optional(), DeletedDate: z.date().optional() });

export async function readSetupSecret(
  ctx: ScopeContext,
  reads: SetupSecretReads,
  name: string,
): Promise<{ receipt: CollectorReceipt; setup: SetupRead }> {
  if (ctx.region === "global") throw new RangeError("the bootstrap secret is read in its region, never globally");
  const receipt = new ReceiptBuilder("secretsmanager", { account: ctx.account, region: ctx.region }, ctx.clock);
  const r = await callOnce(ctx, receipt, {
    api: SETUP_CHECK_API,
    bucket: `secretsmanager/${ctx.account}/${ctx.region}`,
    request: { Scope: "setup" },
    send: async () => SecretDates.parse(await reads.describeSecret({ SecretId: name })),
    body: (o) => ({
      CreatedDate: o.CreatedDate?.toISOString() ?? null,
      DeletedDate: o.DeletedDate?.toISOString() ?? null,
    }),
    // A secret deleted past its recovery window is gone: setup is closed.
    expectNotFound: true,
  });
  if (r.ok) {
    const { CreatedDate: created, DeletedDate: deleted } = r.env.out;
    const setup: SetupRead =
      deleted !== undefined ? { status: "closed" } : { status: "open", created: created?.toISOString() ?? null };
    return { receipt: receipt.finish(), setup };
  }
  if (r.stop === "NotFound") return { receipt: receipt.finish(), setup: { status: "closed" } };
  absorbSingle(receipt, r, { primary: true, action: "secretsmanager:DescribeSecret" });
  const finished = receipt.finish();
  return { receipt: finished, setup: { status: "unobserved", reason: finished.reason ?? STOP_REASON[r.stop] } };
}

// ---- the reads, once per run ----

export interface ConsoleEdgeReads {
  // Absent when that check is inactive.
  delegation?: DelegationRead;
  setup?: SetupRead;
  // Receipts for the AWS reads made here; empty when nothing was read.
  receipts: CollectorReceipt[];
}

export interface ReadConsoleEdgeArgs {
  console: ConsoleConfig;
  hub_account: string;
  home_region: string;
  lookupDelegation: DelegationLookup;
  // The scope and client for DescribeSecret, asked for only when the setup check is active.
  setupReads: (account: string, region: string) => { ctx: ScopeContext; reads: SetupSecretReads };
}

export async function readConsoleEdge(a: ReadConsoleEdgeArgs): Promise<ConsoleEdgeReads> {
  const out: ConsoleEdgeReads = { receipts: [] };
  if (!albCognito(a.console)) return out;
  const { zone, zone_name_servers: servers, setup_secret_name: secret } = a.console.edge;
  const delegation = present(zone) && present(servers) ? a.lookupDelegation(zone, servers) : undefined;
  const setup = present(secret) ? setupRead(a, secret) : undefined;
  if (delegation !== undefined) out.delegation = await delegation;
  if (setup !== undefined) {
    const s = await setup;
    out.setup = s.setup;
    out.receipts.push(s.receipt);
  }
  return out;
}

async function setupRead(
  a: ReadConsoleEdgeArgs,
  secret: string,
): Promise<{ receipt: CollectorReceipt; setup: SetupRead }> {
  const where = setupScope(a.console, a.hub_account, a.home_region);
  try {
    const { ctx, reads } = a.setupReads(where.account, where.region);
    return await readSetupSecret(ctx, reads, secret);
  } catch (e) {
    // No session or client for the edge's account: the read did not happen, and the receipt says so.
    const receipt = new ReceiptBuilder("secretsmanager", where);
    receipt.error(SETUP_CHECK_API, tokenOr(e instanceof Error ? e.name : undefined, "Error"));
    receipt.fail("ReadFailed");
    return { receipt: receipt.finish(), setup: { status: "unobserved", reason: "ReadFailed" } };
  }
}

// ---- the verdicts ----

export type EdgeCheckStatus = SelfCheckStatus;

export interface EdgeCheckReceipt extends SelfCheckReceipt {
  code: EdgeSelfCode;
}

export interface ConsoleEdgeInputs {
  console: ConsoleConfig;
  hub_account: string;
  home_region: string;
  // The resident cluster the k8s collector listed; null when the run planned none.
  cluster: { account: string; name: string } | null;
  bindings: TargetGroupBindingView | undefined;
  // composition.ec2.pins, by "<account>/<region>".
  ec2_pins: Readonly<Record<string, { edge?: EdgeSubnetView } | undefined>>;
  reads: ConsoleEdgeReads | null;
  now: number;
}

export interface ConsoleEdgeResult {
  signals: SelfSignal[];
  receipts: EdgeCheckReceipt[];
  // The bootstrap secret's CreatedDate while it exists undeleted; null otherwise (DashboardInput.setup_open_since).
  setup_open_since: string | null;
}

function receiptOf(code: EdgeSelfCode, status: EdgeCheckStatus, sentence: string): EdgeCheckReceipt {
  return { code, status, sentence: status === "complete" ? null : sentence };
}

function bindingCheck(i: ConsoleEdgeInputs, out: ConsoleEdgeResult): void {
  if (!bindingsPinned(i.console)) return;
  const code = "CONSOLE_EDGE_BINDING";
  const view = i.bindings;
  if (i.cluster === null || view === undefined) {
    const why =
      i.cluster === null ? "this run has no resident cluster to list them in" : "they were not listed this run";
    out.receipts.push(
      receiptOf(code, "unobserved", `Warden could not check who is bound to the console's target groups: ${why}`),
    );
    return;
  }
  const cluster = i.cluster;
  for (const d of view.defects) {
    out.signals.push({
      code,
      account: cluster.account,
      cluster: cluster.name,
      subject: edgeBindingSubject(d),
      facts: {
        target: d.target,
        matched_by: d.matched_by,
        namespace_pinned: d.namespace_pinned,
        name_pinned: d.name_pinned,
        service_pinned: d.service_pinned,
        networking_block: d.networking_block,
      },
    });
  }
  out.receipts.push(
    receiptOf(
      code,
      view.status,
      `Warden could not list every TargetGroupBinding (${view.reason ?? "ReadFailed"}), so a binding to the console's target groups may be missing from this check`,
    ),
  );
}

function subnetCheck(i: ConsoleEdgeInputs, out: ConsoleEdgeResult): void {
  const where = subnetScope(i.console);
  if (where === null) return;
  const code = "CONSOLE_EDGE_SUBNET";
  const view = i.ec2_pins[`${where.account}/${where.region}`]?.edge;
  if (view === undefined) {
    out.receipts.push(
      receiptOf(
        code,
        "unobserved",
        "Warden did not read the console endpoint subnets this run, so it could not check what else sits beside the load balancer",
      ),
    );
    return;
  }
  for (const f of view.foreign) {
    out.signals.push({
      code,
      account: where.account,
      region: where.region,
      subject: tokenOr(f.id, "eni"),
      facts: {
        eni_kind: f.kind,
        requester_managed: f.requester_managed,
        ...(f.type === undefined ? {} : { interface_type: tokenOr(f.type, "unknown") }),
        ...(f.instance === undefined ? {} : { instance: tokenOr(f.instance, "unknown") }),
      },
    });
  }
  out.receipts.push(
    receiptOf(
      code,
      view.status,
      `Warden could not read every interface in the console endpoint subnets (${view.reason ?? "ReadFailed"}), so something else may sit beside the load balancer`,
    ),
  );
}

const nsSet = (servers: readonly string[]): Set<string> =>
  new Set(servers.map((s) => s.trim().toLowerCase().replace(/\.$/, "")));

export function dnsUncheckedSentence(address: string): string {
  return `Warden could not check public DNS for ${address}.`;
}

function delegationCheck(i: ConsoleEdgeInputs, out: ConsoleEdgeResult): void {
  const { zone, zone_name_servers: expected } = i.console.edge;
  if (!albCognito(i.console) || !present(zone) || !present(expected)) return;
  const code = "EDGE_DELEGATION_DRIFT";
  const read = i.reads?.delegation;
  if (read === undefined || read.status === "unresolved") {
    out.receipts.push(receiptOf(code, "unobserved", dnsUncheckedSentence(i.console.hostname ?? zone)));
    return;
  }
  // A split DNS view can copy public NS records. A local match cannot clear an earlier public mismatch.
  if (read.status === "recursive_match") {
    out.receipts.push({ code, status: "partial", sentence: null });
    return;
  }
  out.receipts.push({ code, status: "complete", sentence: null });
  if (read.status === "answered" && sameNameServerSet(read.servers, expected)) return;
  // Never delegated, by design: the name sits in the zone above it, and that zone's name servers are the four setup
  // recorded (Route 53 here serving the name from its parent zone). A delegation that was made and is gone leaves the
  // name to a zone whose servers are not the recorded four, and that is drift.
  if (read.status === "nodata" && sameNameServerSet(read.served_by, expected)) return;
  const want = nsSet(expected);
  const seen = read.status === "answered" ? nsSet(read.servers) : new Set<string>();
  out.signals.push({
    code,
    account: present(i.console.edge.alb_arn)
      ? (edgeArnParts(i.console.edge.alb_arn)?.account ?? i.hub_account)
      : i.hub_account,
    subject: tokenOr(zone, "zone"),
    facts: {
      answer: read.status === "answered" ? "different" : read.status,
      expected_servers: want.size,
      observed_servers: seen.size,
      shared_servers: [...seen].filter((s) => want.has(s)).length,
    },
  });
}

function setupCheck(i: ConsoleEdgeInputs, out: ConsoleEdgeResult): void {
  const name = i.console.edge.setup_secret_name;
  if (!albCognito(i.console) || !present(name)) return;
  const code = "SETUP_PLANE_OPEN";
  const read = i.reads?.setup;
  if (read === undefined || read.status === "unobserved") {
    out.receipts.push(receiptOf(code, "unobserved", setupUncheckedNote(read === undefined ? "NotRead" : read.reason)));
    return;
  }
  out.receipts.push({ code, status: "complete", sentence: null });
  if (read.status === "closed") return;
  const where = setupScope(i.console, i.hub_account, i.home_region);
  const created = read.created === null ? Number.NaN : Date.parse(read.created);
  out.signals.push({
    code,
    account: where.account,
    region: where.region,
    subject: tokenOr(name, "bootstrap_secret"),
    // Without a creation date the finding carries no day count and is graded at the top of its band.
    ...(Number.isFinite(created) ? { facts: { days_open: Math.max(0, Math.floor((i.now - created) / DAY_MS)) } } : {}),
  });
  out.setup_open_since = read.created;
}

export function evaluateConsoleEdge(i: ConsoleEdgeInputs): ConsoleEdgeResult {
  const out: ConsoleEdgeResult = { signals: [], receipts: [], setup_open_since: null };
  bindingCheck(i, out);
  subnetCheck(i, out);
  delegationCheck(i, out);
  setupCheck(i, out);
  return out;
}

// DashboardInput.setup_open_since, straight from the read: the bootstrap secret's CreatedDate while it exists undeleted.
export function setupOpenSince(reads: ConsoleEdgeReads | null): string | null {
  return reads?.setup?.status === "open" ? reads.setup.created : null;
}

// A check that did not read its whole source is no evidence that yesterday's finding went away: a V-025 board entry of
// that code that did not recur is held UNOBSERVED, never RESOLVED.
export function holdUnobservedEdge(meta: LifecycleOutput, receipts: readonly SelfCheckReceipt[]): LifecycleOutput {
  const held = new Set<string>(receipts.filter((r) => r.status !== "complete").map((r) => r.code));
  if (held.size === 0) return meta;
  const counts = { ...meta.counts };
  const released = new Set<string>();
  const findings = meta.findings.map((f): Finding => {
    if (f.state !== "RESOLVED" || f.rule_id !== "V-025" || !held.has(String(f.facts.code))) return f;
    const { resolved_at: _resolved, ...rest } = f;
    counts.RESOLVED -= 1;
    counts.UNOBSERVED += 1;
    released.add(f.finding_id);
    return { ...rest, state: "UNOBSERVED" };
  });
  const resolved_scopes = Object.fromEntries(Object.entries(meta.resolved_scopes).filter(([id]) => !released.has(id)));
  return { ...meta, findings, counts, resolved_scopes };
}
