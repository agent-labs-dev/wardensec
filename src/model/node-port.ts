import { z } from "zod";
import type { Finding } from "./finding.js";
import { type CollectorReceipt, ReceiptReason } from "./receipt.js";

export const NODE_PORT_NODE_MAX = 4096;

const RunningNode = z.object({
  State: z.object({ Name: z.literal("running") }),
  Tags: z.array(z.object({ Key: z.string(), Value: z.string().optional() })),
});

export function isRunningAttributedNode(raw: unknown): boolean {
  const node = RunningNode.safeParse(raw);
  return (
    node.success &&
    node.data.Tags.some(
      (t) =>
        (t.Key === "eks:cluster-name" && !!t.Value) ||
        (t.Key.startsWith("kubernetes.io/cluster/") && t.Value === "owned"),
    )
  );
}

// Record optional API outcomes in the receipt's existing error vocabulary. The base receipt's
// completeness still vouches for EC2 inventory or ELB topology independently of these reads.
const READ_GAP_PREFIX = "NodePort_";

export function nodePortGapCode(reason: ReceiptReason): string {
  return READ_GAP_PREFIX + reason;
}

export function isNodePortGapCode(code: string): boolean {
  return code.startsWith(READ_GAP_PREFIX);
}

export function nodePortReadGaps(r: Pick<CollectorReceipt, "collector" | "errors">) {
  if (r.collector !== "ec2" && r.collector !== "elb") return [];
  return r.errors.flatMap((e) => {
    if (!isNodePortGapCode(e.code)) return [];
    const reason = ReceiptReason.safeParse(e.code.slice(READ_GAP_PREFIX.length));
    return reason.success ? [{ api: e.api, reason: reason.data }] : [];
  });
}

export function isNodePortFinding(f: Finding): boolean {
  return f.rule_id === "V-014b" && typeof f.facts.node_port === "number";
}

export function hasBlockedNodePortPath(f: Finding): boolean {
  return (
    isNodePortFinding(f) &&
    (f.facts.node_port_path === "blocked" || f.facts.node_port_path === "load_balancer_target_configured") &&
    f.evidence.some((cite) =>
      cite.fields.some((field) => /^volatile\.NetworkInterfaces\[\d+\]\.NodePortNetwork$/.test(field)),
    )
  );
}

export function nodePortScopeIncomplete(f: Finding, receipts: readonly CollectorReceipt[]): boolean {
  return receipts.some(
    (r) =>
      r.account === f.account &&
      r.region === f.region &&
      (r.collector === "ec2" || (r.collector === "elb" && f.facts.load_balancer_service === true)) &&
      nodePortReadGaps(r).length > 0,
  );
}
