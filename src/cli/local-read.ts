import { documentedAlbOffer } from "../pq/alb-policy-groups.js";
import { documentedCloudFrontOffer } from "../pq/cloudfront-policy-groups.js";
import { documentedHybridNlbPolicy } from "../pq/nlb-policy-groups.js";
import { productionManifest } from "../trial/artifacts.js";
import type { CheckCounts, Observation, WorkerBinding, WorkerReport } from "../trial/contract.js";
import { type BrokeredReader, walkPostQuantum } from "../trial/operations-runtime.js";

import { LOCAL_READ_WORDS as words } from "./words.js";

type Checks = WorkerReport<string>["checks"];

// Only the scanner calls this. It has a broker connection, never a provider
// client. Persist observations and counts, not handles, cursors or raw pages.
export async function localReadChecks(reader: BrokeredReader, binding: WorkerBinding): Promise<Checks> {
  const { scope, command } = binding;
  // Count a paged child once per input, even if a later page fails. For a
  // top-level listing the unit is a returned resource, not a page.
  const progress = new Map<string, CheckCounts>();
  const result = await walkPostQuantum(
    {
      async read(id, region, input, page) {
        const reply = await reader.read(id, region, input, page);
        const counts = progress.get(id) ?? { listed: 0, examined: 0, skipped: 0, denied: 0 };
        progress.set(id, counts);
        const listing = Object.keys(input).length === 0;
        if (!listing && page === null) counts.listed++;
        if (reply.kind === "completed") {
          if (listing && Array.isArray(reply.projection)) {
            counts.listed += reply.projection.length;
            counts.examined += reply.projection.length;
          } else if (reply.next === null) counts.examined++;
        } else if (reply.kind === "failed" && reply.reason === "denied") counts.denied++;
        else counts.skipped++;
        return reply;
      },
    },
    scope,
    [],
  );
  for (const [id, counts] of progress) {
    const skipped = result.skipped[`${id} ${scope.region}`] ?? 0;
    counts.listed += skipped;
    counts.skipped += skipped;
  }
  const regional = result.regional[scope.region];
  if (!regional) throw new Error("TRIAL_REGION_MISSING");
  const notes = new Map<string, Observation[]>();
  const note = (id: string, item: Observation) => {
    const rows = notes.get(id) ?? [];
    rows.push(item);
    notes.set(id, rows);
  };
  const { loadBalancers, classic } = regional;
  const facts = new Map([
    ["pq.elbv2.load-balancers", words.count(loadBalancers.balancers.length, "load balancer")],
    ["pq.classic.load-balancers", words.count(classic.balancers.length, "Classic Load Balancer")],
    ["pq.cloudfront.distribution", words.distributions(result.global?.distributions.length ?? 0)],
  ]);
  let redirectCount = 0;
  for (const lb of loadBalancers.balancers) {
    for (const listener of lb.listeners.items) {
      const { sslPolicy, protocol, port } = listener;
      const item = { subject: lb.dnsName ?? lb.arn, port, protocol };
      if (protocol === "HTTP") {
        if (listener.redirectsToHttps) redirectCount++;
        note("pq.elbv2.listeners", {
          ...item,
          detailKind: "plainListener",
          attention: listener.redirectsToHttps ? "ok" : "review",
        });
        continue;
      }
      if (protocol !== "HTTPS" && protocol !== "TLS") continue;
      const policy =
        sslPolicy && Object.hasOwn(loadBalancers.policies, sslPolicy)
          ? loadBalancers.policies[sslPolicy]?.find((row) => row.name === sslPolicy)
          : undefined;
      const offer =
        lb.type === "application" && policy?.sslProtocols
          ? documentedAlbOffer(policy.name, policy.sslProtocols, new Date().toISOString())
          : undefined;
      const detailKind = offer
        ? offer.groups.some((group) => /MLKEM/i.test(group))
          ? "hybrid"
          : "review"
        : lb.type === "network" && sslPolicy && documentedHybridNlbPolicy(sslPolicy)
          ? "network"
          : "unknown";
      note("pq.elbv2.listeners", {
        ...item,
        policy: sslPolicy,
        detailKind,
        attention: detailKind === "review" ? "review" : detailKind === "unknown" ? "info" : "ok",
      });
    }
  }
  if (redirectCount) facts.set("pq.elbv2.listeners", words.httpRedirects(redirectCount));
  for (const lb of classic.balancers) {
    for (const listener of lb.listeners ?? []) {
      if (listener.protocol === "HTTPS" || listener.protocol === "SSL")
        note("pq.classic.load-balancers", {
          subject: lb.name,
          port: listener.port,
          protocol: listener.protocol,
          detailKind: "classic",
          attention: "info",
        });
    }
  }
  for (const distribution of result.global?.distributions ?? []) {
    const policy = distribution.certificate?.minimumProtocol;
    note("pq.cloudfront.distribution", {
      subject: distribution.id,
      policy: policy ?? null,
      attention: "info",
      detailKind: policy && documentedCloudFrontOffer(policy) ? "viewerTls" : "viewerUnknown",
    });
    if (distribution.routes.some((route) => route.viewerProtocolPolicy === "allow-all"))
      note("pq.cloudfront.distribution", { subject: distribution.id, detailKind: "plainViewer", attention: "review" });
  }

  const operations = productionManifest.operations.filter(
    (op) => op.phase === "inventory" && op.commands.includes(command),
  );
  const receiptFor = (id: string) => result.receipts[`${id} ${scope.region}`];
  // Follow the manifest even across a skipped parent. A missing root, a
  // refusal, or a partial ancestor can never prove an empty inventory.
  function covered(id: string): boolean {
    const op = operations.find((row) => row.id === id);
    if (!op || result.gaps.some((gap) => gap.operation === id)) return false;
    const parents = Object.values(op.dependencies);
    const receipt = receiptFor(id);
    return (
      (receipt ? receipt.completed > 0 && receipt.outcome === "complete" : parents.length > 0) && parents.every(covered)
    );
  }

  return operations.map(({ id, family, dependencies }) => {
    if (family === "cloudfront" && !result.global)
      return { id, status: "out-of-scope", reason: words.cloudfrontUnsupported };
    const receipt = receiptFor(id);
    const counts = progress.get(id);
    const data = { id, counts, items: notes.get(id) ?? [] };
    if (!receipt)
      return covered(id)
        ? { ...data, status: "not-applicable", reason: words.noMatch }
        : { ...data, status: "gap", reason: words.gap };
    const gaps = result.gaps.filter((gap) => gap.operation === id).map((gap) => gap.reason);
    if (!Object.values(dependencies).every(covered)) gaps.push(words.gap);
    if (!gaps.length && receipt.outcome !== "complete") gaps.push(receipt.outcome);
    const limit = productionManifest.familyLimits[family].regional;
    const reason = [...new Set(gaps)]
      .map((gap) => (gap === "refused: budget" ? words.readLimitReached(limit) : gap))
      .join(", ");
    if (!receipt.completed) return { ...data, status: "gap", reason: reason || receipt.outcome };
    const fact = facts.get(id) ?? words.reads(receipt.completed);
    return reason ? { ...data, status: "partial", fact, gap: reason } : { ...data, status: "complete", fact };
  });
}

// The host selects a command when it binds the scope. No deployed command
// (and in particular no credential-bearing client) is a worker fallback.
export const LOCAL_COMMANDS = Object.freeze({
  try: localReadChecks,
  "post-quantum": localReadChecks,
} satisfies Record<WorkerBinding["command"], typeof localReadChecks>);
