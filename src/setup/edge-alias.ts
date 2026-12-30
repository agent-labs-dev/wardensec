import { z } from "zod";
import { type AwsCaller, callAllListed } from "../install/aws-call.js";
import { type InstallContext, LIMITS } from "../install/checks/types.js";
import { AddressRecord, matchesEndpointAlias } from "../install/console-alias.js";
import { edgeParameter, fixOf, type Part } from "../install/context.js";
import { answerWords, PUBLIC_RESOLVERS } from "../install/dns.js";
import { MAX_DNS_WAIT_MS, negativeCacheTtl, propagationWaitMs } from "../install/dns-records.js";
import { normaliseName } from "../launch/dns.js";
import { recordedSetupResumeCommand } from "../release/command.js";
import { DOH_RESOLVERS } from "./doh.js";
import { describeEachResource, describeOneStack } from "./stack-reads.js";

const ALB_TTL_SECONDS = 60;

export { MAX_DNS_WAIT_MS };

export const completedAddressStatus = (status: string | undefined, putBack = false) =>
  status === "CREATE_COMPLETE" || status === "UPDATE_COMPLETE" || (putBack && status === "UPDATE_ROLLBACK_COMPLETE");

export async function edgeAliasTarget(aws: AwsCaller, arn: string) {
  const out = await callAllListed(
    aws,
    "elasticloadbalancing",
    "DescribeLoadBalancers",
    { LoadBalancerArns: [arn] },
    z.object({
      LoadBalancers: z.array(
        z.object({ LoadBalancerArn: z.string(), DNSName: z.string(), CanonicalHostedZoneId: z.string() }),
      ),
    }),
    "LoadBalancers",
  );
  const [alb] = out.LoadBalancers;
  return out.LoadBalancers.length === 1 && alb?.LoadBalancerArn === arn ? alb : null;
}

const problem = (summary: string): Part => ({
  finding: {
    status: "problem",
    summary,
    fix: fixOf("Check the console endpoint stack and its Route 53 record, then run setup again."),
  },
  evidence: [],
});
const records = z.object({
  ResourceRecordSets: z.array(
    AddressRecord.extend({
      TTL: z.number().int().nonnegative().optional(),
      ResourceRecords: z.array(z.object({ Value: z.string() })).optional(),
    }),
  ),
});

async function readNegativeTtl(aws: AwsCaller, zone: string): Promise<number | null> {
  const hosted = await aws.call(
    "route53",
    "GetHostedZone",
    { Id: zone },
    z.object({ HostedZone: z.object({ Name: z.string() }) }),
  );
  const soa = await aws.call(
    "route53",
    "ListResourceRecordSets",
    { HostedZoneId: zone, StartRecordName: hosted.HostedZone.Name, StartRecordType: "SOA", MaxItems: "1" },
    records,
  );
  const first = soa.ResourceRecordSets[0];
  return first?.Type === "SOA" && normaliseName(first.Name) === normaliseName(hosted.HostedZone.Name)
    ? negativeCacheTtl(first)
    : null;
}

export async function verifyConsoleAlias(
  aws: AwsCaller,
  ctx: InstallContext,
  arn: string,
  poll: boolean,
  now = Date.now,
  sleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)),
  beforePoll?: (ms: number) => Promise<void>,
  putBack?: (stackId: string) => boolean,
): Promise<Part> {
  const standsAsBefore = putBack?.(ctx.stack.stackId) === true;
  const host = edgeParameter(ctx, "ConsoleHostname");
  const zone = edgeParameter(ctx, "ZoneId");
  const signer = edgeParameter(ctx, "SigningHostname");
  const aliases = [{ logicalId: "ConsoleAddress", name: host }];
  if (signer && signer !== host) aliases.push({ logicalId: "SignerAddress", name: signer });
  if (!completedAddressStatus(ctx.stack.status, standsAsBefore))
    return problem(`The console endpoint stack is ${ctx.stack.status}.`);
  const alb = await edgeAliasTarget(aws, arn);
  if (!alb) return problem("DescribeLoadBalancers did not return the console endpoint stack’s load balancer.");
  const proof = async (): Promise<Part> => {
    const stack = await describeOneStack(aws, ctx.stack.stackId, true);
    if (stack?.StackId !== ctx.stack.stackId || !completedAddressStatus(stack.StackStatus, standsAsBefore))
      return problem(
        `CloudFormation did not confirm the console endpoint stack (stack ${stack?.StackStatus ?? "unknown"}).`,
      );
    const resources = await describeEachResource(
      aws,
      aliases.map(({ logicalId }) => ({ stack: ctx.stack.stackId, logicalId })),
      z.object({
        StackResources: z.array(
          z.object({
            LogicalResourceId: z.string(),
            PhysicalResourceId: z.string().optional(),
            ResourceStatus: z.string(),
            ResourceType: z.string(),
          }),
        ),
      }),
    );
    const evidence = [];
    for (const [index, { name, logicalId }] of aliases.entries()) {
      const rows = resources[index]?.StackResources;
      const row = rows?.[0];
      if (
        rows?.length !== 1 ||
        row?.LogicalResourceId !== logicalId ||
        row.ResourceType !== "AWS::Route53::RecordSet" ||
        normaliseName(row.PhysicalResourceId ?? "") !== name ||
        !completedAddressStatus(row.ResourceStatus)
      )
        return problem(
          `CloudFormation DescribeStackResources did not confirm a completed ${logicalId} for ${name} (${row?.ResourceStatus ?? "resource missing"}).`,
        );
      const page = await aws.call(
        "route53",
        "ListResourceRecordSets",
        { HostedZoneId: zone, StartRecordName: name, StartRecordType: "A", MaxItems: "2" },
        records,
      );
      const matches = page.ResourceRecordSets.filter((r) => normaliseName(r.Name) === name && r.Type === "A");
      const [r] = matches;
      if (matches.length !== 1 || !r || !matchesEndpointAlias(r, name, alb.DNSName, alb.CanonicalHostedZoneId))
        return problem(
          `CloudFormation ${logicalId} is ${row.ResourceStatus}, but Route 53 ListResourceRecordSets did not confirm the A alias for ${name} to ${alb.DNSName} in ${alb.CanonicalHostedZoneId}.`,
        );
      const value = `DescribeStackResources: ${logicalId} ${row.ResourceStatus}. ListResourceRecordSets: ${JSON.stringify(r)}.`;
      evidence.push({ label: "Route 53", value });
    }
    return { finding: null, evidence };
  };
  let verified = await proof();
  if (verified.finding) return verified;
  const details = (suffix = "") =>
    verified.evidence.flatMap(({ label, value }) => {
      const rows = [];
      const text = value + suffix;
      for (let at = 0; at < text.length; at += LIMITS.value)
        rows.push({ label, value: text.slice(at, at + LIMITS.value) });
      return rows;
    });
  const start = now();
  let bound = 0;
  let delay = 1000;
  let last = "";
  for (;;) {
    const answers = await Promise.all(
      PUBLIC_RESOLVERS.map(async (server) => {
        const [target, addresses] = await Promise.all([
          ctx.dns.query(alb.DNSName, "A", server),
          Promise.all(aliases.map(({ name }) => ctx.dns.query(name, "A", server))),
        ]);
        const missing = addresses.findIndex(
          (address) =>
            address.rcode !== "NOERROR" ||
            target.rcode !== "NOERROR" ||
            address.values.length === 0 ||
            address.values.length !== target.values.length ||
            !address.values.every((ip) => target.values.includes(ip)),
        );
        return { server, addresses, target, missing };
      }),
    );
    const ok = answers.find((a) => a.missing === -1);
    if (ok && (!bound || now() <= start + bound)) {
      if (bound) {
        verified = await proof();
        if (verified.finding) return verified;
      }
      return { finding: null, evidence: details(` ${ok.server} returned the load balancer’s addresses.`) };
    }
    // Show the first unresolved alias per resolver within the row's summary limit.
    const describe = (a: (typeof answers)[number]) => {
      const index = Math.max(a.missing, 0);
      const address = a.addresses[index];
      return `${a.server}: ${address ? answerWords(address) : "unknown"} (${aliases[index]?.logicalId}), target ${answerWords(a.target)}`;
    };
    last = answers.map(describe).join("; ");
    if (poll && !bound) {
      const negativeTtl = await readNegativeTtl(aws, zone);
      if (negativeTtl === null)
        return problem(
          "Route 53 ListResourceRecordSets did not return the serving zone’s SOA negative cache lifetime.",
        );
      const ttl = answers.flatMap((a) => [...a.addresses, a.target].map((answer) => answer.ttl ?? 0));
      bound = propagationWaitMs(ALB_TTL_SECONDS, negativeTtl, ...ttl);
    }
    const remaining = start + bound - now();
    if (remaining <= 0) break;
    await beforePoll?.(Math.min(remaining, delay));
    await sleep(Math.min(remaining, delay));
    delay = Math.min(10_000, delay * 2);
  }
  if (poll) {
    verified = await proof();
    if (verified.finding) return verified;
  }
  const resume = recordedSetupResumeCommand();
  const check = `The setup container checks ${PUBLIC_RESOLVERS.join(" and ")} on UDP port 53, with HTTPS fallback to ${DOH_RESOLVERS.map(({ host }) => host).join(" and ")}.`;
  const wait = poll ? ` Limit ${MAX_DNS_WAIT_MS / 60_000} minutes. After fixing public DNS, run \`${resume}\`.` : "";
  const resolverSummary = `${check}${wait} Last answers: ${last}.`;
  return {
    finding: {
      status: "waiting",
      summary: resolverSummary,
      fix: fixOf(`Check public DNS and run ${resume}.`, undefined, resume),
    },
    evidence: details(),
  };
}
