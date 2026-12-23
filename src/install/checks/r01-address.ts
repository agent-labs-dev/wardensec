import { z } from "zod";
import { hostnameIssues, sameNameServerSet } from "../../model/hostnames.js";
import { isAccessDenied, isTimeout, refusalKind } from "../aws.js";
import { AwsCallError } from "../aws-call.js";
import { bundleFailure } from "../bundle.js";
import {
  type Evidence,
  edgeOutput,
  edgeParameter,
  firstFinding,
  fixOf,
  httpsListener,
  type ListenerRule,
  listenerRules,
  needsOf,
  type Part,
  type RowDeps,
  rowResult,
  sortedActions,
  tryLink,
  userPoolArn,
} from "../context.js";
import { R1, R1_FIREWALL } from "../copy.js";
import { answerWords, CONTROL_HOST, PUBLIC_RESOLVERS } from "../dns.js";
import { route53ZoneUrl, stackDriftUrl } from "../links.js";
import { ProbeError } from "../probe.js";
import type { CheckResult, DnsAnswer, InstallCheck, InstallContext, ProbeResult } from "./types.js";

// R1.

const HostedZone = z.object({ DelegationSet: z.object({ NameServers: z.array(z.string()) }).optional() });
const DescribeCertificateOutput = z.object({
  Certificate: z
    .object({
      DomainName: z.string().optional(),
      SubjectAlternativeNames: z.array(z.string()).optional(),
      Status: z.string().optional(),
      NotAfter: z.date().optional(),
    })
    .optional(),
});
const WebAclForResource = z.object({ WebACL: z.object({ Name: z.string().optional() }).nullish() });

export const CERTIFICATE_MIN_REMAINING_MS = 30 * 86_400_000;
export const UNKNOWN_HOST = "unknown.invalid";

export function r01Address(deps: RowDeps): InstallCheck {
  return { id: "R1", needs: needsOf("R1"), phase: 1, run: (ctx) => checkAddress(deps, ctx) };
}

async function checkAddress(deps: RowDeps, ctx: InstallContext): Promise<CheckResult> {
  const s = deps.settings;
  const stack = ctx.stack.stackName;
  const drift = tryLink(() => stackDriftUrl({ region: s.region, stackId: ctx.stack.stackId }));
  const pins = [
    ["AlbArn", s.albArn],
    ["UserPoolId", s.userPoolId],
    ["UserPoolClientId", s.clientId],
    ["CognitoDomain", s.cognitoDomain],
  ] as const;
  for (const [output, pinned] of pins) {
    if (edgeOutput(ctx, output) !== pinned) {
      return rowResult(ctx, "R1", "problem", R1.pinDrift(output, stack), [], fixOf(R1.pinDriftFix(stack), drift));
    }
  }
  const zone = edgeParameter(ctx, "ZoneName");
  let issues: string[];
  try {
    issues = hostnameIssues(s.consoleHostname, s.signingHostname, zone, deps.bundle.psl());
  } catch (e) {
    // Only the list failing to load is answered here, with the words the bundle gave: where it looked, and what the
    // front end that built it says to do.
    const file = bundleFailure(e);
    if (file === null) throw e;
    return rowResult(ctx, "R1", "problem", R1.pslBroken(file.reason), [], fixOf(file.remedy));
  }
  const issue = issues[0];
  if (issue !== undefined) return rowResult(ctx, "R1", "problem", issue, [], fixOf(R1.hostnamesFix(stack), drift));

  const alias = await deps.verifyConsoleAlias?.(ctx);
  if (alias?.finding)
    return rowResult(ctx, "R1", alias.finding.status, alias.finding.summary, alias.evidence, alias.finding.fix);
  const parts = await Promise.all([
    ...(alias ? [alias] : []),
    ...(alias && edgeParameter(ctx, "WhereDnsLives") === "route53-here" ? [] : [dnsPart(deps, ctx, zone)]),
    edgePart(deps, ctx, drift),
    firewallPart(deps, ctx, drift),
    probePart(deps, ctx, drift),
  ]);
  const evidence = parts.flatMap((p) => p.evidence);
  const finding = firstFinding(parts);
  if (finding !== null) return rowResult(ctx, "R1", finding.status, finding.summary, evidence, finding.fix);
  return rowResult(ctx, "R1", "done", R1.done(s.consoleHostname, s.signingHostname), evidence);
}

// A resolver this row could not reach, or that refused to answer it, said nothing about the name: it is left out of
// the evidence, never counted as a resolver that does not see the record. A row with no resolver left is unreadable
// (dnsPart's control lookup says so).
const unreached = (a: DnsAnswer): boolean => a.rcode === "TIMEOUT" || a.rcode === "REFUSED";

function names(values: readonly string[]): string[] {
  return [...new Set(values.map((v) => v.trim().toLowerCase().replace(/\.$/, "")))].sort();
}

// Who serves the name the NS records were added under: from the registrable domain's own name servers.
async function dnsProvider(deps: RowDeps, ctx: InstallContext, zone: string): Promise<string> {
  if (edgeParameter(ctx, "WhereDnsLives") === "route53-here") return "Route 53";
  let parent: string | null;
  try {
    parent = deps.bundle.psl().registrableDomain(zone);
  } catch {
    parent = null;
  }
  if (parent === null || parent === zone) return "your DNS provider";
  const answer = await ctx.dns.query(parent, "NS", PUBLIC_RESOLVERS[0]);
  if (answer.values.length > 0 && answer.values.every((v) => v.endsWith(".ns.cloudflare.com"))) return "Cloudflare";
  if (answer.values.length > 0 && answer.values.every((v) => /\.awsdns-[0-9]+\./.test(v))) return "Route 53";
  return "your DNS provider";
}

async function dnsPart(deps: RowDeps, ctx: InstallContext, zone: string): Promise<Part> {
  const part = await dnsAnswers(deps, ctx, zone);
  if (part.finding === null || part.finding.status === "waiting") return part;
  for (const server of PUBLIC_RESOLVERS) {
    const control = await ctx.dns.query(CONTROL_HOST, "A", server);
    if (control.rcode === "NOERROR" && control.values.length > 0) return part;
  }
  return { finding: { status: "waiting", summary: R1.dnsUnreadable, fix: fixOf(R1.unreadableFix) }, evidence: [] };
}

async function dnsAnswers(deps: RowDeps, ctx: InstallContext, zone: string): Promise<Part> {
  const zoneId = edgeParameter(ctx, "ZoneId");
  // route53-here means the parent domain is already served by Route 53 in this account, so the address stack creates NO
  // zone for Warden and NO delegation — it says "No records to add" in as many words — and the console's name is a
  // record inside the parent.
  if (edgeParameter(ctx, "WhereDnsLives") === "route53-here") {
    const host = deps.settings.consoleHostname;
    const [a1, a2] = await Promise.all([
      ctx.dns.query(host, "A", PUBLIC_RESOLVERS[0]),
      ctx.dns.query(host, "A", PUBLIC_RESOLVERS[1]),
    ]);
    const answered = [a1, a2].filter((a) => a.rcode === "NOERROR" && a.values.length > 0);
    if (answered.length === 2) {
      return { finding: null, evidence: [{ label: R1.dnsLabel, value: R1.dnsHereDone(host) }] };
    }
    // One resolver answers and the other could not be reached from here: the address resolves.
    if (answered.length === 1 && [a1, a2].some(unreached)) {
      const first = answered[0] === a1;
      const value = R1.dnsHereDoneOne(
        host,
        PUBLIC_RESOLVERS[first ? 0 : 1],
        PUBLIC_RESOLVERS[first ? 1 : 0],
        (first ? a2 : a1).rcode,
      );
      return { finding: null, evidence: [{ label: R1.dnsLabel, value }] };
    }
    if (answered.length === 1) {
      const first = answered[0] === a1;
      return {
        finding: {
          status: "waiting",
          summary: R1.dnsHerePartial(
            host,
            PUBLIC_RESOLVERS[first ? 0 : 1],
            PUBLIC_RESOLVERS[first ? 1 : 0],
            (first ? a2 : a1).rcode,
          ),
          fix: fixOf(R1.dnsHereMissingFix(zone)),
        },
        evidence: [],
      };
    }
    return {
      finding: {
        status: "problem",
        summary: R1.dnsHereMissing(host, [
          { resolver: PUBLIC_RESOLVERS[0], rcode: a1.rcode },
          { resolver: PUBLIC_RESOLVERS[1], rcode: a2.rcode },
        ]),
        fix: fixOf(
          R1.dnsHereMissingFix(zone),
          tryLink(() => route53ZoneUrl(zoneId)),
        ),
      },
      evidence: [],
    };
  }
  const [first, second, hosted] = await Promise.all([
    ctx.dns.query(zone, "NS", PUBLIC_RESOLVERS[0]),
    ctx.dns.query(zone, "NS", PUBLIC_RESOLVERS[1]),
    ctx.aws.call("route53", "GetHostedZone", { Id: zoneId }, HostedZone),
  ]);
  const ours = names(hosted.DelegationSet?.NameServers ?? []);
  if (ours.length === 0) {
    const link = tryLink(() => route53ZoneUrl(zoneId));
    return {
      finding: { status: "problem", summary: R1.zoneNoNameServers(zone), fix: fixOf(R1.zoneNoNameServersFix, link) },
      evidence: [],
    };
  }
  const answers: readonly (readonly [string, DnsAnswer])[] = [
    [PUBLIC_RESOLVERS[0], first],
    [PUBLIC_RESOLVERS[1], second],
  ];
  const current = answers.filter(([, a]) => a.rcode === "NOERROR" && sameNameServerSet(a.values, ours));
  if (current.length === answers.length) {
    return { finding: null, evidence: [{ label: R1.dnsLabel, value: R1.dnsDone }] };
  }
  // Every resolver reached answers with this zone's name servers; the other could not be reached from here.
  const silent = answers.find(([, a]) => unreached(a));
  const fresh = current[0];
  if (fresh !== undefined && silent !== undefined && current.length + 1 === answers.length) {
    return {
      finding: null,
      evidence: [{ label: R1.dnsLabel, value: R1.dnsDoneOne(fresh[0], silent[0], silent[1].rcode) }],
    };
  }
  const provider = await dnsProvider(deps, ctx, zone);
  const values = ours.join("\n");
  const stale = answers.find(([server, a]) => !unreached(a) && !current.some(([c]) => c === server));
  if (fresh !== undefined && stale !== undefined) {
    return {
      finding: {
        status: "waiting",
        summary: R1.nsPropagating(zone, fresh[0], stale[0]),
        fix: fixOf(R1.nsPropagatingFix),
      },
      evidence: [],
    };
  }
  const answered = answers.map(([, a]) => a).find((a) => a.rcode === "NOERROR" && a.values.length > 0);
  if (answered !== undefined) {
    return {
      finding: {
        status: "problem",
        summary: `${answers.map(([server, a]) => `${server}: ${answerWords(a, "no name server")}`).join("; ")}. ${R1.nsMismatch(
          {
            publicNameServer: names(answered.values)[0] ?? "",
            zone,
            zoneNameServer: ours[0] ?? "",
            provider,
          },
        )}`,
        fix: fixOf(R1.nsMismatchFix(provider, zone), undefined, values),
      },
      evidence: [],
    };
  }
  return {
    finding: {
      status: "problem",
      summary: R1.nsMissing(zone, first.rcode, second.rcode),
      fix: fixOf(R1.nsMissingFix(provider, zone), undefined, values),
    },
    evidence: [],
  };
}

// The two public GET routes each have one exact destination and no rewrites.
function exactGetForward(
  rule: ListenerRule,
  hostname: string,
  path: string,
  targetGroupArn: string,
  ranges: string[],
): boolean {
  if ((rule.Transforms?.length ?? 0) > 0) return false;
  const conditions = rule.Conditions ?? [];
  const wanted = new Map<string, (values: readonly string[]) => boolean>([
    ["host-header", (v) => v.length === 1 && v[0]?.toLowerCase() === hostname.toLowerCase()],
    ["path-pattern", (v) => v.length === 1 && v[0] === path],
    ["http-request-method", (v) => v.length === 1 && v[0] === "GET"],
  ]);
  if (ranges.length)
    wanted.set("source-ip", (v) => v.length === ranges.length && ranges.every((cidr) => v.includes(cidr)));
  if (conditions.length !== wanted.size) return false;
  const seen = new Set<string>();
  for (const condition of conditions) {
    const field = condition.Field ?? "";
    const check = wanted.get(field);
    if (check === undefined || seen.has(field)) return false;
    seen.add(field);
    const config =
      field === "host-header"
        ? condition.HostHeaderConfig
        : field === "path-pattern"
          ? condition.PathPatternConfig
          : field === "source-ip"
            ? condition.SourceIpConfig
            : condition.HttpRequestMethodConfig;
    if (config?.RegexValues?.length || !check(config?.Values ?? condition.Values ?? [])) return false;
    if (condition.Values?.length && !check(condition.Values)) return false;
  }
  if (seen.size !== wanted.size) return false;
  const actions = sortedActions(rule);
  if (actions.length !== 1 || actions[0]?.Type !== "forward") return false;
  if (targetGroupArn === "") return false;
  const action = actions[0];
  const direct = action.TargetGroupArn;
  const forward = action.ForwardConfig?.TargetGroups;
  if (direct === undefined && forward === undefined) return false;
  if (direct !== undefined && direct !== targetGroupArn) return false;
  if (forward !== undefined && (forward.length !== 1 || forward[0]?.TargetGroupArn !== targetGroupArn)) return false;
  return true;
}

export function isSignInHelpRule(rule: ListenerRule, consoleHostname: string, consoleTargetGroupArn: string): boolean {
  return exactGetForward(rule, consoleHostname, "/sign-in-help", consoleTargetGroupArn, []);
}

function isSignerSignOut(rule: ListenerRule, ctx: InstallContext, hostname: string): boolean {
  const ingress = edgeParameter(ctx, "SignerIngressCidrs");
  const ranges = ingress ? ingress.split(",") : [];
  if (rule.Priority !== "19" && !(rule.Priority === "18" && ranges.length === 3)) return false;
  return exactGetForward(
    rule,
    hostname,
    "/signout",
    edgeOutput(ctx, "SignerTargetGroupArn"),
    rule.Priority === "18" ? ranges.slice(2) : ranges.slice(0, 2),
  );
}

async function edgePart(deps: RowDeps, ctx: InstallContext, drift: string | undefined): Promise<Part> {
  const s = deps.settings;
  const stack = ctx.stack.stackName;
  const problem = (summary: string, link = drift, text = R1.driftFix(stack)): Part => ({
    finding: { status: "problem", summary, fix: fixOf(text, link) },
    evidence: [],
  });
  const listener = await httpsListener(ctx, s.albArn);
  if (listener === null) return problem(R1.listenerMissing(stack));
  const certificateArn = (listener.Certificates ?? []).find((c) => c.CertificateArn !== undefined)?.CertificateArn;
  const [certificate, rules] = await Promise.all([
    certificateArn === undefined
      ? Promise.resolve(null)
      : ctx.aws.call("acm", "DescribeCertificate", { CertificateArn: certificateArn }, DescribeCertificateOutput),
    listenerRules(ctx, listener.ListenerArn),
  ]);

  const cert = certificate?.Certificate;
  if (cert === undefined) return problem(R1.certificateMissing);
  const status = cert.Status ?? "UNKNOWN";
  if (status === "PENDING_VALIDATION") {
    return {
      finding: {
        status: "waiting",
        summary: R1.certificatePending(s.consoleHostname, status),
        fix: fixOf(R1.certificatePendingFix),
      },
      evidence: [],
    };
  }
  if (status !== "ISSUED") return problem(R1.certificateStatus(s.consoleHostname, status));
  const covered = names([cert.DomainName ?? "", ...(cert.SubjectAlternativeNames ?? [])].filter((n) => n !== ""));
  const expected = names([s.consoleHostname, s.signingHostname]);
  if (covered.length !== expected.length || covered.some((n, i) => n !== expected[i])) {
    return problem(R1.certificateNames(covered.join(", ") || "no names", s.consoleHostname, s.signingHostname));
  }
  const zone = edgeParameter(ctx, "ZoneName");
  if (cert.NotAfter === undefined || cert.NotAfter.getTime() - ctx.now.getTime() < CERTIFICATE_MIN_REMAINING_MS) {
    const link = tryLink(() => route53ZoneUrl(edgeParameter(ctx, "ZoneId")));
    return problem(R1.certificateExpiring(cert.NotAfter ?? ctx.now, zone), link, R1.certificateExpiringFix(zone));
  }
  const evidence: Evidence[] = [
    {
      label: R1.certificateLabel,
      value: R1.certificateDone(s.consoleHostname, s.signingHostname, cert.NotAfter),
    },
  ];

  const defaultType = sortedActions(rules.find((r) => r.IsDefault === true))[0]?.Type ?? "missing";
  if (defaultType !== "fixed-response") return { ...problem(R1.defaultAction(defaultType)), evidence };
  const poolArn = userPoolArn(s);
  const consoleTargetGroupArn = edgeOutput(ctx, "ConsoleTargetGroupArn");
  let forwarding = 0;
  for (const rule of rules) {
    if (rule.IsDefault === true) continue;
    const actions = sortedActions(rule);
    if (!actions.some((a) => a.Type === "forward")) continue;
    if (
      isSignInHelpRule(rule, s.consoleHostname, consoleTargetGroupArn) ||
      isSignerSignOut(rule, ctx, s.signingHostname)
    )
      continue;
    forwarding++;
    const first = actions[0];
    const auth = first?.AuthenticateCognitoConfig;
    if (
      first?.Type !== "authenticate-cognito" ||
      auth?.OnUnauthenticatedRequest === "allow" ||
      auth?.UserPoolClientId !== s.clientId ||
      auth?.UserPoolArn !== poolArn
    ) {
      return { ...problem(R1.ruleUnauthenticated(rule.Priority ?? "?")), evidence };
    }
  }
  evidence.push({ label: R1.rulesLabel, value: R1.rulesDone(forwarding) });
  return { finding: null, evidence };
}

type FirewallRead = { ok: true; acl: z.infer<typeof WebAclForResource> } | { ok: false; error: AwsCallError };

// One resource's web ACL, read on its own so that a refusal says WHICH resource and which call, and so that the row
// reports what AWS answered rather than which of two parallel reads happened to settle first. A timeout is the row's.
async function webAclOf(ctx: InstallContext, arn: string): Promise<FirewallRead> {
  try {
    return {
      ok: true,
      acl: await ctx.aws.call("wafv2", "GetWebACLForResource", { ResourceArn: arn }, WebAclForResource),
    };
  } catch (e) {
    if (e instanceof AwsCallError && !isTimeout(e)) return { ok: false, error: e };
    throw e;
  }
}

function firewallUnread(what: string, e: AwsCallError): Part {
  const named = e.deniedAction ?? `${e.service}:${e.action}`;
  if (!isAccessDenied(e as unknown)) {
    return {
      finding: {
        status: "problem",
        summary: R1_FIREWALL.failed(what, e.service, e.action, e.code),
        fix: fixOf(R1_FIREWALL.reloadFix),
      },
      evidence: [],
    };
  }
  const kind = refusalKind(e);
  const clause =
    kind === "explicit" && e.deniedBy !== null
      ? R1_FIREWALL.explicitClause(e.deniedBy, named)
      : e.noAllowIn !== null
        ? R1_FIREWALL.noAllowClause(e.noAllowIn, named)
        : "";
  return {
    finding: {
      status: "problem",
      summary: R1_FIREWALL.refused(what, e.service, e.action, e.code, clause),
      fix: fixOf(kind === "grant" ? R1_FIREWALL.grantFix(named) : R1_FIREWALL.reloadFix),
    },
    evidence: [],
  };
}

async function firewallPart(deps: RowDeps, ctx: InstallContext, drift: string | undefined): Promise<Part> {
  const s = deps.settings;
  const [balancer, pool] = await Promise.all([webAclOf(ctx, s.albArn), webAclOf(ctx, userPoolArn(s))]);
  const fix = fixOf(R1.driftFix(ctx.stack.stackName), drift);
  if (!balancer.ok) return firewallUnread("load balancer", balancer.error);
  if (!pool.ok) return firewallUnread("user pool", pool.error);
  if (balancer.acl.WebACL === undefined || balancer.acl.WebACL === null) {
    return { finding: { status: "problem", summary: R1.firewallMissing("load balancer"), fix }, evidence: [] };
  }
  if (pool.acl.WebACL === undefined || pool.acl.WebACL === null) {
    return { finding: { status: "problem", summary: R1.firewallMissing("user pool"), fix }, evidence: [] };
  }
  return { finding: null, evidence: [{ label: R1.firewallLabel, value: R1.firewallDone }] };
}

type Probed = { ok: true; value: ProbeResult } | { ok: false; code: string };

async function probed(p: Promise<ProbeResult>): Promise<Probed> {
  try {
    return { ok: true, value: await p };
  } catch (e) {
    return { ok: false, code: e instanceof ProbeError ? e.code : "ERROR" };
  }
}

// The client id a sign-in redirect names, or null when the answer is not a redirect to this pool's authorize page.
export function signInClientId(result: ProbeResult, cognitoDomain: string): string | null {
  if (result.status !== 302 || result.location === null) return null;
  let target: URL;
  try {
    target = new URL(result.location);
  } catch {
    return null;
  }
  if (target.protocol !== "https:" || target.hostname !== cognitoDomain || target.pathname !== "/oauth2/authorize") {
    return null;
  }
  // The redirect's own query, not a request's: the client id Cognito will be asked about.
  return new URLSearchParams(target.search).get("client_id") ?? "";
}

const TRANSIENT_PROBE_CODES = new Set(["ECONNREFUSED", "ECONNRESET", "ETIMEDOUT", "ENOTFOUND", "EAI_AGAIN", "EPIPE"]);

async function probePart(deps: RowDeps, ctx: InstallContext, drift: string | undefined): Promise<Part> {
  const s = deps.settings;
  const stack = ctx.stack.stackName;
  const consoleRoot = `https://${s.consoleHostname}/`;
  const signerSign = `https://${s.signingHostname}/sign`;
  const signedOut = `https://${s.consoleHostname}/signed-out`;
  const problem = (summary: string, text = R1.driftFix(stack), link = drift): Part => ({
    finding: { status: "problem", summary, fix: fixOf(text, link) },
    evidence: [],
  });
  const settle = deps.probeSettle;
  const now = settle?.now ?? Date.now;
  const sleep = settle?.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  const deadline = now() + (settle?.maxWaitMs ?? 0);
  let delay = 2000;
  for (;;) {
    const [consoleAnswer, signerAnswer, unknownAnswer, signedOutAnswer] = await Promise.all([
      probed(ctx.probe.get(consoleRoot)),
      probed(ctx.probe.get(signerSign)),
      probed(ctx.probe.get(consoleRoot, { host: UNKNOWN_HOST })),
      probed(ctx.probe.get(signedOut)),
    ]);
    // A transport error on one route must never hide an unsafe answer on another.
    for (const [url, answer] of [
      [consoleRoot, consoleAnswer],
      [signerSign, signerAnswer],
    ] as const) {
      if (!answer.ok) continue;
      const clientId = signInClientId(answer.value, s.cognitoDomain);
      if (clientId === null) return problem(R1.notSignIn(url, answer.value.status, s.cognitoDomain));
      if (clientId !== s.clientId) return problem(R1.clientMismatch({ seen: clientId, ours: s.clientId, stack }));
    }
    if (unknownAnswer.ok && unknownAnswer.value.status !== 404)
      return problem(R1.unknownHost(unknownAnswer.value.status));
    if (signedOutAnswer.ok && signedOutAnswer.value.status !== 200)
      return problem(R1.signedOut(signedOutAnswer.value.status));
    const failed = (
      [
        [consoleRoot, consoleAnswer],
        [signerSign, signerAnswer],
        [consoleRoot, unknownAnswer],
        [signedOut, signedOutAnswer],
      ] as const
    ).flatMap(([url, a]) => (a.ok ? [] : [{ url, code: a.code }]));
    const permanent = failed.find((f) => !TRANSIENT_PROBE_CODES.has(f.code));
    const failure = permanent ?? failed[0];
    if (!failure) break;
    if (settle && !permanent) {
      const wait = Math.min(delay, deadline - now());
      if (wait > 0) {
        await settle.beforeRetry?.(wait);
        await sleep(wait);
        delay = Math.min(delay * 2, 10_000);
        if (now() < deadline) continue;
      }
    }
    if ((!settle || !permanent) && ctx.probe.reachable && !(await ctx.probe.reachable())) {
      return {
        finding: { status: "waiting", summary: R1.probeUnreadable(failure.code), fix: fixOf(R1.unreadableFix) },
        evidence: [],
      };
    }
    const summary = R1.unreachable(failure.url, failure.code);
    if (settle && !permanent)
      return { finding: { status: "waiting", summary, fix: fixOf(R1.unreachableFix) }, evidence: [] };
    return problem(summary, R1.unreachableFix, undefined);
  }
  return {
    finding: null,
    evidence: [
      { label: R1.signInLabel, value: R1.signInDone(s.cognitoDomain) },
      { label: R1.otherHostsLabel, value: R1.otherHostsDone },
    ],
  };
}
