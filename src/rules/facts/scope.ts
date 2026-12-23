import type { BehavioralAggregates } from "../../model/aggregates.js";
import type { EvidenceKind } from "../../model/evidence.js";
import { mergeDaily } from "../../state/aggregates.js";
import type { RuleCtx } from "../types.js";

type FactKind = EvidenceKind | "s3.bucket_location" | "cloudfront" | "route53";

export const factScopes = {
  "iam.user": "account",
  "iam.role": "account",
  "iam.group": "account",
  "iam.policy": "account",
  "iam.access_key": "account",
  "iam.credential_report": "account",
  "iam.oidc_provider": "account",
  "iam.saml_provider": "account",
  "iam.instance_profile": "account",
  "iam.password_policy": "account",
  "orgs.organization": "account",
  "orgs.account": "account",
  "orgs.policy": "account",
  "cloudtrail.trail": "region",
  "cloudtrail.trail_bucket": "region",
  "kms.key": "region",
  "kms.alias": "region",
  "kms.grant": "region",
  "s3.bucket": "account",
  "s3.account_pab": "account",
  "ec2.instance": "region",
  "ec2.security_group": "region",
  "ec2.snapshot": "region",
  "ec2.image": "region",
  "ec2.imds_defaults": "region",
  "ec2.snapshot_block_public_access": "region",
  "ec2.volume": "region",
  "ec2.ebs_defaults": "region",
  "ec2.instance_profile_assoc": "region",
  "ec2.address": "region",
  "ec2.nat_gateway": "region",
  "ec2.vpc_endpoint": "region",
  "ec2.eni": "region",
  "rds.instance": "region",
  "rds.cluster": "region",
  "rds.snapshot": "region",
  "rds.export_task": "region",
  "eks.cluster": "region",
  "eks.nodegroup": "region",
  "eks.access_entry": "region",
  "eks.pod_identity_assoc": "region",
  "eks.addon": "region",
  "guardduty.detector": "region",
  "guardduty.finding": "region",
  "eksaudit.stream": "cluster",
  "eksaudit.principal": "cluster",
  "eksaudit.rbac_use": "cluster",
  "eksaudit.rbac_write": "cluster",
  "eksaudit.awsauth_write": "cluster",
  "eksaudit.sensitive_verb": "cluster",
  "eksaudit.anonymous": "cluster",
  "eksaudit.legacy_token": "cluster",
  "eksaudit.denied": "cluster",
  "eksaudit.delete": "cluster",
  "eksaudit.self_admission": "cluster",
  "eksaudit.node_identity": "cluster",
  "eksaudit.workload_write": "cluster",
  "flow.inbound_port": "region",
  "flow.source": "region",
  "flow.egress_peer": "region",
  "k8s.namespace": "cluster",
  "k8s.node": "cluster",
  "k8s.pod": "cluster",
  "k8s.serviceaccount": "cluster",
  "k8s.configmap": "cluster",
  "k8s.service": "cluster",
  "k8s.workload": "cluster",
  "k8s.rbac_binding": "cluster",
  "k8s.rbac_role": "cluster",
  "k8s.webhook": "cluster",
  "k8s.vap": "cluster",
  "k8s.networkpolicy": "cluster",
  "k8s.ingress": "cluster",
  "k8s.aws_auth": "cluster",
  "k8s.externalsecret": "cluster",
  "k8s.metrics": "cluster",
  "events.rule": "region",
  "logs.metric_filter": "region",
  "cloudwatch.alarm": "region",
  "sm.resource_policy": "region",
  "lambda.function": "region",
  "sqs.queue": "region",
  "sns.topic": "region",
  "ecr.repository": "region",
  "backup.vault": "region",
  "accessanalyzer.inventory": "region",
  "config.region": "region",
  "config.recorder": "region",
  "config.delivery": "region",
  "ai.endpoint": "region",
  "cicd.project": "region",
  "cicd.source_credential": "region",
  "cognito.pool": "region",
  "cloudhsm.cluster": "region",
  "elb.load_balancer": "region",
  "apigw.api": "region",
  "account.contact": "account",
  "identitycenter.instance": "region",
  "identitycenter.permission_set": "region",
  "identitycenter.permission_policies": "region",
  "identitycenter.assignment": "region",
  "rolesanywhere.trust_anchor": "region",
  "rolesanywhere.profile": "region",
  "secretsmanager.secret": "region",
  "ssm.parameter": "region",
  "sw.package": "region",
  "sw.platform": "region",
  "sw.image": "region",
  "insp.status": "region",
  "insp.coverage": "region",
  "insp.filter": "region",
  "insp.finding": "region",
  canary: "region",
  "s3.bucket_location": "region",
  cloudfront: "account",
  route53: "account",
} as const satisfies Record<FactKind, "account" | "region" | "cluster">;

export function factKey(
  kind: FactKind,
  account: string,
  region: string | undefined,
  identity: string,
  cluster?: string,
): string {
  const scope = factScopes[kind];
  if (!scope || (scope !== "account" && !region) || (scope === "cluster" && !cluster))
    throw Error(`Missing scope for ${kind}`);
  return [account, ...(scope === "account" ? [] : [region]), ...(scope === "cluster" ? [cluster] : []), identity].join(
    "|",
  );
}

export const historyScopes = {
  "V-005": {
    baseline: "region",
    maturity: "region",
    crossRegionVolume: {
      baseline: "contributing Regions",
      maturity: "region",
      reason: "The caller's combined signing volume spans only the Regions that contributed calls.",
    },
  },
  "V-006": { baseline: "region", maturity: "region" },
  "V-017a": { baseline: "region", maturity: "region" },
  "V-018": { baseline: "region", maturity: "region" },
  "V-026": { baseline: "region", maturity: "region" },
  "V-043": {
    baseline: "region",
    maturity: "region",
    newRegion: {
      baseline: "region",
      maturity: "account",
      reason: "The principal matures across the account. Prior visits require the destination's own history.",
    },
  },
} as const;

export function regionalHistory(
  ctx: Pick<RuleCtx, "scoped_history">,
  rule: keyof typeof historyScopes,
  account: string,
  region: string,
) {
  return ctx.scoped_history?.[historyKey(rule, account, region)] ?? null;
}

export function historyKey(
  rule: keyof typeof historyScopes,
  account: string,
  region: string,
  use: "maturity" | "baseline" = "baseline",
  newRegion = false,
) {
  const policy = rule === "V-043" && newRegion ? historyScopes[rule].newRegion : historyScopes[rule];
  return policy[use] === "region" ? `${account}|${region}` : account;
}

export function regionNoveltyHistory(
  ctx: Pick<RuleCtx, "scoped_history">,
  account: string,
): BehavioralAggregates | null {
  const daily: BehavioralAggregates["daily"] = {};
  let key: string | undefined;
  for (const [scope, history] of Object.entries(ctx.scoped_history ?? {})) {
    const [source, region] = scope.split("|");
    if (!source || !region || historyKey("V-043", source, region, "maturity", true) !== account) continue;
    key = history.fingerprint_key_id;
    for (const [date, day] of Object.entries(history.daily)) {
      const current = daily[date];
      daily[date] = current ? mergeDaily(current, day) : day;
    }
  }
  return key ? { fingerprint_key_id: key, warm_days: Object.keys(daily).length, daily } : null;
}
