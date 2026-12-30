// The permitted printed forms, pinned to AWS CLI v2, kubectl v1.35 and Git 2.53.
// https://docs.aws.amazon.com/cli/latest/reference/
// https://kubernetes.io/docs/reference/kubectl/generated/
// https://git-scm.com/docs/git-log/2.53.0
// ! means required, + means a list of one or more values, ? means a switch.
const AWS: Readonly<Record<string, string>> = {
  "account enable-region": "!region-name",
  "account list-regions": "region-opt-status-contains+",
  "acm delete-certificate": "!certificate-arn",
  "acm describe-certificate": "!certificate-arn",
  "acm list-certificates": "",
  "autoscaling describe-auto-scaling-groups": "auto-scaling-group-names+",
  "autoscaling exit-standby": "!auto-scaling-group-name !instance-ids+",
  "cloudformation continue-update-rollback": "!stack-name",
  "cloudformation delete-change-set": "!change-set-name stack-name",
  "cloudformation delete-stack": "!stack-name",
  "cloudformation describe-events": "!change-set-name stack-name",
  "cloudformation describe-stack-events": "!stack-name",
  "cloudformation describe-stack-resources": "!stack-name logical-resource-id",
  "cloudformation describe-stack-set": "!stack-set-name",
  "cloudformation describe-stacks": "stack-name",
  "cloudformation list-stack-instances": "!stack-set-name call-as filters+",
  "cloudformation list-stack-resources": "!stack-name",
  "cloudformation list-stack-sets": "status call-as",
  "cloudformation list-stacks": "stack-status-filter+",
  "cloudformation update-stack": "!stack-name !use-previous-template? capabilities+ parameters+",
  "cloudformation update-termination-protection": "!no-enable-termination-protection? !stack-name",
  "cloudformation wait stack-update-complete": "!stack-name",
  "cloudtrail get-trail": "!name",
  "cloudtrail get-trail-status": "!name",
  "cloudtrail lookup-events": "lookup-attributes+",
  "cloudwatch describe-alarms": "alarm-names+",
  "cloudwatch list-metric-streams": "",
  "cognito-identity get-identity-pool-roles": "!identity-pool-id",
  "cognito-identity list-identity-pools": "!max-results",
  "cognito-idp delete-user-pool": "!user-pool-id",
  "cognito-idp describe-user-pool": "!user-pool-id",
  "cognito-idp update-user-pool": "!cli-input-json",
  "configure export-credentials": "format",
  "configure list-profiles": "",
  "ec2 create-vpc-endpoint":
    "!vpc-id !service-name vpc-endpoint-type subnet-ids+ security-group-ids+ private-dns-enabled?",
  "ec2 delete-security-group": "!group-id",
  "ec2 delete-tags": "!resources+ tags+",
  "ec2 delete-vpc-endpoints": "!vpc-endpoint-ids+",
  "ec2 describe-client-vpn-endpoints": "client-vpn-endpoint-ids+",
  "ec2 describe-fleets": "fleet-ids+",
  "ec2 describe-iam-instance-profile-associations": "association-ids+ filters+",
  "ec2 describe-instances": "instance-ids+ filters+",
  "ec2 describe-launch-templates": "launch-template-ids+",
  "ec2 describe-network-interfaces": "network-interface-ids+ filters+",
  "ec2 describe-route-tables": "route-table-ids+ filters+",
  "ec2 describe-security-groups": "filters+",
  "ec2 describe-vpc-endpoints": "vpc-endpoint-ids+ filters+",
  "ec2 modify-image-attribute": "!image-id launch-permission",
  "ec2 modify-instance-metadata-options": "!instance-id http-endpoint http-tokens",
  "ec2 modify-network-interface-attribute": "!network-interface-id groups+",
  "ec2 modify-vpc-endpoint": "!vpc-endpoint-id private-dns-enabled? no-private-dns-enabled?",
  "ec2 modify-snapshot-attribute": "!snapshot-id !attribute create-volume-permission",
  "ecr describe-images": "registry-id !repository-name",
  "ecs delete-task-definitions": "!task-definitions+",
  "ecs describe-services": "cluster !services+ include+",
  "ecs describe-tasks": "cluster !tasks+",
  "ecs list-task-definitions": "family-prefix status",
  "ecs list-tasks": "cluster desired-status",
  "eks create-access-entry": "!cluster-name !principal-arn type kubernetes-groups+ tags",
  "eks delete-addon": "!cluster-name !addon-name",
  "eks delete-access-entry": "!cluster-name !principal-arn",
  "eks describe-addon": "!cluster-name !addon-name",
  "eks describe-cluster": "!name",
  "eks describe-nodegroup": "!cluster-name !nodegroup-name",
  "eks list-access-entries": "!cluster-name",
  "eks list-nodegroups": "!cluster-name",
  "eks update-addon": "!cluster-name !addon-name resolve-conflicts configuration-values",
  "eks update-cluster-config": "!name access-config logging resources-vpc-config",
  "eks update-cluster-version": "!name !kubernetes-version",
  "elbv2 describe-load-balancer-attributes": "!load-balancer-arn",
  "elbv2 describe-target-health": "!target-group-arn",
  "events describe-rule": "!name event-bus-name",
  "events list-targets-by-rule": "!rule event-bus-name",
  "events list-rules": "name-prefix event-bus-name",
  "iam detach-group-policy": "!group-name !policy-arn",
  "iam detach-role-policy": "!role-name !policy-arn",
  "iam detach-user-policy": "!user-name !policy-arn",
  "iam delete-open-id-connect-provider": "!open-id-connect-provider-arn",
  "iam delete-policy": "!policy-arn",
  "iam delete-role-permissions-boundary": "!role-name",
  "iam delete-user-permissions-boundary": "!user-name",
  "iam generate-credential-report": "",
  "iam get-access-key-last-used": "!access-key-id",
  "iam get-account-authorization-details": "filter+",
  "iam get-credential-report": "",
  "iam get-role": "!role-name",
  "iam get-user": "user-name",
  "iam list-attached-role-policies": "!role-name",
  "iam list-open-id-connect-providers": "",
  "iam list-role-policies": "!role-name",
  "iam list-role-tags": "!role-name",
  "iam list-saml-providers": "",
  "iam list-service-specific-credentials": "user-name service-name",
  "iam list-ssh-public-keys": "user-name",
  "iam put-role-policy": "!role-name !policy-name !policy-document",
  "iam put-role-permissions-boundary": "!role-name !permissions-boundary",
  "iam put-user-permissions-boundary": "!user-name !permissions-boundary",
  "iam simulate-principal-policy": "!policy-source-arn !action-names+ resource-arns+",
  "iam untag-role": "!role-name !tag-keys+",
  "iam untag-user": "!user-name !tag-keys+",
  "iam update-access-key": "user-name !access-key-id !status",
  "kms delete-alias": "!alias-name",
  "kms describe-key": "!key-id",
  "kms schedule-key-deletion": "!key-id pending-window-in-days",
  "lambda get-account-settings": "",
  "lambda get-alias": "!function-name !name",
  "lambda get-function-configuration": "!function-name",
  login: "",
  "logs delete-log-group": "!log-group-name",
  "logs describe-metric-filters": "log-group-name filter-name-prefix",
  "logs get-log-events": "!log-group-name !log-stream-name start-from-head?",
  "logs put-log-group-deletion-protection": "!log-group-identifier !no-deletion-protection-enabled?",
  "oam list-links": "",
  "organizations describe-organization": "",
  "organizations describe-resource-policy": "",
  "organizations enable-policy-type": "!root-id !policy-type",
  "organizations list-parents": "!child-id",
  "resource-explorer-2 search": "!query-string view-arn max-results next-token",
  "resourcegroupstaggingapi get-resources": "tag-filters+",
  "route53 delete-hosted-zone": "!id",
  "route53 get-change": "!id",
  "route53 list-resource-record-sets": "!hosted-zone-id",
  "route53 get-hosted-zone": "!id",
  "s3 rb": "force?",
  "s3api delete-bucket": "!bucket expected-bucket-owner",
  "s3api delete-object": "!bucket key version-id expected-bucket-owner cli-input-json bypass-governance-retention?",
  "s3api get-bucket-tagging": "!bucket expected-bucket-owner",
  "s3api get-object-attributes": "!bucket !key !object-attributes+ version-id",
  "s3api list-object-versions": "!bucket prefix expected-bucket-owner",
  "s3api put-public-access-block": "!bucket !public-access-block-configuration",
  "scheduler get-schedule": "group-name !name",
  "secretsmanager delete-secret": "!secret-id force-delete-without-recovery?",
  "secretsmanager put-secret-value": "!secret-id !secret-string !client-request-token",
  "secretsmanager restore-secret": "!secret-id",
  "service-quotas get-service-quota": "!service-code !quota-code",
  "sns list-subscriptions-by-topic": "!topic-arn",
  "sqs get-queue-attributes": "!queue-url attribute-names+",
  "sqs get-queue-url": "!queue-name queue-owner-aws-account-id",
  "sso login": "",
  "sso logout": "",
  "sts get-caller-identity": "",
};

const AWS_GLOBAL = "region profile query output";
const KUBE_GLOBAL = "n namespace";
const KUBE: Readonly<Record<string, readonly [string, number, number]>> = {
  get: ["A? o output l selector sort-by raw", 0, 2],
  describe: ["A?", 1, 2],
  logs: ["previous? p? c container", 1, 2],
  create: ["from image", 2, 2],
  label: ["overwrite?", 3, 3],
  delete: ["A? raw f filename l selector field-selector", 0, 2],
};

function options(args: readonly string[], definition: string): { plain: string[]; values: Map<string, string> } {
  const allowed = new Map(
    definition
      .split(" ")
      .filter(Boolean)
      .map((word) => [word.replace(/[!?+]/g, ""), word]),
  );
  const values = new Map<string, string>();
  const plain = [];
  for (let i = 0; i < args.length; i++) {
    const raw = args[i] ?? "";
    if (!/^--?[^-]/.test(raw)) {
      plain.push(raw);
      continue;
    }
    const equal = raw.indexOf("=");
    const name = (equal < 0 ? raw : raw.slice(0, equal)).replace(/^--?/, "");
    const spec = allowed.get(name);
    if (spec === undefined || raw.startsWith("--") !== name.length > 1) {
      throw new Error(`unsupported option ${raw}`);
    }
    if (values.has(name)) throw new Error(`duplicate option ${raw}`);
    values.set(name, "");
    if (spec.endsWith("?")) {
      if (equal >= 0) throw new Error(`${raw} takes no value`);
      continue;
    }
    const next = args[i + 1];
    if (equal < 0) {
      if (!next || /^--?[^-]/.test(next)) throw new Error(`${raw} needs a value`);
      i++;
    } else if (equal === raw.length - 1) throw new Error(`${raw} needs a value`);
    values.set(name, equal < 0 ? (next ?? "") : raw.slice(equal + 1));
    if (spec.endsWith("+")) {
      while (i + 1 < args.length && !args[i + 1]?.startsWith("-")) i++;
    }
  }
  for (const [name, spec] of allowed) {
    if (spec.startsWith("!") && !values.has(name)) throw new Error(`missing --${name}`);
  }
  return { plain, values };
}

// Lines can place the global flags before the subcommand. Move just the prefix so the same arity check applies.
function leadingOptions(args: readonly string[], flags: string): readonly [readonly string[], readonly string[]] {
  for (let i = 0; i < args.length; i++) {
    const raw = args[i] ?? "";
    if (!raw.startsWith("-")) return [args.slice(0, i), args.slice(i)];
    const key = raw.replace(/^--?/, "").split("=")[0];
    if (!raw.includes("=") && flags.split(" ").includes(key ?? "")) i++;
  }
  return [args, []];
}

export function externalError(tool: string, argv: readonly string[]): string | undefined {
  try {
    if (tool === "aws") {
      const [leading, [service, ...serviceArgs]] = leadingOptions(argv, AWS_GLOBAL);
      const [beforeVerb, [verb, ...args]] = leadingOptions(serviceArgs, AWS_GLOBAL);
      const waiter = service === "cloudformation" && verb === "wait";
      // `aws login` is a command of its own, with no operation after it.
      const key = [service, verb, ...(waiter ? args.splice(0, 1) : [])].filter(Boolean).join(" ");
      const rule = AWS[key];
      if (rule === undefined) return "AWS operation has no pinned syntax rule";
      const { plain, values } = options([...leading, ...beforeVerb, ...args], `${AWS_GLOBAL} ${rule}`);
      if (key === "s3 rb") {
        if (plain.length !== 1 || !/^s3:\/\/[^/]+$/.test(plain[0] ?? "")) return "s3 rb needs a bucket URL";
      } else if (plain.length) return "unexpected AWS argument";
      if (key === "s3api delete-object" && !values.has("key")) {
        const input = JSON.parse(values.get("cli-input-json") ?? "{}") as { Key?: unknown } | null;
        if (typeof input?.Key !== "string" || !input.Key) {
          return "delete-object needs --key or --cli-input-json carrying Key";
        }
      }
    } else if (tool === "kubectl") {
      const [leading, [verb, ...args]] = leadingOptions(argv, KUBE_GLOBAL);
      const rule = KUBE[verb ?? ""];
      if (rule === undefined) return "no pinned kubectl operation";
      const { plain, values } = options([...leading, ...args], `${KUBE_GLOBAL} ${rule[0]}`);
      if (plain.length < rule[1] || plain.length > rule[2]) return "wrong number of kubectl arguments";
      if (verb === "get" && values.has("raw") === plain.length > 0) return "get takes either --raw or a resource";
      if (verb === "create") {
        if (plain[0] !== "job") return "only the printed create job form is pinned";
        if (values.has("from") === values.has("image")) return "create job needs exactly one of --from or --image";
        const from = values.get("from");
        if (
          from !== undefined &&
          !/^(?:cronjob|cronjobs|cj)(?:\.batch)?\/[a-z0-9](?:[-.a-z0-9]*[a-z0-9])?$/.test(from)
        ) {
          return "create job --from needs a CronJob resource";
        }
      }
      if (verb === "delete") {
        const raw = values.has("raw");
        const files = [values.get("f"), values.get("filename")].filter((value) => value !== undefined);
        const fileOrRaw = raw || files.length > 0;
        const selector = ["l", "selector", "field-selector"].some((flag) => values.has(flag));
        // For a raw endpoint the only pinned body source is stdin, as used for UID-preconditioned deletion.
        if (files.length > 1 || (raw && files.length === 1 && files[0] !== "-") || (fileOrRaw && selector)) {
          return "delete takes only one command form";
        }
        if (fileOrRaw) {
          if (plain.length !== 0) return "delete with --raw or a filename takes no resource arguments";
        } else if (plain.length === 0 || (plain.length === 1 && !/^[^/]+\/[^/]+$/.test(plain[0] ?? "") && !selector)) {
          return "delete needs a resource name or selector";
        }
      }
    } else if (tool === "git") {
      if (argv.join(" ") !== "log -1 --format=%H") return "git invocation has no pinned syntax rule";
    } else return "unknown executable";
    return undefined;
  } catch (error) {
    return String(error);
  }
}
