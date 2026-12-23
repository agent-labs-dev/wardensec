import { type Ecosystem, isEcosystem } from "../../../vulns/purl.js";
import { versionsFor } from "../../../vulns/versions/index.js";

// The vulnerability fixes a HARDEN `posture.fix` row may name.

export const VULN_FIX_TEMPLATE_IDS = [
  "vuln_upgrade_image",
  "vuln_upgrade_helm",
  "vuln_upgrade_package",
  "vuln_patch_ssm",
  "vuln_managed_upgrade",
  "vuln_runtime_update",
  "vuln_waf_managed_rules",
  "vuln_revoke_ingress",
] as const;
export type VulnFixTemplateId = (typeof VULN_FIX_TEMPLATE_IDS)[number];

export function isVulnFixTemplate(id: string): id is VulnFixTemplateId {
  return (VULN_FIX_TEMPLATE_IDS as readonly string[]).includes(id);
}

/** The rules a vulnerability template fixes and the remediation templates their findings carry. */
export const VULN_FIX_RULES: readonly string[] = ["V-046", "V-047", "V-048"];
export const VULN_FIX_REMEDIATION: readonly string[] = ["R-24", "R-25", "R-26"];

export const VULN_FIX_SUBJECTS_MAX = 50;
export const VULN_PATCH_DOCUMENT = "AWS-RunPatchBaseline";

export const WAF_GROUPS = [
  "AWSManagedRulesKnownBadInputsRuleSet",
  "AWSManagedRulesPHPRuleSet",
  "AWSManagedRulesCommonRuleSet",
  "AWSManagedRulesLinuxRuleSet",
  "AWSManagedRulesSQLiRuleSet",
] as const;
export type WafGroup = (typeof WAF_GROUPS)[number];

export const MANAGED_SERVICES = ["rds", "elasticache", "opensearch", "eks", "msk", "mq"] as const;
export type ManagedService = (typeof MANAGED_SERVICES)[number];

/** A version of an ecosystem, in the comparator's printing. */
export interface VersionRef {
  readonly ecosystem: Ecosystem;
  readonly version: string;
}

export type VulnFixSpec =
  | {
      readonly template: "vuln_upgrade_image";
      readonly image: string;
      readonly to: { tag: string } | { digest: string };
    }
  | {
      readonly template: "vuln_upgrade_helm";
      readonly release: string;
      readonly value_path: string;
      readonly to: VersionRef;
    }
  | {
      readonly template: "vuln_upgrade_package";
      readonly ecosystem: Ecosystem;
      readonly name: string;
      readonly to: VersionRef;
    }
  | { readonly template: "vuln_patch_ssm"; readonly instance_ids: readonly string[] }
  | {
      readonly template: "vuln_managed_upgrade";
      readonly service: ManagedService;
      readonly resource: string;
      readonly to_version: string;
      // The monthly extended-support charge the upgrade ends, in US dollars, when code can price it.
      readonly extended_support_usd_month?: number;
    }
  | { readonly template: "vuln_runtime_update"; readonly function_name: string; readonly to_runtime: string }
  | { readonly template: "vuln_waf_managed_rules"; readonly load_balancer_arn: string; readonly group: WafGroup }
  | {
      readonly template: "vuln_revoke_ingress";
      readonly group_id: string;
      readonly protocol: "tcp" | "udp";
      readonly port: number;
      readonly cidr: "0.0.0.0/0" | "::/0";
    };

export interface RenderedVulnFix {
  readonly title: string;
  readonly steps: readonly string[];
  readonly undo: string;
  // The typed fields a patch proposal carries, so a reader (and a test) sees Operation and RebootOption as data.
  readonly typed?: {
    readonly document: typeof VULN_PATCH_DOCUMENT;
    readonly parameters: { readonly Operation: "Install"; readonly RebootOption: "NoReboot" };
    readonly instance_ids: readonly string[];
  };
}

const IMAGE_RE = /^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*){0,5}$/;
const TAG_RE = /^[A-Za-z0-9_][A-Za-z0-9_.-]{0,127}$/;
const DIGEST_RE = /^sha256:[0-9a-f]{64}$/;
const DNS_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const HELM_PATH_RE = /^[A-Za-z0-9_-]{1,63}(?:\.[A-Za-z0-9_-]{1,63}){0,7}$/;
const INSTANCE_RE = /^i-[0-9a-f]{8,17}$/;
const SG_RE = /^sg-[0-9a-f]{8,17}$/;
const LB_ARN_RE =
  /^arn:aws[a-z-]*:elasticloadbalancing:[a-z0-9-]+:\d{12}:loadbalancer\/(?:app|net)\/([A-Za-z0-9-]{1,32})\/[0-9a-f]{16}$/;
const RESOURCE_RE = /^[A-Za-z][A-Za-z0-9-]{0,62}$/;
const FUNCTION_RE = /^[A-Za-z0-9_-]{1,64}$/;
const RUNTIME_RE = /^[a-z]{2,12}[0-9]{1,2}(?:\.[0-9]{1,2})?(?:\.x)?$/;
const ENGINE_VERSION_RE = /^[0-9]{1,3}(?:\.[0-9]{1,3}){0,3}$/;

// A package name's grammar, by ecosystem. Names are compared in their normalised form, so these are the folded forms.
const PACKAGE_NAME: Readonly<Partial<Record<Ecosystem, RegExp>>> = {
  npm: /^(?:@[a-z0-9~-][a-z0-9._~-]{0,213}\/)?[a-z0-9~-][a-z0-9._~-]{0,213}$/,
  pypi: /^[a-z0-9](?:[a-z0-9._-]{0,212}[a-z0-9])?$/,
  maven: /^[A-Za-z0-9_.-]{1,128}:[A-Za-z0-9_.-]{1,128}$/,
  golang: /^[A-Za-z0-9][A-Za-z0-9._~-]*(?:\/[A-Za-z0-9._~-]+){0,10}$/,
  cargo: /^[a-z0-9_-]{1,64}$/,
  gem: /^[A-Za-z0-9_.-]{1,128}$/,
  composer: /^[a-z0-9_.-]{1,64}\/[a-z0-9_.-]{1,64}$/,
  nuget: /^[A-Za-z0-9_.-]{1,128}$/,
  deb: /^[a-z0-9][a-z0-9+.-]{1,127}$/,
  rpm: /^[A-Za-z0-9_.+-]{1,127}$/,
  apk: /^[a-z0-9][a-z0-9._+-]{0,127}$/,
};

/** Whether a name passes the ecosystem's grammar (an ecosystem without one, Windows programs, has no template). */
export function packageNameOk(ecosystem: Ecosystem, name: string): boolean {
  const re = PACKAGE_NAME[ecosystem];
  return re !== undefined && !name.includes("..") && re.test(name);
}

/** The version as the comparator prints it, or null when it is not already exactly that. */
export function printedVersion(ref: VersionRef): string | null {
  if (!isEcosystem(ref.ecosystem)) return null;
  const printed = versionsFor(ref.ecosystem).canonical(ref.version);
  return printed !== null && printed === ref.version && /^[A-Za-z0-9._+~:-]{1,128}$/.test(printed) ? printed : null;
}

function plural(n: number, one: string): string {
  return `${n} ${one}${n === 1 ? "" : "s"}`;
}

function usd(n: number): string | null {
  return Number.isFinite(n) && n >= 0 && n < 1_000_000 ? `$${n.toFixed(2)}` : null;
}

/** The fix's words for a typed spec, or null when any field does not have its shape. Pure. */
export function renderVulnFix(spec: VulnFixSpec): RenderedVulnFix | null {
  switch (spec.template) {
    case "vuln_upgrade_image": {
      if (!IMAGE_RE.test(spec.image)) return null;
      const to = spec.to;
      let ref: string;
      if ("digest" in to) {
        if (!DIGEST_RE.test(to.digest)) return null;
        ref = `${spec.image}@${to.digest}`;
      } else {
        if (!TAG_RE.test(to.tag)) return null;
        ref = `${spec.image}:${to.tag}`;
      }
      return {
        title: `Move ${spec.image} to the fixed image`,
        steps: [
          `Set the workload's image to ${ref} in your manifests or GitOps repository`,
          "Roll the workload and confirm it is healthy",
        ],
        undo: "set the image back to the digest it ran before and roll again",
      };
    }
    case "vuln_upgrade_helm": {
      const v = printedVersion(spec.to);
      if (v === null || !DNS_RE.test(spec.release) || !HELM_PATH_RE.test(spec.value_path)) return null;
      return {
        title: `Raise ${spec.value_path} to ${v} for release ${spec.release}`,
        steps: [
          `Set the Helm value ${spec.value_path} to ${v} for release ${spec.release} in your values file or GitOps repository`,
          "Let your pipeline roll the release",
        ],
        undo: "set the value back to the version it held before and roll again",
      };
    }
    case "vuln_upgrade_package": {
      const v = printedVersion(spec.to);
      if (v === null || spec.to.ecosystem !== spec.ecosystem || !packageNameOk(spec.ecosystem, spec.name)) return null;
      return {
        title: `Upgrade ${spec.name} to ${v}`,
        steps: [`Raise ${spec.name} to ${v} in the project's dependency file, then rebuild and redeploy`],
        undo: "restore the previous version in the dependency file and redeploy",
      };
    }
    case "vuln_patch_ssm": {
      const ids = [...new Set(spec.instance_ids)].sort();
      if (ids.length === 0 || ids.length > VULN_FIX_SUBJECTS_MAX || !ids.every((i) => INSTANCE_RE.test(i))) return null;
      return {
        title: `Patch ${plural(ids.length, "instance")} with ${VULN_PATCH_DOCUMENT}`,
        steps: [
          `Run the SSM document ${VULN_PATCH_DOCUMENT} with Operation=Install and RebootOption=NoReboot on ${ids.join(", ")}`,
          "Restart the instances in your own maintenance window, because the patch run never reboots them",
        ],
        undo: "patches installed by the baseline are rolled back from the operating system's package history, or by replacing the instance from its previous image",
        typed: {
          document: VULN_PATCH_DOCUMENT,
          parameters: { Operation: "Install", RebootOption: "NoReboot" },
          instance_ids: ids,
        },
      };
    }
    case "vuln_managed_upgrade": {
      if (
        !MANAGED_SERVICES.includes(spec.service) ||
        !RESOURCE_RE.test(spec.resource) ||
        !ENGINE_VERSION_RE.test(spec.to_version)
      )
        return null;
      const steps = [`Upgrade ${spec.service} ${spec.resource} to version ${spec.to_version} in a change window`];
      if (spec.extended_support_usd_month !== undefined) {
        const cost = usd(spec.extended_support_usd_month);
        if (cost === null) return null;
        steps.push(`This ends about ${cost} a month of extended-support charges`);
      }
      return {
        title: `Upgrade ${spec.service} ${spec.resource} to ${spec.to_version}`,
        steps,
        undo: "restore from the snapshot taken before the upgrade, because a major version upgrade cannot be reversed in place",
      };
    }
    case "vuln_runtime_update": {
      if (!FUNCTION_RE.test(spec.function_name) || !RUNTIME_RE.test(spec.to_runtime)) return null;
      return {
        title: `Move ${spec.function_name} to ${spec.to_runtime}`,
        steps: [
          `Change the runtime of function ${spec.function_name} to ${spec.to_runtime} through your infrastructure code, then test it`,
        ],
        undo: "set the runtime back to the previous identifier",
      };
    }
    case "vuln_waf_managed_rules": {
      const name = LB_ARN_RE.exec(spec.load_balancer_arn)?.[1];
      if (name === undefined || !WAF_GROUPS.includes(spec.group)) return null;
      return {
        title: `Add ${spec.group} in front of ${name}`,
        steps: [
          `Add the AWS managed rule group ${spec.group} to the web ACL on load balancer ${name}, in count mode first`,
          "Switch the group to block once a day of counts shows no legitimate request would be stopped",
        ],
        undo: "remove the rule group from the web ACL",
      };
    }
    case "vuln_revoke_ingress": {
      if (!SG_RE.test(spec.group_id) || !Number.isInteger(spec.port) || spec.port < 1 || spec.port > 65535) return null;
      if (spec.protocol !== "tcp" && spec.protocol !== "udp") return null;
      if (spec.cidr !== "0.0.0.0/0" && spec.cidr !== "::/0") return null;
      return {
        title: `Close ${spec.protocol} ${spec.port} to the internet on ${spec.group_id}`,
        steps: [
          `Remove the ${spec.cidr} ingress rule for ${spec.protocol} port ${spec.port} from security group ${spec.group_id}`,
        ],
        undo: `add the same rule back to ${spec.group_id}`,
      };
    }
    default:
      return null;
  }
}
