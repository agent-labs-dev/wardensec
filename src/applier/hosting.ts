import { AwsError } from "../awslite/http.js";
import { collectPages } from "../awslite/protocol.js";
import type { CloudFormationClient } from "../awslite/svc/cloudformation.js";
import { STACK_NAMES } from "../install/contract.js";
import { isLegacyEksTemplate } from "../install/deploy-window.js";

type BaseReader = Pick<CloudFormationClient, "describeStacks" | "getTemplate">;

const unread = (operation: string, reason: string) => ({
  hosting: "unread" as const,
  detail: `Could not read Hosting on ${STACK_NAMES.base} through ${operation}. ${reason}`,
});

async function read<T>(send: () => Promise<T>, remaining: () => number): Promise<T> {
  for (let attempt = 0; ; attempt++) {
    try {
      return await send();
    } catch (error) {
      if (
        attempt === 2 ||
        remaining() < 5000 ||
        !(error instanceof AwsError) ||
        (error.kind !== "throttled" && error.kind !== "server")
      )
        throw error;
    }
  }
}

/** Setup pins Gate's Hosting from the installation base, whose parameters the applier can read. */
export async function readInstallationHosting(cfn: BaseReader, remaining: () => number) {
  const stacks = await collectPages((token) => read(() => cfn.describeStacks(STACK_NAMES.base, token), remaining), {
    maxPages: 2,
    maxItems: 2,
  }).catch(() => null);
  const base = stacks?.[0];
  if (!base || stacks.length !== 1)
    return unread("DescribeStacks", "The read did not establish one complete base stack.");
  const parameters = base.parameters.filter(({ key }) => key === "Hosting");
  const hosting = parameters[0]?.value;
  if (parameters.length === 1 && (hosting === "eks" || hosting === "ecs")) return { hosting, base } as const;
  if (parameters.length !== 0) return unread("DescribeStacks", "The Hosting parameter was invalid or repeated.");

  const cluster = base.parameters.filter(({ key }) => key === "InstallerClusterName");
  if (cluster.length !== 1 || !/^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/.test(cluster[0]?.value ?? ""))
    return unread("DescribeStacks", "Neither Hosting nor a legacy installer cluster was established.");
  try {
    const original = await read(() => cfn.getTemplate(base.stackId, { stage: "Original" }), remaining);
    if (isLegacyEksTemplate(original.templateBody)) return { hosting: "eks", base, legacy: true } as const;
  } catch {
    return unread("GetTemplate", "The legacy EKS template could not be read.");
  }
  return unread("GetTemplate", "The template did not prove a legacy EKS installation.");
}
