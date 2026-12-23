import type { Transport } from "../awslite/http.js";
import type { AwsCaller, SdkLoader } from "../install/aws-call.js";
import { isScopedInstaller } from "./aws.js";
import { readAnalyzerPrincipals } from "./cost.js";
import { credentialsFor, type SetupSession } from "./credentials.js";
import { readEarlierRetained } from "./earlier-retained.js";
import type { WholePlan } from "./go-plan.js";
import { plansUnusedAccessAnalyzer } from "./go-summary.js";

export async function readGoPlanFacts(
  ground: { aws: AwsCaller; account: string; arn: string; session: SetupSession },
  deps: { loader?: SdkLoader | undefined; awsTransport?: Transport | undefined },
  plan: WholePlan & { install_id?: string },
  approved: string | undefined,
  now: () => number,
) {
  if (approved !== undefined) return {};
  const { aws, account, arn, session } = ground;
  const credentials = credentialsFor(session);
  const [analyzerPrincipals, earlierRetained] = await Promise.all([
    plansUnusedAccessAnalyzer(plan) ? readAnalyzerPrincipals(aws) : undefined,
    credentials === undefined ||
    isScopedInstaller(arn) ||
    (deps.loader !== undefined && deps.awsTransport === undefined)
      ? undefined
      : readEarlierRetained({
          account,
          region: session.region,
          partition: arn.split(":")[1] ?? "aws",
          credentials,
          ...(plan.install_id === undefined ? {} : { currentInstallId: plan.install_id }),
          ...(deps.loader === undefined ? {} : { loader: deps.loader }),
          ...(deps.awsTransport === undefined ? {} : { transport: deps.awsTransport }),
          now,
        }),
  ]);
  return { analyzerPrincipals, earlierRetained };
}
