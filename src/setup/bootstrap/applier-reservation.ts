import { z } from "zod";
import { AwsCallError, type CredentialSnapshot, runtimeAwsCaller, type SdkLoader } from "../../install/aws-call.js";
import { APPLIER_STACK } from "../../install/contract.js";
import { FUSE_CLOCK_FUNCTION } from "../../install/deploy-window-fuse.js";

const FunctionConcurrency = z.object({ ReservedConcurrentExecutions: z.number().int().nonnegative().optional() });
export const APPLIER_CONCURRENCY_READ = [["lambda", "GetFunctionConcurrency"]] as const;

export type ApplierConcurrencyRead =
  | { readonly applier: number | null; readonly fuse: number | null | "absent" }
  | "denied"
  | "unread";

/** Read the approved install's applier and fuse-clock concurrency during administrator planning for the resume. */
export async function readApplierConcurrency(at: {
  account: string;
  partition: string;
  region: string;
  credentials: CredentialSnapshot | undefined;
  loader: SdkLoader | undefined;
}): Promise<ApplierConcurrencyRead> {
  const aws = runtimeAwsCaller({ ...at, allow: APPLIER_CONCURRENCY_READ });
  const readOne = async (
    name: string,
    allowAbsent: boolean,
  ): Promise<number | null | "absent" | "denied" | "unread"> => {
    try {
      const read = await aws.call(
        "lambda",
        "GetFunctionConcurrency",
        { FunctionName: `arn:${at.partition}:lambda:${at.region}:${at.account}:function:${name}` },
        FunctionConcurrency,
        { singleAttempt: true },
      );
      return read.ReservedConcurrentExecutions ?? null;
    } catch (error) {
      if (error instanceof AwsCallError && (error.code === "AccessDeniedException" || error.code === "AccessDenied"))
        return "denied";
      if (allowAbsent && error instanceof AwsCallError && error.code === "ResourceNotFoundException") return "absent";
      return "unread";
    }
  };
  const [applier, fuse] = await Promise.all([readOne(APPLIER_STACK, false), readOne(FUSE_CLOCK_FUNCTION, true)]);
  if (applier === "denied" || fuse === "denied") return "denied";
  if (applier === "unread" || applier === "absent" || fuse === "unread") return "unread";
  return { applier, fuse };
}
