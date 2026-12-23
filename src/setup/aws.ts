import type { ZodType } from "zod";
import {
  type AwsCallOptions,
  type CredentialSnapshot,
  LAPTOP_TIMEOUT_MS,
  runtimeAwsCaller,
  type SdkLoader,
} from "../install/aws-call.js";
import { SETUP_ACTIONS, type SetupAction, type SetupService } from "./actions.js";

// Setup mode's AWS door. The SDK can sign with the invocation's in-memory credential snapshot.

export interface SetupAws {
  call<S extends SetupService, T>(
    service: S,
    action: SetupAction<S>,
    input: Readonly<Record<string, unknown>>,
    output: ZodType<T>,
    opts?: AwsCallOptions,
  ): Promise<T>;
}

export function isScopedInstaller(arn: string): boolean {
  return /^arn:aws[a-z-]*:sts::[0-9]{12}:assumed-role\/Wardensec-Installer\//.test(arn);
}

export interface SetupAwsOptions {
  readonly region: string;
  readonly loader?: SdkLoader;
  readonly credentials?: CredentialSnapshot | undefined;
  readonly sleep?: (ms: number) => Promise<void>;
  readonly now?: () => number;
}

export function setupAws(opts: SetupAwsOptions): SetupAws {
  return runtimeAwsCaller({
    timeoutMs: LAPTOP_TIMEOUT_MS,
    region: opts.region,
    allow: SETUP_ACTIONS,
    credentials: opts.credentials,
    loader: opts.loader,
    ...(opts.sleep === undefined ? {} : { sleep: opts.sleep }),
    ...(opts.now === undefined ? {} : { now: opts.now }),
  });
}
