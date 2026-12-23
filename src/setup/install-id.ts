import { z } from "zod";
import { isStackAbsent } from "../install/aws.js";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import {
  APPLIER_STACK,
  BASE_DEPLOY_STACK,
  RELEASE_FOUNDATION_STACK,
  RELEASE_STACK,
  STACK_NAMES,
} from "../install/contract.js";
import { INSTALL_ID_PATTERN } from "../model/install-id.js";
import { raiseSetupRefusal } from "./refusal.js";

// An install has one id. A02's bootstrap draws it once, into wardensec-base, and nothing draws one after: every act,
// update and uninstall reads it from the base, and every other Warden stack that carries an InstallId must carry the
// same one or nothing runs. A second id would split the install's names (its buckets, repositories, secrets and grants)
// across two installs.

/** Where the id lives. A02 creates this stack first and draws the id into it. */
export const INSTALL_ID_HOME = STACK_NAMES.base;

/** Every other stack in the install's Region that carries InstallId, in the order an install makes them. */
export const INSTALL_ID_CARRIERS = [
  RELEASE_FOUNDATION_STACK,
  BASE_DEPLOY_STACK,
  RELEASE_STACK,
  APPLIER_STACK,
  STACK_NAMES.gate,
  STACK_NAMES.cluster,
  STACK_NAMES.runtime,
  STACK_NAMES.hub,
  STACK_NAMES.address,
  STACK_NAMES.edge,
  STACK_NAMES.defend,
] as const;

/** One stack as DescribeStacks answers for it, or null when CloudFormation says it does not exist. */
export interface CarrierStack {
  readonly status: string;
  readonly parameters: Readonly<Record<string, string>>;
}

export type InstallIdCode =
  | "INSTALL_ID_UNREAD"
  | "INSTALL_ID_NO_BASE"
  | "INSTALL_ID_NOT_IN_BASE"
  | "INSTALL_ID_PREDATES"
  | "INSTALL_ID_SPLIT";

export type InstallIdRead =
  | {
      readonly ok: true;
      readonly installId: string;
      /** The carriers that exist and carry the base's id. */
      readonly agreeing: readonly string[];
      /** The provenance line. */
      readonly where: string;
    }
  | {
      readonly ok: false;
      readonly code: InstallIdCode;
      readonly why: string;
      /** With INSTALL_ID_NO_BASE: carriers that exist without a base, and the id each holds. */
      readonly orphans?: readonly { readonly stack: string; readonly installId: string }[];
    };

function failed(e: unknown): string {
  if (e instanceof AwsCallError) return `the call was refused (${e.code})`;
  return e instanceof Error && e.name !== "Error" ? `the call was refused (${e.name})` : "the call failed";
}

// A stack whose only change set was never executed holds no resources, and its parameters are a plan's, not the
// install's.
const PLANNED_ONLY = "REVIEW_IN_PROGRESS";

/** The install's id, read from wardensec-base and held to every other Warden stack in this Region. */
export async function readInstallId(
  read: (stack: string) => Promise<CarrierStack | null>,
  foundation = false,
): Promise<InstallIdRead> {
  let basePlanned = false;
  const readOne = async (
    stack: string,
  ): Promise<{ ok: true; value: CarrierStack | null } | { ok: false; why: string }> => {
    try {
      const s = await read(stack);
      if (stack === INSTALL_ID_HOME && s?.status === PLANNED_ONLY) basePlanned = true;
      return { ok: true, value: s === null || s.status === PLANNED_ONLY ? null : s };
    } catch (e) {
      return { ok: false, why: `reading stack ${stack}: ${failed(e)}` };
    }
  };
  const unread = (why: string): InstallIdRead => ({
    ok: false,
    code: raiseSetupRefusal("INSTALL_ID_UNREAD", "PREFLIGHT"),
    why: `${why}, so nothing here can say which id this install has`,
  });

  const carried: { stack: string; installId: string }[] = [];
  const base = await readOne(INSTALL_ID_HOME);
  if (!base.ok) return unread(base.why);
  for (const stack of INSTALL_ID_CARRIERS) {
    if (stack === RELEASE_FOUNDATION_STACK && !foundation) continue;
    const s = await readOne(stack);
    if (!s.ok) return unread(s.why);
    if (s.value === null) continue;
    const id = (s.value.parameters.InstallId ?? "").trim();
    if (!INSTALL_ID_PATTERN.test(id)) {
      return {
        ok: false,
        code: raiseSetupRefusal("INSTALL_ID_PREDATES", "PREFLIGHT"),
        why: `stack ${stack} exists and carries no InstallId, so it was built before one install per environment; remove it before installing this release`,
      };
    }
    carried.push({ stack, installId: id });
  }

  if (base.value === null) {
    const none = basePlanned
      ? `stack ${INSTALL_ID_HOME} holds only a change set that was never executed, so it holds no install id`
      : `there is no stack ${INSTALL_ID_HOME} in this Region`;
    return {
      ok: false,
      code: raiseSetupRefusal("INSTALL_ID_NO_BASE", "PREFLIGHT"),
      why:
        carried.length === 0
          ? `${none}: A02 creates it and draws the install's id into it, and no later step draws one, so run A02 first${basePlanned ? " and approve the base when it asks" : ""}`
          : `${none}, yet ${carried.map((c) => `${c.stack} (install ${c.installId})`).join(", ")} ${carried.length === 1 ? "is" : "are"} here: they belong to an install whose base is gone, and Warden will not draw a second id beside them; remove them (warden uninstall) and run A02`,
      orphans: carried,
    };
  }
  const id = (base.value.parameters.InstallId ?? "").trim();
  if (!INSTALL_ID_PATTERN.test(id)) {
    const beside = carried.map((c) => c.stack).reverse();
    return {
      ok: false,
      code: raiseSetupRefusal("INSTALL_ID_NOT_IN_BASE", "PREFLIGHT"),
      why: `stack ${INSTALL_ID_HOME} carries no InstallId of eight characters [a-z2-7], so it was not made by this release's A02, and Warden will not draw one in its place: delete ${beside.length === 0 ? "it" : `${beside.join(", ")}, newest first, then it`} (aws cloudformation delete-stack --stack-name <name>), then run A02, which creates ${INSTALL_ID_HOME} again and draws the install's id into it`,
    };
  }
  const split = carried.filter((c) => c.installId !== id);
  if (split.length > 0) {
    return {
      ok: false,
      code: raiseSetupRefusal("INSTALL_ID_SPLIT", "PREFLIGHT"),
      why: `stack ${INSTALL_ID_HOME} carries install ${id}, but ${split.map((c) => `${c.stack} carries ${c.installId}`).join(", ")}: one install's stacks must carry one id, so nothing runs until the stack${split.length === 1 ? "" : "s"} carrying another id ${split.length === 1 ? "is" : "are"} removed`,
    };
  }
  const agreeing = carried.map((c) => c.stack);
  return {
    ok: true,
    installId: id,
    agreeing,
    where: `read from stack ${INSTALL_ID_HOME}, where A02 drew it${agreeing.length === 0 ? "" : `; ${agreeing.join(", ")} carry the same`}`,
  };
}

const DescribeOut = z.object({
  Stacks: z
    .array(
      z.object({
        StackStatus: z.string().optional(),
        Parameters: z
          .array(z.object({ ParameterKey: z.string().optional(), ParameterValue: z.string().optional() }))
          .optional(),
      }),
    )
    .optional(),
});

/** DescribeStacks through a caller's own door: a stack's status and parameters, or null when it does not exist. */
export function carrierReader(aws: AwsCaller): (stack: string) => Promise<CarrierStack | null> {
  return async (stack) => {
    let out: z.infer<typeof DescribeOut>;
    try {
      out = await aws.call("cloudformation", "DescribeStacks", { StackName: stack }, DescribeOut);
    } catch (e) {
      if (isStackAbsent(e, stack)) return null;
      throw e;
    }
    const s = out.Stacks?.[0];
    if (s === undefined) return null;
    const parameters: Record<string, string> = {};
    for (const p of s.Parameters ?? [])
      if (p.ParameterKey !== undefined) parameters[p.ParameterKey] = p.ParameterValue ?? "";
    return { status: s.StackStatus ?? "", parameters };
  };
}
