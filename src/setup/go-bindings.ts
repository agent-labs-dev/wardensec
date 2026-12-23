import { z } from "zod";
import type { AwsCaller } from "../install/aws-call.js";
import { STACK_NAMES } from "../install/contract.js";
import { sha256Hex } from "../model/primitives.js";
import { readRegionalS3PrefixList } from "./a02.js";
import { readSubnetZones, ZONE_ID } from "./resolve.js";
import { describeOneStack } from "./stack-reads.js";

const prefix = z.string().regex(/^pl-[0-9a-f]{8,17}$/);
const window = z.string().regex(/^(9[0-9]{2}|[12][0-9]{3}|3[0-5][0-9]{2}|3600)$/);
const zone = z.string().regex(ZONE_ID);
const Params = z.object({
  S3PrefixListId: prefix,
  InstallerMfaWindow: window,
  ZoneA: zone.optional(),
  ZoneB: zone.optional(),
});
export type GoBindings = z.infer<typeof Params>;

export function bindingRefusal(name: string): Error {
  return new Error(`Setup could not verify the approved ${name}. Run warden setup go again.`);
}

function availableZones(aws: AwsCaller): Promise<string[]> {
  return readSubnetZones(aws, true).catch(() => {
    throw bindingRefusal("ZoneA");
  });
}

export async function verifyGoZones(aws: AwsCaller, approved: GoBindings): Promise<void> {
  const available = await availableZones(aws);
  for (const name of ["ZoneA", "ZoneB"] as const) {
    const id = approved[name];
    if (!id || !available.includes(id)) throw bindingRefusal(name);
  }
}

export function readRecordedBindings(
  evidence: readonly { label: string; value: string }[] | undefined,
  ecs: boolean,
): GoBindings {
  const parameter = (name: keyof GoBindings) => evidence?.find(({ label }) => label === name)?.value;
  const get = (name: keyof GoBindings) => {
    const value = Params.shape[name].safeParse(parameter(name));
    if (!value.success || value.data === undefined) throw bindingRefusal(name);
    return value.data;
  };
  const values = { S3PrefixListId: get("S3PrefixListId"), InstallerMfaWindow: get("InstallerMfaWindow") };
  return ecs ? { ...values, ZoneA: get("ZoneA"), ZoneB: get("ZoneB") } : values;
}

export async function readGoBindings(
  aws: AwsCaller,
  region: string,
  ecs: boolean,
  freshWindow: number,
  approved?: GoBindings,
): Promise<GoBindings> {
  const S3PrefixListId = await readRegionalS3PrefixList(aws, region).catch(() => null);
  if (!S3PrefixListId || (approved && S3PrefixListId !== approved.S3PrefixListId))
    throw bindingRefusal("S3PrefixListId");

  const held = async (name: string, parameter: keyof GoBindings) => {
    try {
      const stack = await describeOneStack(aws, name, true, true);
      if (stack === null) return null;
      if (stack.StackName !== name) throw bindingRefusal(parameter);
      if (stack.StackStatus === "REVIEW_IN_PROGRESS") return null;
      return Object.fromEntries(
        (stack.Parameters ?? []).map(({ ParameterKey, ParameterValue }) => [ParameterKey, ParameterValue]),
      );
    } catch {
      throw bindingRefusal(parameter);
    }
  };
  const base = await held(STACK_NAMES.base, "InstallerMfaWindow");
  const InstallerMfaWindow = base === null ? String(freshWindow) : base.InstallerMfaWindow;
  if (
    !window.safeParse(InstallerMfaWindow).success ||
    InstallerMfaWindow === undefined ||
    (approved && InstallerMfaWindow !== approved.InstallerMfaWindow)
  )
    throw bindingRefusal("InstallerMfaWindow");

  const gate = await held(STACK_NAMES.gate, "S3PrefixListId");
  if (gate && gate.S3PrefixListId !== S3PrefixListId) throw bindingRefusal("S3PrefixListId");

  const facts = { S3PrefixListId, InstallerMfaWindow };
  if (!ecs) return facts;
  const network = await held(STACK_NAMES.runtime, "ZoneA");
  const available = await availableZones(aws);
  const select = (name: "ZoneA" | "ZoneB", index: number) => {
    const live = network?.[name];
    const value = approved?.[name] ?? (network ? live : available[index]);
    if (!value || !available.includes(value) || (network && value !== live)) throw bindingRefusal(name);
    return value;
  };
  const ZoneA = select("ZoneA", 0);
  const ZoneB = select("ZoneB", 1);
  if (ZoneA === ZoneB) throw bindingRefusal("ZoneB");
  if (network !== null && network.S3PrefixListId !== S3PrefixListId) throw bindingRefusal("S3PrefixListId");
  return { ...facts, ZoneA, ZoneB };
}

export function verifyBindingParameters(
  approved: GoBindings,
  stack: string,
  parameters: Readonly<Record<string, string>>,
  recorded?: Readonly<Record<string, unknown>>,
): void {
  const names =
    stack === STACK_NAMES.base
      ? (["InstallerMfaWindow"] as const)
      : stack === STACK_NAMES.gate
        ? (["S3PrefixListId"] as const)
        : stack === STACK_NAMES.runtime
          ? (["ZoneA", "ZoneB", "S3PrefixListId"] as const)
          : [];
  for (const name of names) {
    const value = approved[name];
    if (value === undefined || value !== parameters[name]) throw bindingRefusal(name);
    if (recorded !== undefined) {
      const proof = recorded[name];
      if (!proof || typeof proof !== "object" || !("sha256" in proof) || proof.sha256 !== sha256Hex(value))
        throw bindingRefusal(name);
    }
  }
}
