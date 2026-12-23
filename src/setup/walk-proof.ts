import { z } from "zod";
import { LANES } from "../authority/kernel/policykeys/model-target.js";
import { memoizedAws } from "../install/aws.js";
import type { ReadOnlyAws } from "../install/checks/types.js";
import {
  requireWalkProof,
  WALK_OBJECT_PROOFS,
  WALK_STACK_PROOFS,
  type WalkProofClass,
  type WalkProofs,
  type WalkStackOperation,
  type WalkWrite,
  walkValueProof,
} from "../install/setup-walk-proof.js";
import { modelLaneParam, modelLaneRoleName, SIGNED_MODEL_FIELDS } from "../model/scanner-route.js";
import type { PlanAct } from "./go.js";
import type { RuntimeSource } from "./runtime-proof.js";

type Values = Readonly<Record<string, string>>;
type ProvedValues = Partial<Record<WalkProofClass, Values>>;
export interface BootstrapWalk {
  readonly approval?: string;
  readonly approvalSha?: string;
  readonly installId: string;
  readonly account: string;
  readonly region: string;
  readonly committed: Values;
}

export function stackOperation(id: string): WalkStackOperation | null {
  return Object.hasOwn(WALK_STACK_PROOFS, id) ? (id as WalkStackOperation) : null;
}

/**
 * The expected value of every registry parameter. A value the approved plan commits is the expected value whatever
 * the parameter's class, and a verified source that differs from it refuses: no class is satisfied by the request.
 */
export function walkProofs(write: WalkWrite, proven: ProvedValues, planned: Values = {}): WalkProofs {
  const registry = write.kind === "stack" ? WALK_STACK_PROOFS[write.operation] : WALK_OBJECT_PROOFS[write.operation];
  return Object.fromEntries(
    Object.entries(registry).map(([name, proofClass]) => {
      const kind = proofClass as WalkProofClass;
      const verified = proven[kind]?.[name];
      const approved = Object.hasOwn(planned, name) ? planned[name] : undefined;
      if (approved !== undefined && verified !== undefined && verified !== approved)
        throw new Error(`${write.operation}: the verified ${name} differs from the approved plan.`);
      const expected = approved ?? verified;
      return [name, expected === undefined ? undefined : walkValueProof(kind, expected)];
    }),
  );
}

const WireParameters = z.array(z.object({ ParameterKey: z.string(), ParameterValue: z.string() }).strict());

export type WalkStackProof = (request: Readonly<Record<string, unknown>>) => void;

export function checkWalkStack(
  operation: WalkStackOperation,
  effective: Values,
  proven: ProvedValues,
  defaults: Values = {},
  planned: Values = {},
): WalkStackProof {
  const write = { kind: "stack", operation } as const;
  // The verified hub template's neutral values are the only lane parameters an initial walk can submit.
  const bootstrap =
    operation !== "A06"
      ? {}
      : Object.fromEntries(
          LANES.flatMap((lane) =>
            SIGNED_MODEL_FIELDS.flatMap((field) => {
              const name = modelLaneParam(lane, field);
              const neutral = field === "Role" ? modelLaneRoleName(lane, "0".repeat(64)) : "";
              return defaults[name] === neutral ? [[name, neutral]] : [];
            }),
          ),
        );
  const legacyDeployment = Object.fromEntries(
    ["DeployJournalVersion", "DeployRoleSuffix"].filter((name) => defaults[name] === "").map((name) => [name, ""]),
  );
  const proofs = walkProofs(
    write,
    { ...proven, source: { ...bootstrap, ...legacyDeployment, ...proven.source } },
    planned,
  );
  requireWalkProof(write, effective, proofs);
  return (request) => {
    const settings = { ...defaults };
    const names = new Set<string>();
    for (const { ParameterKey, ParameterValue } of WireParameters.parse(request.Parameters)) {
      if (names.has(ParameterKey)) throw new Error(`Setup could not verify the approved ${ParameterKey}.`);
      names.add(ParameterKey);
      settings[ParameterKey] = ParameterValue;
    }
    requireWalkProof(write, settings, proofs);
  };
}

export function commitWalkStack(
  step: PlanAct,
  operation: WalkStackOperation,
  names: readonly string[],
  fallback: Values,
): PlanAct {
  const registry: Readonly<Record<string, WalkProofClass>> = WALK_STACK_PROOFS[operation];
  for (const name of names) {
    if (!Object.hasOwn(registry, name))
      throw new Error(
        `${name} is outside the approved ${operation === "A05e" || operation === "A11e" ? "runtime settings" : "setup settings"}`,
      );
  }
  const committed = { ...step.committed };
  for (const name of names) {
    if (registry[name] !== "committed") continue;
    const value = committed[name] ?? fallback[name];
    if (value === undefined) throw new Error(`Setup could not read ${name} for approval`);
    committed[name] = value;
  }
  return { ...step, committed, derived: step.derived.filter(({ name }) => !Object.hasOwn(committed, name)) };
}

const Read = z
  .object({
    NextToken: z.string().optional(),
    Stacks: z
      .array(
        z
          .object({
            StackId: z.string(),
            Parameters: z.array(z.object({ ParameterKey: z.string(), ParameterValue: z.string() })).optional(),
            Outputs: z.array(z.object({ OutputKey: z.string(), OutputValue: z.string() })).optional(),
          })
          .passthrough(),
      )
      .length(1),
  })
  .passthrough();

function same(pairs: readonly (readonly [string, string])[], expected: Values): boolean {
  return (
    pairs.length === Object.keys(expected).length &&
    new Set(pairs.map(([key]) => key)).size === pairs.length &&
    pairs.every(([key, value]) => expected[key] === value)
  );
}

/** Run the existing resolver against the same exact stack values whose receipts were verified. */
export function approvedStackReads(aws: ReadOnlyAws, sources: ReadonlyMap<string, RuntimeSource>): ReadOnlyAws {
  return memoizedAws(aws, (service, action, request, raw) => {
    const name = request.StackName;
    if (service !== "cloudformation" || action !== "DescribeStacks" || typeof name !== "string") return;
    const source = sources.get(name);
    if (!source) return;
    const response = Read.parse(raw);
    const stack = response.Stacks[0];
    if (
      response.NextToken !== undefined ||
      !stack ||
      stack.StackId !== source.id ||
      !same(
        (stack.Parameters ?? []).map(({ ParameterKey, ParameterValue }) => [ParameterKey, ParameterValue]),
        source.parameters,
      ) ||
      !same(
        (stack.Outputs ?? []).map(({ OutputKey, OutputValue }) => [OutputKey, OutputValue]),
        source.outputs,
      )
    )
      throw new Error(`${name}: the approved source stack changed`);
  });
}
