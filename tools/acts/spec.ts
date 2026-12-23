import type { ParameterSource } from "../../src/setup/sources.js";
import type { PlanTemplateName } from "../plan.js";

// The shape every act is written in.

export type ActKind = "stack" | "handoff" | "local";
export type StackNameKey = "address" | "cluster" | "defend" | "edge" | "hub" | "hubGlobal" | "runtime";
// Where the act's region comes from at bind time.
export type RegionSource = "session" | "global";

// Where one parameter's value comes from. tools/acts writes acts.json and src/setup/catalogue.ts parses it, so a source
// one knows and the other does not is a catalogue the image refuses at load.
export type { ParameterSource } from "../../src/setup/sources.js";

export interface ActParameterSpec {
  name: string;
  from: ParameterSource;
}

export interface ActStackSpec {
  nameKey: StackNameKey;
  template: PlanTemplateName;
  region: RegionSource;
  parameters: readonly ActParameterSpec[];
  // Parameters the operator types at the command line for this one act, with --parameter Name=Value.
  typed?: readonly string[];
  // Values the act itself decides, because they are what the act IS.
  fixed?: Readonly<Record<string, string>>;
  // Every parameter of this act's template that carries a Default and that the act deliberately does not supply, each
  // with the sentence saying why the template's default is the right value HERE.
  defaulted?: Readonly<Record<string, string>>;
  // Rendered by the install service on every plan, each with its sentence, never sent; and the act pricing the rest.
  rendered?: Readonly<Record<string, string>>;
  pricedBy?: string;
  noDryRun?: true;
  // Resources this act replaces on purpose, each with the sentence the card prints as irreversible. The change-set gate
  // refuses any replacement the card did not predict, so an act whose whole point is one (A18 moves the authority
  // bucket to a new generation) names it here, and only that act may make it.
  replaces?: Readonly<Record<string, string>>;
}

// A local act setup performs that creates stacks of its own (A02): its card's header is built from those templates, as
// a stack act's is from its one, never "nothing".
export interface PerformsSpec {
  // Each stack the act creates, its released template's file name, and whose credentials CloudFormation acts with.
  stacks: readonly { stack: string; as: string; quote?: Readonly<Record<string, string>> }[];
  irreversible: readonly string[];
  onFailure: readonly string[];
  willNot: readonly string[];
  actions: readonly (readonly [string, string])[];
}

export interface ActSpec {
  id: string;
  title: string;
  kind: ActKind;
  stack?: ActStackSpec;
  needs: readonly string[];
  // Why each ordering edge exists.
  because: readonly string[];
  optional: boolean;
  verifiedBy: string;
  typicalMs: number;
  // Whose act it is, when it is not the operator's.
  who?: string;
  // What this act is for, in one sentence, for a person who has not read the design.
  purpose: string;
  // Sentences the card prints beside the purpose: what the act refuses, what it asks, and what a condition the dry run
  // finds means.
  cardNotes?: readonly string[];
  performs?: PerformsSpec;
  modifies?: readonly { logicalId: string; what: string; from: string; to: string; sentence: string }[];
  actions?: readonly (readonly [string, string])[];
}

export const MINUTE = 60_000;
