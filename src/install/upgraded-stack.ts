import { createHash } from "node:crypto";
import { canonicalJson, type Json } from "../release/canon.js";
import type { CfnObject } from "../release/cfn-values.js";
import { type StartingState, startingStateSha256 } from "./deployment-state.js";

// A release can change only words, or only resources that are off in one stack. CloudFormation then has nothing to
// change and keeps the stack's earlier template and values, although the upgrade is finished. A later signed change
// starts from the template and the values that the upgrade signed. The console plans from them, and the applier accepts
// them only with its own record that CloudFormation found no difference between the two.

const sha256 = (value: string) => createHash("sha256").update(value).digest("hex");
const object = (raw: Json | undefined): CfnObject =>
  raw !== null && typeof raw === "object" && !Array.isArray(raw) ? raw : {};

/** The values that an upgrade signs for a stack that has no other value of the release. Null: one has no value. */
export function upgradedParameters(
  template: Json,
  held: Readonly<Record<string, string>>,
  release: string,
): Record<string, string> | null {
  const parameters: Record<string, string> = {};
  for (const [key, raw] of Object.entries(object(object(template).Parameters))) {
    const fallback = object(raw).Default;
    const value =
      key === "Release"
        ? release
        : (held[key] ?? (typeof fallback === "string" || typeof fallback === "number" ? String(fallback) : undefined));
    if (value === undefined) return null;
    parameters[key] = value;
  }
  return parameters;
}

const retainedKey = (stackId: string, release: string, live: string, signed: string) =>
  `claims/applied/retained/${sha256(stackId)}/${release}/${live}-${signed}.json`;
const retainedBytes = (stackId: string, release: string, live: string, signed: string) =>
  Buffer.from(canonicalJson({ v: 1, stack_id: stackId, release_sha256: release, live, signed }));

type Read = (key: string) => Promise<Uint8Array | null>;

/** The record of an upgrade that left the stack as it was. Null: the stack holds the signed state itself. */
export function retainedRecord(live: StartingState, release: string, signed: StartingState) {
  const [from, to] = [startingStateSha256(live), startingStateSha256(signed)];
  if (live.stack_id === null || live.stack_id !== signed.stack_id || from === to) return null;
  return {
    key: retainedKey(live.stack_id, release, from, to),
    bytes: retainedBytes(live.stack_id, release, from, to),
  };
}

/** Whether the stack is in the signed state, or was found equal to it when `release` was applied. */
export async function holdsState(live: StartingState, release: string, signed: string, read: Read): Promise<boolean> {
  const from = startingStateSha256(live);
  if (from === signed) return true;
  if (live.stack_id === null) return false;
  const bytes = await read(retainedKey(live.stack_id, release, from, signed));
  return bytes !== null && Buffer.from(bytes).equals(retainedBytes(live.stack_id, release, from, signed));
}

/** The state that a signed change of the running release starts from. Without the record it is the live state. */
export async function upgradedState(
  live: StartingState,
  template: Json,
  release: { readonly sha256: string; readonly name: string },
  read: Read,
): Promise<StartingState> {
  if (live.stack_id === null) return live;
  const parameters = upgradedParameters(template, live.parameters, release.name);
  if (parameters === null) return live;
  const signed = { stack_id: live.stack_id, template_sha256: sha256(canonicalJson(template)), parameters };
  return (await holdsState(live, release.sha256, startingStateSha256(signed), read)) ? signed : live;
}
