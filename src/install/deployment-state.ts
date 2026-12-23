import { createHash } from "node:crypto";
import { canonicalJson } from "../release/canon.js";

export interface GlobalStackObservation {
  readonly id: string;
  readonly status: string;
  readonly role: string;
  readonly install: string;
  readonly params: Readonly<Record<string, string>>;
}

export type StartingState =
  | { readonly stack_id: null; readonly account: string; readonly region: string; readonly name: string }
  | {
      readonly stack_id: string;
      readonly template_sha256: string;
      readonly parameters: Readonly<Record<string, string>>;
    };

export function startingStateSha256(state: StartingState): string {
  return createHash("sha256").update(canonicalJson(state)).digest("hex");
}
