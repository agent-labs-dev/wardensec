// The stack parameters the gate planned (`params:planned`), read against the release's own params.json. A parameter
// the release's template does not carry is not one of its parameters: a stack on an earlier template is read for the
// parameters the release has, and the rest is left out and returned by name, never a refusal of the whole set.

import { createHash } from "node:crypto";
import type { ParamEntry, ParamsManifest } from "../authority/kernel/kinds/install-params.js";
import type { PlannedParam } from "../install/params-snapshot.js";

/**
 * Each time-boxed parameter's closed form (the gate template's default). Genesis signs no window, so its snapshot
 * carries the closed form even while setup renders it at A11 with the bootstrap window still open.
 */
export const TIME_BOXED_CLOSED: Readonly<Record<"BreakglassPrincipals" | "GateBootstrap", string>> = Object.freeze({
  BreakglassPrincipals: "",
  GateBootstrap: "no",
});

export const TIME_BOXED_NAMES = Object.freeze(Object.keys(TIME_BOXED_CLOSED) as (keyof typeof TIME_BOXED_CLOSED)[]);

/** A live stack's parameters before genesis, each hashed, a time-boxed one closed. */
export function preGenesisRead(
  stack: string,
  stackName: string,
  file: string,
  live: Readonly<Record<string, string>>,
): ReadStack {
  return {
    stack,
    stackName,
    file,
    params: Object.entries(live).map(([name, liveValue]) => {
      const value = Object.hasOwn(TIME_BOXED_CLOSED, name)
        ? TIME_BOXED_CLOSED[name as keyof typeof TIME_BOXED_CLOSED]
        : liveValue;
      return { name, value_sha256: createHash("sha256").update(value, "utf8").digest("hex"), value };
    }),
  };
}

/** One stack's parameters as the gate read them: from the live stack, or from the signed install records. */
export interface ReadStack {
  readonly stack: string;
  /** The CloudFormation name (`wardensec-hub`), for the reasons. */
  readonly stackName: string;
  readonly file: string;
  readonly params: readonly {
    readonly name: string;
    readonly value_sha256: string;
    readonly value: string | null;
  }[];
}

export type PlannedRead =
  | {
      readonly ok: true;
      readonly params: PlannedParam[];
      /** By stack name, the parameters the stack holds that the release's template does not carry. */
      readonly dropped: ReadonlyMap<string, readonly string[]>;
    }
  | { readonly ok: false; readonly notRead: string };

/** The stacks' parameters classed by `manifest`; a stack whose template it does not list leaves the set unread. */
export function plannedParams(manifest: ParamsManifest | null, stacks: readonly ReadStack[]): PlannedRead {
  if (manifest === null) {
    return { ok: false, notRead: "install parameters: this release has no readable params.json" };
  }
  const out: PlannedParam[] = [];
  const dropped = new Map<string, string[]>();
  for (const s of stacks) {
    const classes: ReadonlyMap<string, ParamEntry> | undefined = manifest.templates.get(s.file);
    if (classes === undefined) {
      return { ok: false, notRead: `parameters of ${s.stackName}: params.json has no ${s.file}` };
    }
    for (const p of s.params) {
      const e = classes.get(p.name);
      if (e === undefined) {
        dropped.set(s.stackName, [...(dropped.get(s.stackName) ?? []), p.name]);
        continue;
      }
      out.push({
        stack: s.stack,
        name: p.name,
        class: e.class,
        value_sha256: p.value_sha256,
        shown: e.public ? p.value : null,
      });
    }
  }
  return { ok: true, params: out, dropped };
}
