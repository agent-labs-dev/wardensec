import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { z } from "zod";
import { WALK_STACK_PROOFS } from "../install/setup-walk-proof.js";
import { parseTemplateStrict } from "../release/canon.js";
import { printable } from "./dispatch-surface.js";
import type { PlanAct } from "./go.js";
import type { JournalIo } from "./journal.js";
import { stackOperation } from "./walk-proof.js";

// What each stack step of a shown plan commits, kept beside the plan by its hash, so that a plan that changed before
// it ran can name what changed. A parameter the template marks NoEcho keeps its digest only, never its value.

const Setting = z.strictObject({ sha256: z.string().regex(/^[0-9a-f]{64}$/), value: z.string().optional() });
const Settings = z.record(z.string(), z.record(z.string(), Setting));
export type PlanSettings = z.infer<typeof Settings>;

export const planSettingsFile = (planSha256: string): string => `go-${planSha256}.settings.json`;

/** The record kept for a plan hash, or null when there is none to read. */
export function readPlanSettings(dir: string, planSha256: string, files?: JournalIo): string | null {
  const path = join(dir, planSettingsFile(planSha256));
  try {
    if (files === undefined) return readFileSync(path, "utf8");
    return files.exists(path) ? files.read(path) : null;
  } catch {
    return null;
  }
}

const digest = (value: string) => createHash("sha256").update(value).digest("hex");

/** The template's NoEcho parameters; unread bytes hide every value. */
export function templateNoEcho(bytes: Uint8Array | undefined): ReadonlySet<string> | "all" {
  if (bytes === undefined) return "all";
  try {
    const parameters = z
      .object({ Parameters: z.record(z.string(), z.object({ NoEcho: z.unknown().optional() }).passthrough()) })
      .parse(parseTemplateStrict(bytes)).Parameters;
    return new Set(
      Object.entries(parameters).flatMap(([name, row]) => (row.NoEcho === true || row.NoEcho === "true" ? [name] : [])),
    );
  } catch {
    return "all";
  }
}

/** Every registry parameter each stack step commits, by step. */
export function planSettings(
  acts: readonly PlanAct[],
  noEcho: (act: PlanAct) => ReadonlySet<string> | "all",
): PlanSettings {
  const out: PlanSettings = {};
  for (const act of acts) {
    const operation = stackOperation(act.id);
    if (operation === null) continue;
    const registry: Readonly<Record<string, string>> = WALK_STACK_PROOFS[operation];
    const hidden = noEcho(act);
    const held: PlanSettings[string] = {};
    for (const name of Object.keys(act.committed).sort()) {
      const value = act.committed[name] as string;
      if (!Object.hasOwn(registry, name)) continue;
      held[name] = { sha256: digest(value), ...(hidden === "all" || hidden.has(name) ? {} : { value }) };
    }
    if (Object.keys(held).length > 0) out[act.id] = held;
  }
  return out;
}

const shown = (row: z.infer<typeof Setting> | undefined) =>
  row === undefined ? "(not set)" : row.value === "" ? "(empty)" : printable(row.value ?? "", 120);

/** One line per registry parameter whose approved value is not this plan's: its name, and both values unless secret. */
export function planSettingChanges(approvedText: string | null, current: PlanSettings): string[] {
  if (approvedText === null) return [];
  let approved: PlanSettings;
  try {
    approved = Settings.parse(JSON.parse(approvedText));
  } catch {
    return [];
  }
  const lines: string[] = [];
  for (const step of [...new Set([...Object.keys(approved), ...Object.keys(current)])].sort()) {
    const before = approved[step] ?? {};
    const now = current[step] ?? {};
    for (const name of [...new Set([...Object.keys(before), ...Object.keys(now)])].sort()) {
      const was = before[name];
      const is = now[name];
      if (was?.sha256 === is?.sha256) continue;
      const secret = (was !== undefined && was.value === undefined) || (is !== undefined && is.value === undefined);
      lines.push(
        secret
          ? `  ${step} ${name} changed (its value is not shown)`
          : `  ${step} ${name}: approved ${shown(was)}, this plan ${shown(is)}`,
      );
    }
  }
  return lines;
}
