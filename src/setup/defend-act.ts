// Act A17, "Verifier and containment".

import { type A17Readback, a17Proceed, type CarriedDefend, type HoldMode } from "../authority/kernel/genesiscarry.js";
import { drillPath, installDrillLines } from "../defend/drill.js";
import { PRICES } from "../footprint/list-prices.js";

const SHA256 = /^[0-9a-f]{64}$/;

export interface A17Enable {
  readonly effective: boolean;
  /** Where the enablement came from: a `defend.enable` record, or the genesis that carried it. */
  readonly source: "record" | "genesis";
  readonly release_keyset_sha256: string;
  readonly hold: readonly HoldMode[];
  readonly scope: { readonly accounts: readonly string[]; readonly clusters: readonly string[] };
}

export interface RootFile {
  readonly serial: number;
  /** SHA-256 of `root/<serial>.txt`, lower-case hex. */
  readonly sha256: string;
}

export interface A17Keeper {
  readonly keeper_id: string;
  readonly display: string;
}

export interface A17Input {
  readonly enable: A17Enable | null;
  /** Whether the founder answered yes to the genesis Defend readback in this terminal. */
  readonly readbackConfirmed: boolean;
  readonly installedRoots: readonly RootFile[];
  readonly keepers: readonly A17Keeper[];
  /** `assurance.second_path`: the mailed confirmation by default, the terminal renderer when signed. */
  readonly secondPath: "mail" | "terminal";
  /** The Defend stack's monthly cost from its plan (tools/plan.ts), so the dollar line is the card's figure. */
  readonly monthlyUsd: number;
  readonly installMonthlyUsd: number;
  /** Where and when the figures were priced, and whether a rate was unavailable. */
  readonly priceBasis?: { readonly source: string; readonly incomplete: boolean };
  /** Who can change Defend's code, as src/defend/who-can-change.ts prints it; empty when it could not be read. */
  readonly whoCanChange: readonly string[];
}

export type A17Decision =
  | { readonly kind: "refuse"; readonly why: string }
  | { readonly kind: "proceed"; readonly lines: readonly string[]; readonly drills: readonly string[] };

/** The keyset the keepers signed, held to the launcher's root chain. */
export function keysetVerdict(
  signed: string,
  roots: readonly RootFile[],
): { readonly ok: true; readonly serial: number } | { readonly ok: false; readonly why: string } {
  if (!SHA256.test(signed)) return { ok: false, why: "The signed release keyset is not a SHA-256." };
  const root = roots.find((r) => r.sha256 === signed);
  if (root === undefined) {
    return {
      ok: false,
      why: `The release keyset ${signed.slice(0, 16)}… is not a root this launcher's chain holds. Compare it with the copy printed in the source repository and on the approver step summary before going on; nothing was deployed.`,
    };
  }
  return { ok: true, serial: root.serial };
}

/** The words for an account signed into organisation hold mode, which the launch release does not offer. */
export const ORGANISATION_HOLD_REFUSED = (account: string): string =>
  `Account ${account} is signed into organization hold mode, which this release does not offer: Defend holds an account by re-assertion in the account itself. Nothing was deployed. Sign a defend.enable that holds ${account} in account mode in Settings › Defend, and it is deployed after its wait.`;

/** One line per account in scope, or the refusal for the first account that cannot be held at launch. */
export function holdVerdict(
  enable: A17Enable,
): { readonly kind: "ready"; readonly lines: readonly string[] } | { readonly kind: "refuse"; readonly why: string } {
  const lines: string[] = [];
  for (const account of enable.scope.accounts) {
    const mode = enable.hold.find((h) => h.account_id === account);
    if (mode === undefined) {
      return { kind: "refuse", why: `Account ${account} is in Defend's scope with no hold mode signed for it.` };
    }
    if (mode.mode !== "account") return { kind: "refuse", why: ORGANISATION_HOLD_REFUSED(account) };
    lines.push(
      `account ${account}: held in this account by re-assertion, at most three times, then held_contested; no guard walk`,
    );
  }
  return { kind: "ready", lines };
}

/** One drill per keeper, through the path the policy names; a drill skips the hold. */
export function drillPlan(keepers: readonly A17Keeper[], secondPath: "mail" | "terminal"): string[] {
  const path = drillPath(secondPath);
  const once = [...new Map(keepers.map((k) => [k.keeper_id, k] as const)).values()];
  return once.flatMap((k) => installDrillLines([k.display], path));
}

/** The dollar line the card and the terminal print (the enclave's cost is stated before anything). */
export function dollarLine(
  monthlyUsd: number,
  installMonthlyUsd: number,
  basis: { readonly source: string; readonly incomplete: boolean } = { source: PRICES.source, incomplete: false },
): string {
  const costs = basis.incomplete ? "has an incomplete subtotal of" : "costs about";
  return `With Defend, the install ${costs} $${installMonthlyUsd.toFixed(2)} a month, including $${monthlyUsd.toFixed(2)} for Defend. ${basis.source}.`;
}

export function a17Decide(input: A17Input): A17Decision {
  const enable = input.enable;
  if (enable === null || !enable.effective) {
    return {
      kind: "refuse",
      why: "No defend.enable is in effect: approvers sign it on the signing page, and it waits out its lock before A17 can deploy a write path.",
    };
  }
  if (enable.source === "genesis" && !input.readbackConfirmed) {
    return {
      kind: "refuse",
      why: "The first signature carried Defend, and that choice is read back in this terminal, field by field, before any write path exists. Answer the readback first.",
    };
  }
  const keyset = keysetVerdict(enable.release_keyset_sha256, input.installedRoots);
  if (!keyset.ok) return { kind: "refuse", why: keyset.why };
  const hold = holdVerdict(enable);
  if (hold.kind === "refuse") return hold;
  return {
    kind: "proceed",
    lines: [
      `Release keyset: root ${keyset.serial} of this launcher's chain`,
      ...hold.lines,
      dollarLine(input.monthlyUsd, input.installMonthlyUsd, input.priceBasis),
      "Who can change Defend's code:",
      ...(input.whoCanChange.length === 0
        ? ["not read: run A17 again with IAM's policy simulation allowed"]
        : input.whoCanChange
      ).map((l) => `  ${l}`),
    ],
    drills: drillPlan(input.keepers, input.secondPath),
  };
}

/** A genesis Defend choice, as A17 decides on it. */
export function enableFromGenesis(carried: CarriedDefend, effective: boolean): A17Enable {
  return {
    effective,
    source: "genesis",
    release_keyset_sha256: carried.release_keyset_sha256,
    hold: carried.hold,
    scope: carried.scope,
  };
}

/**
 * The terminal readback: every carried Defend field and the two keysets as seal words, from the kernel's `a17Readback`,
 * and whether the founder's answer lets A17 go on.
 */
export function genesisReadbackStep(
  readback: A17Readback,
  answer: unknown,
): { readonly lines: readonly string[]; readonly confirmed: boolean } {
  return readback.ok
    ? { lines: readback.lines, confirmed: a17Proceed(readback, answer) }
    : { lines: [readback.why], confirmed: false };
}
