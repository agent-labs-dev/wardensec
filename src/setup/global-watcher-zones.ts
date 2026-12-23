import { z } from "zod";
import { AwsCallError, type AwsCaller } from "../install/aws-call.js";
import { readStack } from "../install/context.js";
import { STACK_NAMES } from "../install/contract.js";
import {
  EVENT_PATTERN_MAX_CHARS,
  keepsWatcherZones,
  watcherPatternChars,
  watcherZonesFit,
} from "../install/parameter-changes.js";
import { GLOBAL_REGION } from "../model/primitives.js";
import { auditOptOutOf } from "./audit-regions.js";
import type { SetupAws } from "./aws.js";
import type { Found, ResolveDeps } from "./resolve.js";
import { pacedAll } from "./stack-reads.js";

const REGION = /^[a-z]{2}(?:-[a-z]+)+-[0-9]{1,2}$/;
const ZONE = /^Z[A-Z0-9]{1,32}$/;
const Regions = z.object({
  Regions: z
    .array(
      z.object({
        RegionName: z.string().regex(REGION),
        OptInStatus: z.enum(["opt-in-not-required", "opted-in", "not-opted-in"]).optional(),
      }),
    )
    .min(1),
});

export type EnabledRegionsRead = { ok: true; regions: readonly string[] } | { ok: false; why: string };

export function enabledRegionsReader(aws: SetupAws): () => Promise<EnabledRegionsRead> {
  return async () => {
    try {
      const { Regions: regions } = await aws.call("ec2", "DescribeRegions", { AllRegions: false }, Regions);
      return {
        ok: true,
        regions: [
          ...new Set(regions.filter((r) => r.OptInStatus !== "not-opted-in").map(({ RegionName }) => RegionName)),
        ].sort(),
      };
    } catch (error) {
      return {
        ok: false,
        why:
          error instanceof AwsCallError
            ? `the call was refused (${error.code})`
            : "the account's regions read back malformed",
      };
    }
  };
}

export async function globalWatcherZones(
  aws: AwsCaller,
  home: string,
  current?: string,
  typed?: string,
  auditRegionOptOut?: string,
) {
  const held = (what: string): never => {
    throw new Error(`A07 could not verify ${what}. Resume setup after the inventory can be read.`);
  };
  const skipped: string[] = [];
  const optional = (region: string) => region !== home && region !== GLOBAL_REGION;
  const named = async (name: string, region: string) => {
    const stack = await readStack(aws, name, region, { conclusive: true }).catch((error: unknown) => {
      if (
        name === STACK_NAMES.edge &&
        optional(region) &&
        error instanceof AwsCallError &&
        ["AccessDenied", "AccessDeniedException", "UnrecognizedClientException", "OptInRequired"].includes(error.code)
      ) {
        skipped.push(`${region} (${error.code})`);
        return null;
      }
      return held(`${name} in ${region} (${error instanceof AwsCallError ? error.code : "incomplete stack read"})`);
    });
    // A change set's new stack never executed: setup proposes it again, so it holds no zones yet.
    if (!stack || (stack.status === "REVIEW_IN_PROGRESS" && name !== STACK_NAMES.base)) return null;
    if (!["CREATE_COMPLETE", "UPDATE_COMPLETE"].includes(stack.status))
      return held(`${name} in ${region} (${stack.status})`);
    return stack;
  };
  const enabled = await enabledRegionsReader(aws)();
  if (!enabled.ok) return held(`the enabled Regions from ec2:DescribeRegions (${enabled.why})`);
  const optedOut = auditOptOutOf(auditRegionOptOut);
  const names = enabled.regions.filter((region) => {
    if (!optional(region) || !optedOut.includes(region)) return true;
    skipped.push(`${region} (opted out)`);
    return false;
  });
  if (!names.includes(home)) return held(`the enabled Region list for ${home}`);
  const discovered = await pacedAll(names, async (region) => {
    const edge = await named(STACK_NAMES.edge, region);
    if (!edge) return [];
    const zone = edge.parameters.ZoneId ?? "";
    if (!ZONE.test(zone)) return held(`the hosted zone of ${STACK_NAMES.edge} in ${region}`);
    return [zone];
  });
  if (current !== undefined && !discovered[names.indexOf(home)]?.includes(current))
    return held(`the current console zone in the console endpoint inventory for ${home}`);
  const required = discovered.flat();
  let consoleZone = current;
  if (consoleZone === undefined) {
    const base = await named(STACK_NAMES.base, home);
    consoleZone = base?.outputs.CreatedPublicZoneId || base?.parameters.ExistingPublicZoneId;
  }
  if (!consoleZone || !ZONE.test(consoleZone)) return held(`the approved console zone in ${home}`);
  required.push(consoleZone);
  const global = await named(STACK_NAMES.hubGlobal, GLOBAL_REGION);
  if (global && global.parameters.EdgeZoneIds === undefined)
    return held("EdgeZoneIds on the existing global watchers stack");
  const original = global?.parameters.EdgeZoneIds ?? "";
  const existing = original === "" ? [] : original.split(",");
  if (!existing.every((id) => ZONE.test(id))) return held("the existing EdgeZoneIds of the global watchers");
  const missing = [...new Set(required)].filter((id) => !existing.includes(id)).sort();
  const value = [...existing, ...missing].join(",");
  const list = typed ?? value;
  if (!watcherZonesFit(list))
    throw new Error(
      `A07 found ${list.split(",").length} console zones to watch; with them the global DNS watcher would be ${watcherPatternChars(list.split(","))} characters, over EventBridge's ${EVENT_PATTERN_MAX_CHARS}. Remove console edges this account no longer uses, then resume setup.`,
    );
  if (typed !== undefined) {
    const supplied = new Set(typed.split(","));
    if (!keepsWatcherZones(original, typed) || required.some((id) => !supplied.has(id)))
      throw new Error(
        "EdgeZoneIds must keep the existing entries in order and include the zones read from the account. Remove the override and resume setup.",
      );
  }
  return { value: typed ?? value, missing, skipped: skipped.sort() };
}

export async function resolveWatcherZones(given: ResolveDeps, found: Found) {
  try {
    if (!given.globalWatcherZones)
      throw new Error("A07 could not read the console endpoint inventory. Resume setup to check it again.");
    const inventory = await given.globalWatcherZones();
    const skipped = typeof inventory === "string" ? [] : inventory.skipped;
    found.values.set("globalWatcherZones", typeof inventory === "string" ? inventory : inventory.value);
    found.provenance.set(
      "globalWatcherZones",
      [
        "Existing watcher entries and console zones read from enabled Regions.",
        ...(skipped.length ? [`Skipped ${skipped.join(", ")}.`] : []),
      ].join(" "),
    );
  } catch (error) {
    found.unread.push({
      source: "globalWatcherZones",
      why: error instanceof Error ? error.message : "A07 watcher inventory unread. Resume setup.",
      refuseDefault: true,
      refuseTyped: true,
    });
  }
}

export function watcherZoneInventory(
  g: { aws: AwsCaller; session: { region: string }; answers: { auditRegionOptOut?: string | undefined } },
  inputs?: Readonly<Record<string, string>>,
) {
  return globalWatcherZones(g.aws, g.session.region, undefined, inputs?.EdgeZoneIds, g.answers.auditRegionOptOut);
}
