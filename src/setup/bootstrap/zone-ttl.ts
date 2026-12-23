import { RecordChange, waitForRecordChange } from "../../install/dns-change-status.js";
import {
  DELEGATION_TTL_SECONDS,
  DnsChangeUnverified,
  type DnsRecordSet,
  dnsRecordName,
  listDnsRecords,
  sameDnsRecord,
} from "../../install/dns-records.js";
import { normaliseName } from "../../launch/dns.js";
import { sameNameServerSet } from "../../model/hostnames.js";
import { raiseSetupRefusal } from "../refusal.js";
import type { BootstrapCode, BootstrapDeps } from "./index.js";
import { PoolProtectionMismatch, protectSettledPool } from "./pool-protection.js";

class ZoneTtlMismatch extends Error {}

const ZONE_ID = /^Z[A-Z0-9]+$/;
const NS_COUNT = 4;

async function readApexNs(deps: BootstrapDeps, zoneId: string, wanted: string) {
  const apex = (await listDnsRecords(deps.aws, zoneId)).filter(
    (r) => r.Type === "NS" && dnsRecordName(r.Name) === wanted,
  );
  const record = apex[0];
  const values = (record?.ResourceRecords ?? []).map((r) => r.Value);
  if (apex.length !== 1 || record?.TTL === undefined || !fourNameServers(values.map(normaliseName))) {
    throw new ZoneTtlMismatch(
      `Route 53 zone ${zoneId} did not return a single apex NS record with 4 distinct name servers for ${wanted}.`,
    );
  }
  return { record, TTL: record.TTL, values };
}

function fourNameServers(names: readonly string[]): boolean {
  return names.length === NS_COUNT && !names.includes("") && new Set(names).size === NS_COUNT;
}

/** Lower the created public hosted zone's apex NS TTL and verify readback. */
async function setPublicZoneApexNsTtl(
  deps: BootstrapDeps,
  zoneId: string,
  wanted: string,
  expectedNameServers: readonly string[],
  mayInitialize: boolean,
  confirmResume: () => Promise<boolean>,
): Promise<"already" | "updated" | "declined"> {
  const receipt = deps.dnsChanges?.("apex-ns", [zoneId, wanted]);
  const saved = receipt?.id();
  if (saved) await waitForRecordChange(deps.aws, saved, deps.sleep);
  const requested = receipt?.requested();
  if (saved && !requested) throw new ZoneTtlMismatch("The saved DNS change ID has no approved record in the journal.");
  const before = await readApexNs(deps, zoneId, wanted);
  if (!sameNameServerSet(before.values, expectedNameServers)) {
    throw new ZoneTtlMismatch(`Route 53 zone ${zoneId} apex NS records do not match the base stack's name servers.`);
  }
  const atTarget = (record: DnsRecordSet) =>
    requested && receipt ? receipt.createdTarget(record) : (record.TTL ?? Infinity) <= DELEGATION_TTL_SECONDS;
  if (atTarget(before.record)) return "already";
  if (!mayInitialize || saved) {
    if (receipt?.requested())
      throw new ZoneTtlMismatch(
        "The DNS records differ from the approved change in the journal. Nothing was submitted.",
      );
    throw new ZoneTtlMismatch(
      `Route 53 zone ${zoneId} has an apex NS TTL of ${before.TTL} seconds for ${wanted} (expected ${DELEGATION_TTL_SECONDS} seconds or less); lower it in Route 53 before running setup again.`,
    );
  }
  if (!(await confirmResume())) return "declined";
  const current = await readApexNs(deps, zoneId, wanted);
  if (!sameNameServerSet(current.values, expectedNameServers)) {
    throw new ZoneTtlMismatch(`Route 53 zone ${zoneId} apex NS records do not match the base stack's name servers.`);
  }
  if (atTarget(current.record)) return "already";
  if (current.TTL !== before.TTL) {
    throw new ZoneTtlMismatch(
      `Route 53 zone ${zoneId} apex NS TTL changed to ${current.TTL} seconds before the update for ${wanted}.`,
    );
  }
  if (!sameDnsRecord(before.record, current.record))
    throw new ZoneTtlMismatch("The apex NS record changed before the approved update.");
  const snapshot = current.record;
  if (!receipt) throw new ZoneTtlMismatch("The DNS change journal is unavailable.");
  const target = { ...snapshot, TTL: DELEGATION_TTL_SECONDS };
  const changes = receipt.request([
    { Action: "DELETE", ResourceRecordSet: snapshot },
    { Action: "CREATE", ResourceRecordSet: target },
  ]);
  let changeId: string;
  try {
    const change = await deps.aws.call(
      "route53",
      "ChangeResourceRecordSets",
      {
        HostedZoneId: zoneId,
        ChangeBatch: {
          Comment: `Set apex NS TTL to ${DELEGATION_TTL_SECONDS} seconds for Warden delegation`,
          Changes: changes,
        },
      },
      RecordChange,
      { singleAttempt: true },
    );
    changeId = change.ChangeInfo.Id;
  } catch {
    const after = await readApexNs(deps, zoneId, wanted).catch((readError: unknown) => {
      if (readError instanceof ZoneTtlMismatch) return undefined;
      throw readError;
    });
    if (after && sameDnsRecord(after.record, target)) return "updated";
    if (after && sameDnsRecord(after.record, snapshot))
      throw new ZoneTtlMismatch(
        `The apex NS record for ${wanted} in Route 53 zone ${zoneId} is unchanged at ${after.TTL} seconds.`,
      );
    throw new ZoneTtlMismatch(
      `The apex NS record for ${wanted} in Route 53 zone ${zoneId} changed since it was read and differs from the approved update.`,
    );
  }
  receipt.reply(changeId);
  await waitForRecordChange(deps.aws, changeId, deps.sleep);
  for (let attempt = 0; attempt < 5; attempt++) {
    const after = await readApexNs(deps, zoneId, wanted);
    const sameServers = sameNameServerSet(after.values, current.values);
    if (sameDnsRecord(after.record, target)) return "updated";
    if (!sameDnsRecord(after.record, snapshot) || attempt === 4) {
      throw new ZoneTtlMismatch(
        !sameServers
          ? `Route 53 zone ${zoneId} apex NS records changed during TTL readback for ${wanted}.`
          : after.TTL === DELEGATION_TTL_SECONDS
            ? "The apex NS record read back with different attributes from the approved update."
            : `Route 53 zone ${zoneId} read back apex NS TTL ${after.TTL} seconds for ${wanted}; expected ${DELEGATION_TTL_SECONDS}.`,
      );
    }
    await deps.sleep(500);
  }
  throw new ZoneTtlMismatch(`Route 53 zone ${zoneId} apex NS TTL readback did not settle.`);
}

export type SettledBaseOutcome =
  | { state: "ok" }
  | { state: "declined" }
  | { state: "refused"; code: BootstrapCode; detail: string };

export async function configureSettledBase(
  deps: BootstrapDeps,
  opts: {
    poolId: string;
    poolArn: string;
    installId: string;
    mayInitializePool: boolean;
    confirmPoolResume: () => Promise<boolean>;
    publicZoneName: string;
    createdZoneId: string;
    publicZoneNameServers: string;
  },
): Promise<SettledBaseOutcome> {
  let approved: boolean | undefined;
  const confirmResume = async () => {
    approved ??= await opts.confirmPoolResume();
    return approved;
  };
  try {
    const outcome = await protectSettledPool(
      deps,
      opts.poolId,
      opts.poolArn,
      opts.installId,
      opts.mayInitializePool,
      confirmResume,
    );
    if (outcome === "declined") return { state: "declined" };
  } catch (error) {
    return {
      state: "refused",
      code: raiseSetupRefusal("BOOTSTRAP_POOL_PROTECTION", "APPROVED"),
      detail:
        error instanceof PoolProtectionMismatch
          ? error.message
          : "The administrator could not confirm deletion protection on the approved sign-in pool.",
    };
  }
  const zoneName = normaliseName(opts.publicZoneName);
  if (zoneName === "") return { state: "ok" };
  if (!ZONE_ID.test(opts.createdZoneId)) {
    return {
      state: "refused",
      code: raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
      detail: "The administrator base did not return the created public hosted zone id.",
    };
  }
  const servers = opts.publicZoneNameServers.split(",");
  if (!fourNameServers(servers.map(normaliseName))) {
    return {
      state: "refused",
      code: raiseSetupRefusal("BOOTSTRAP_OUTPUT_UNREAD", "APPROVED"),
      detail:
        opts.publicZoneNameServers.trim() === ""
          ? "The administrator base did not return the created public hosted zone's name servers."
          : "The administrator base did not return 4 distinct name servers for the created public hosted zone.",
    };
  }
  try {
    const outcome = await setPublicZoneApexNsTtl(
      deps,
      opts.createdZoneId,
      zoneName,
      servers,
      opts.mayInitializePool,
      confirmResume,
    );
    if (outcome === "declined") return { state: "declined" };
  } catch (error) {
    return {
      state: "refused",
      code: raiseSetupRefusal("BOOTSTRAP_ZONE_TTL", "APPROVED"),
      detail:
        error instanceof ZoneTtlMismatch || error instanceof DnsChangeUnverified
          ? error.message
          : `The administrator could not verify the apex NS TTL on Route 53 zone ${opts.createdZoneId}.`,
    };
  }
  return { state: "ok" };
}
