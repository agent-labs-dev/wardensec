// Reach facts: internet and external-principal exposure, caller escalation (outside-org or root),
// hostile source IP classification, IAM principal privilege evaluation, signing/funds key reach,
// vulnerability exposure and power levels, and case-level jewel reach from blast-radius results.
// Unknown network paths (such as unobserved security groups or unresolved vulnerability exposure)
// use `unknownInternet` or `unknown` facts so exposure flags stay false until verified.
// `caseJewelReach` marks reach `verified(true)` only when a jewel has certainty `allowed`; missing
// blast radii or `possible`-only paths return `unknown`, preventing unverified reach from raising
// case severity.
import { z } from "zod";
import type { AccountId, EventRecord, EvidenceRecord, IsoDateTime, KeyedHash, Region } from "../../model/index.js";
import { KeyedHash as KeyedHashSchema } from "../../model/index.js";
import type { VulnItem } from "../../vulns/view.js";
import { buildIamIndex, type IamIndex, type Principal, principalOf } from "../iam/privilege.js";
import { type RuleCtx, stateCoverage, stateSnapshot } from "../types.js";
import type { OwnershipFacts } from "./ownership.js";
import { factKey } from "./scope.js";
import {
  type FactOriginKind,
  type FactProvenance,
  type FactRecorder,
  isVerifiedTrue,
  unknown,
  type VerifiedFact,
  verified,
} from "./types.js";

const HOSTILE_IPS: ReadonlySet<string> = new Set(["tor_exit", "known_bad"]);

function lastEventProvenance(events: readonly EventRecord[]): FactProvenance {
  const last = events.at(-1);
  return last === undefined
    ? { source: "empty_event_group", kind: "derived", observed_at: null }
    : { source: "cloudtrail.event", kind: "event", observed_at: last.time, refs: [last.tid] };
}

const SigningKeyMaterial = z.looseObject({
  Arn_h: KeyedHashSchema.optional(),
  KeySpec: z.string().optional(),
});

export interface ReachFacts {
  internet(
    value: boolean,
    source: string,
    observedAt: IsoDateTime | null,
    refs?: readonly string[],
    kind?: FactOriginKind,
  ): VerifiedFact<boolean>;
  unknownInternet(
    reason: string,
    source: string,
    observedAt: IsoDateTime | null,
    refs?: readonly string[],
    kind?: FactOriginKind,
  ): VerifiedFact<boolean>;
  externalPrincipal(
    value: boolean,
    source: string,
    observedAt: IsoDateTime | null,
    refs?: readonly string[],
    kind?: FactOriginKind,
  ): VerifiedFact<boolean>;
  callerEscalates(events: readonly EventRecord[]): VerifiedFact<boolean>;
  callerOutsideOrgAny(events: readonly EventRecord[]): VerifiedFact<boolean>;
  callerRootAny(events: readonly EventRecord[]): VerifiedFact<boolean>;
  callerHostileIp(events: readonly EventRecord[]): VerifiedFact<boolean>;
  iamIndex(): IamIndex;
  principal(record: EvidenceRecord): VerifiedFact<Principal>;
  isFundsKey(keyH: KeyedHash | undefined, account: AccountId, region: Region): VerifiedFact<boolean>;
  vulnExposure(item: Pick<VulnItem, "facts" | "eid">): VerifiedFact<"internet" | "inside" | "not_running">;
  vulnPower(item: Pick<VulnItem, "facts" | "eid">): VerifiedFact<"admin_or_jewel" | "data" | "little">;
}

export interface JewelReachInput {
  readonly jewels: readonly { readonly certainty: string }[];
}

export function caseJewelReach(
  blastRadius: JewelReachInput | null | undefined,
  observedAt: IsoDateTime | null,
): VerifiedFact<boolean> {
  const prov = { source: "intel.blast_radius", kind: "blast" as const, observed_at: observedAt };
  if (blastRadius === null || blastRadius === undefined) {
    return unknown("reach", "case_jewel_reach", "blast_radius_unavailable", prov);
  }
  if (blastRadius.jewels.some((j) => j.certainty === "allowed")) {
    return verified("reach", "case_jewel_reach", true, prov);
  }
  if (blastRadius.jewels.some((j) => j.certainty === "possible")) {
    return unknown("reach", "case_jewel_reach", "jewel_reach_only_possible", prov);
  }
  return verified("reach", "case_jewel_reach", false, prov);
}

type CtxData = Omit<RuleCtx, "facts">;

export function buildReachFacts(ctx: CtxData, ownership: OwnershipFacts, recorder: FactRecorder): ReachFacts {
  const readEnd = ctx.run.read_end ?? null;
  let iamIdx: IamIndex | undefined;
  let fundsMap: Map<string, { observed_at: IsoDateTime; eid: string }> | undefined;

  const track = <T>(f: VerifiedFact<T>): VerifiedFact<T> => {
    recorder.record(f);
    return f;
  };

  const ensureFundsKeys = () => {
    if (!fundsMap) {
      fundsMap = new Map();
      for (const r of stateSnapshot(ctx).byKind("kms.key")) {
        const m = SigningKeyMaterial.safeParse(r.material);
        if (!m.success || m.data.KeySpec !== "ECC_SECG_P256K1") continue;
        const key = m.data.Arn_h ?? r.resource.stable_id_h;
        fundsMap.set(factKey("kms.key", r.source.account, r.source.region, key), {
          observed_at: r.observed_at,
          eid: r.eid,
        });
      }
    }
    return fundsMap;
  };

  const callerOutsideOrgAny = (events: readonly EventRecord[]): VerifiedFact<boolean> => {
    let sawUnknown: EventRecord | undefined;
    for (const e of events) {
      const f = ownership.callerOutsideOrg(e);
      if (isVerifiedTrue(f)) {
        return track(verified("reach", "caller_outside_org", true, f.provenance));
      }
      if (f.status === "unknown" && sawUnknown === undefined) sawUnknown = e;
    }
    if (sawUnknown !== undefined) {
      return track(
        unknown("reach", "caller_outside_org", "org_membership_unknown", {
          source: "cloudtrail.event",
          kind: "event",
          observed_at: sawUnknown.time,
          refs: [sawUnknown.tid],
        }),
      );
    }
    return track(verified("reach", "caller_outside_org", false, lastEventProvenance(events)));
  };

  const callerRootAny = (events: readonly EventRecord[]): VerifiedFact<boolean> => {
    for (const e of events) {
      const f = ownership.callerIsRoot(e);
      if (isVerifiedTrue(f)) {
        return track(verified("reach", "caller_is_root", true, f.provenance));
      }
    }
    return track(verified("reach", "caller_is_root", false, lastEventProvenance(events)));
  };

  return {
    internet(value, source, observedAt, refs, kind = "evidence") {
      return track(
        verified("reach", "internet", value, {
          source,
          kind,
          observed_at: observedAt,
          ...(refs === undefined ? {} : { refs }),
        }),
      );
    },
    unknownInternet(reason, source, observedAt, refs, kind = "evidence") {
      return track(
        unknown("reach", "internet", reason, {
          source,
          kind,
          observed_at: observedAt,
          ...(refs === undefined ? {} : { refs }),
        }),
      );
    },
    externalPrincipal(value, source, observedAt, refs, kind = "evidence") {
      return track(
        verified("reach", "external_principal", value, {
          source,
          kind,
          observed_at: observedAt,
          ...(refs === undefined ? {} : { refs }),
        }),
      );
    },
    callerEscalates(events) {
      const outside = callerOutsideOrgAny(events);
      if (isVerifiedTrue(outside)) {
        return track(verified("reach", "caller_escalates", true, outside.provenance));
      }
      const root = callerRootAny(events);
      if (isVerifiedTrue(root)) {
        return track(verified("reach", "caller_escalates", true, root.provenance));
      }
      if (outside.status === "unknown") {
        return track(unknown("reach", "caller_escalates", outside.reason, outside.provenance));
      }
      return track(verified("reach", "caller_escalates", false, lastEventProvenance(events)));
    },
    callerOutsideOrgAny,
    callerRootAny,
    callerHostileIp(events) {
      for (const e of events) {
        if (HOSTILE_IPS.has(e.src.ip_class)) {
          return track(
            verified("reach", "caller_hostile_ip", true, {
              source: "cloudtrail.event",
              kind: "event",
              observed_at: e.time,
              refs: [e.tid],
            }),
          );
        }
      }
      return track(verified("reach", "caller_hostile_ip", false, lastEventProvenance(events)));
    },
    iamIndex() {
      if (iamIdx === undefined) iamIdx = buildIamIndex(ctx as RuleCtx);
      return iamIdx;
    },
    principal(record) {
      if (iamIdx === undefined) iamIdx = buildIamIndex(ctx as RuleCtx);
      const p = principalOf(ctx as RuleCtx, iamIdx, record);
      if (p === null) {
        return track(
          unknown("reach", "principal_privilege", "principal_material_unreadable", {
            source: record.kind,
            kind: "evidence",
            observed_at: record.observed_at,
            refs: [record.eid],
          }),
        );
      }
      return track(
        verified("reach", "principal_privilege", p, {
          source: record.kind,
          kind: "evidence",
          observed_at: record.observed_at,
          refs: [record.eid],
        }),
      );
    },
    isFundsKey(keyH, account, region) {
      if (keyH === undefined) {
        return track(
          unknown("reach", "is_funds_key", "key_hash_absent", {
            source: "kms.key",
            kind: "none",
            observed_at: null,
          }),
        );
      }
      const found = ensureFundsKeys().get(factKey("kms.key", account, region, keyH));
      if (found !== undefined) {
        return track(
          verified("reach", "is_funds_key", true, {
            source: "kms.key",
            kind: "evidence",
            observed_at: found.observed_at,
            refs: [found.eid],
          }),
        );
      }
      const cov = stateCoverage(ctx);
      const scope = { account, region };
      const status = cov.needStatus("kms.key", scope);
      if (status === "OK" && !cov.declaredUnread("kms.key", scope)) {
        return track(
          verified("reach", "is_funds_key", false, {
            source: "receipt:kms.key",
            kind: "receipt",
            observed_at: readEnd,
          }),
        );
      }
      return track(
        unknown("reach", "is_funds_key", `kms_receipt_${status.toLowerCase()}`, {
          source: "receipt:kms.key",
          kind: "receipt",
          observed_at: readEnd,
        }),
      );
    },
    vulnExposure(item) {
      const at = stateSnapshot(ctx).byEid(item.eid)?.observed_at ?? readEnd;
      const prov = { source: "vulns.item", kind: "vulns" as const, observed_at: at, refs: [item.eid] };
      if (item.facts.exposure === "unknown") {
        return track(unknown("reach", "vuln_exposure", item.facts.exposure_reason ?? "exposure_unknown", prov));
      }
      return track(verified("reach", "vuln_exposure", item.facts.exposure, prov));
    },
    vulnPower(item) {
      const at = stateSnapshot(ctx).byEid(item.eid)?.observed_at ?? readEnd;
      return track(
        verified("reach", "vuln_power", item.facts.power, {
          source: "vulns.item",
          kind: "vulns",
          observed_at: at,
          refs: [item.eid],
        }),
      );
    },
  };
}
