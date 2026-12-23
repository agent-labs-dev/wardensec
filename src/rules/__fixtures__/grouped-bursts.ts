import { BehavioralAggregates, type EventRecord, type Region, type Sev } from "../../model/index.js";
import { mergeDaily } from "../../state/aggregates.js";
import { REGIONAL_NETWORK_CHECK } from "../core/V-017a.js";
import {
  CROSS_REGION_CODES as crossRegionStoreCodes,
  LOG_CODES as logStoreCodes,
  type Code as StoreCode,
  CODES as storeCodes,
} from "../core/V-018.js";
import { type Code as SignCode, CODES as signCodes } from "../crypto/V-005.js";
import { ACCOUNT, baseInput, REGION, REGION2, receipt } from "./estate.js";
import { kms, node, PLAIN_KEY_H, probeEstate, SIGNER_H, warmSigners } from "./V-005.js";
import { ALICE_H, newNetworkEstate } from "./V-017a.js";
import { call, minutesAgo, secretH, warmStores } from "./V-018.js";

const regions = [REGION, REGION2, "eu-west-1", "us-west-1"] as const;
const numberOf = (count: number, make: (i: number) => EventRecord) => Array.from({ length: count }, (_, i) => make(i));

type Sample = readonly [Sev, () => EventRecord[]];

const signing = {
  SIGN_PAIR_NEW: ["critical", () => numberOf(4, () => kms("Sign", PLAIN_KEY_H, { type: "Root" }))],
  SIGN_REFUSED_BURST: ["high", () => numberOf(21, () => kms("Sign", PLAIN_KEY_H, { error_code: "AccessDenied" }))],
  KEY_ENUMERATION: ["high", () => probeEstate().events.filter((e) => e.event_name === "GetPublicKey")],
  SIGN_VOLUME_SPIKE: ["high", () => numberOf(24, () => kms("Sign", PLAIN_KEY_H, { principal_h: SIGNER_H }))],
  SIGN_SPLIT: ["high", () => numberOf(15, (i) => kms("Sign", PLAIN_KEY_H, { principal_h: node(i % 3) }))],
} satisfies Record<SignCode, Sample>;

const stores = {
  KMS_DECRYPT_SPIKE: ["critical", () => numberOf(200, () => call("kms", "Decrypt", { type: "Root" }))],
  STORE_LISTING_NEW: ["critical", () => numberOf(5, () => call("secretsmanager", "ListSecrets", { type: "Root" }))],
  SECRET_SWEEP_NEW: [
    "critical",
    () => numberOf(6, (i) => call("secretsmanager", "GetSecretValue", { type: "Root", resource_h: secretH(i) })),
  ],
  SECRET_BURST: [
    "critical",
    () => numberOf(10, (i) => call("secretsmanager", "GetSecretValue", { type: "Root", resource_h: secretH(i) })),
  ],
  SECRET_READS_REFUSED: [
    "critical",
    () => numberOf(10, () => call("secretsmanager", "GetSecretValue", { type: "Root", error_code: "AccessDenied" })),
  ],
  INSTANCE_SECRET_HARVEST: ["critical", () => numberOf(5, () => call("ec2", "GetPasswordData", { type: "Root" }))],
  PARAMETER_PATH_DECRYPT: [
    "critical",
    () => numberOf(4, () => call("ssm", "GetParametersByPath", { type: "Root", request: { withDecryption: true } })),
  ],
} satisfies Record<StoreCode, Sample>;

function networkCalls() {
  const calls = (newNetworkEstate().events ?? []).filter(
    (e) => e.principal.arn_h === ALICE_H && e.event_name !== "GetSessionToken",
  );
  const [read, write] = calls.map((e) => ({ ...e, principal: { ...e.principal, mfa: !e.read_only } }));
  if (!read || !write) throw Error("Missing network activity");
  return numberOf(4, (i) =>
    i === 0 ? read : i === 1 ? write : { ...read, tid: clonedTid(i), principal: { ...read.principal, mfa: true } },
  );
}

const clonedTid = (i: number) => `t/a0000000-0000-4000-8000-${String(i).padStart(12, "0")}`;
type GroupedRule = "V-005" | "V-017a" | "V-018";

function withHistory(id: GroupedRule, locations: readonly Region[], events: EventRecord[]) {
  const scoped_history: Record<string, BehavioralAggregates> = {};
  const aggregates =
    id === "V-005"
      ? warmSigners(10)
      : id === "V-017a"
        ? BehavioralAggregates.parse(newNetworkEstate().aggregates)
        : warmStores(10);
  const template = structuredClone(aggregates);
  scoped_history[`${ACCOUNT}|${REGION}`] = template;
  for (const region of locations.slice(1)) {
    const history = structuredClone(template);
    for (const [date, day] of Object.entries(history.daily)) {
      day.drained = Object.fromEntries(Object.entries(day.drained).map(([k, n]) => [k.replace(REGION, region), n]));
      // Only the first Region has this caller's recorded signing volume.
      day.key_signer = {};
      day.principal_event = {};
      const previous = aggregates.daily[date];
      if (previous) aggregates.daily[date] = mergeDaily(previous, day);
    }
    scoped_history[`${ACCOUNT}|${region}`] = history;
  }
  return baseInput({
    events,
    aggregates,
    scoped_history,
    regions_by_account: { [ACCOUNT]: [...locations] },
    receipts: [
      ...(baseInput().receipts ?? []),
      ...locations.slice(1).map((region) => receipt("cloudtrail-events", { region })),
    ],
  });
}

function oppositeWindow(calls: EventRecord[], early: boolean): EventRecord[] {
  const offset = (early ? -1 : 1) * 2 * 3_600_000;
  return [...calls, ...calls.slice(0, 1)].map((e, i) => {
    const { error_code: error, ...call } = e;
    return {
      ...call,
      tid: clonedTid(i + 10),
      time: new Date(Date.parse(e.time) + offset).toISOString(),
      region: REGION,
      ...(error === undefined ? { error_code: "AccessDenied" } : {}),
      ...(e.event_name === "GetPublicKey" ? { resources: e.resources.map((r) => ({ ...r, arn_h: secretH(i) })) } : {}),
    };
  });
}

function partitions(id: GroupedRule, code: string, sample: Sample, counts = [1, 2, 3, 4]) {
  const [floor, make] = sample;
  return counts.flatMap((count) =>
    ["alone", "early", "late"].map((mix) => {
      const locations = regions.slice(0, count);
      const reference = () => make().map((e, i) => ({ ...e, region: locations[i % count] ?? REGION }));
      return {
        id,
        code,
        floor,
        name: `${code} across ${count} Regions with ${mix} outcome window`,
        input: () => {
          const calls = reference();
          return withHistory(
            id,
            locations,
            mix === "alone" ? calls : [...calls, ...oppositeWindow(calls, mix === "early")],
          );
        },
        reference: () => withHistory(id, locations, reference()),
      };
    }),
  );
}

const reviewCase = () =>
  numberOf(5, (i) =>
    call("secretsmanager", "ListSecrets", { type: "Root", region: i < 3 ? REGION : REGION2, time: minutesAgo(30) }),
  );
const reviewInput = () =>
  withHistory(
    "V-018",
    [REGION, REGION2],
    [
      ...numberOf(6, () =>
        call("ssm", "DescribeParameters", {
          type: "Root",
          region: REGION,
          error_code: "AccessDenied",
          time: minutesAgo(120),
        }),
      ),
      ...reviewCase(),
    ],
  );

export const groupedBursts = [
  ...signCodes.flatMap((code) => partitions("V-005", code, signing[code])),
  ...storeCodes.flatMap((code) =>
    partitions(
      "V-018",
      code,
      stores[code],
      logStoreCodes.has(code) || crossRegionStoreCodes.has(code) ? undefined : [1, 2],
    ),
  ),
  ...partitions("V-017a", REGIONAL_NETWORK_CHECK, ["critical", networkCalls]),
  {
    id: "V-018",
    code: "STORE_LISTING_NEW",
    floor: "critical",
    name: "five root ListSecrets calls across two Regions after six refused DescribeParameters calls",
    input: reviewInput,
    reference: () => withHistory("V-018", [REGION, REGION2], reviewCase()),
  } as const,
];
