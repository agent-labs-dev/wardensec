import type { EventRecord } from "../../model/index.js";
import type { RuleCtxInput } from "../ctx.js";
import { ACCOUNT, baseInput, event, REGION, REGION2, regionalInput } from "./estate.js";
import { flowEgressRecord, flowSourceRecord } from "./flow.js";
import { changeOf, keys } from "./V-006.js";
import { h32, orgRecords, POD_IDENTITY_ACTIONS, podIdentityRecord, roleRecord } from "./V-009.js";
import { flowReceipts, sweepEvents } from "./V-017.js";
import { ALICE_H, NEW_NET, warmAggregates } from "./V-017a.js";
import { configChangeEstate, poolSeedingEstate, walkAndBurstEstate } from "./V-020a.js";
import { call, computeHistory } from "./V-026.js";
import * as s3 from "./V-027.js";
import { postureRecord, v031Input } from "./V-031.js";

type Row = { id: string; name: string; input: () => RuleCtxInput };
const sample = (events: EventRecord[] | undefined, name: string) => {
  const e = events?.find((e) => e.event_name === name);
  if (!e) throw Error(`Missing ${name}`);
  return e;
};
const repeat = (e: EventRecord, n: number) => Array.from({ length: n }, () => ({ ...e, tid: event().tid }));
const flow = (evidence: RuleCtxInput["evidence"]) => baseInput({ receipts: flowReceipts(), evidence });
const logs = (events: EventRecord[]) => baseInput({ events });
const pool = (e: EventRecord, count: number, ip: EventRecord["src"]["ip_class"] = "org_egress") =>
  repeat({ ...e, src: { ...e.src, ip_class: ip } }, count);

export const thresholdRows: Row[] = [
  ...(["users", "password", "source"] as const).map((test) => ({
    id: "V-020a",
    name: `manual pool creation graded on ${test}`,
    input: () => {
      const estate = poolSeedingEstate().events;
      const events = pool(
        sample(estate, "AdminCreateUser"),
        test === "users" ? 3 : 1,
        test === "source" ? "tor_exit" : "org_egress",
      );
      if (test === "password") events.push(sample(estate, "AdminSetUserPassword"));
      return logs(events);
    },
  })),
  {
    id: "V-020a",
    name: "large pool listings and signups from an ordinary network",
    input: () => {
      const estate = walkAndBurstEstate().events;
      return logs([
        ...pool(sample(estate, "ListUsers"), 100),
        ...pool({ ...sample(estate, "SignUp"), error_code: undefined }, 25, "unknown"),
      ]);
    },
  },
  {
    id: "V-020a",
    name: "the pool is deleted from an ordinary network",
    input: () => logs([{ ...sample(configChangeEstate().events, "UpdateUserPool"), event_name: "DeleteUserPool" }]),
  },
  {
    id: "V-006",
    name: "a newly inventoried funds key beside a state-only change",
    input: () => {
      const [key] = keys();
      if (!key) throw Error("missing funds key");
      return baseInput({ evidence: [key], changes: [changeOf(key, "NEW")] });
    },
  },
  {
    id: "V-006",
    name: "the funds key state changes without a policy change",
    input: () => {
      const [key] = keys();
      if (!key) throw Error("missing funds key");
      return baseInput({ evidence: [key], changes: [changeOf(key, "CHANGED", "material.KeyState")] });
    },
  },
  ...[true, false].map((peers) => ({
    id: "V-017",
    name: peers ? "three listed peers with little traffic" : "one listed peer with heavy traffic",
    input: () =>
      flow([flowEgressRecord("worker", "known_bad", { peers_count: peers ? 3 : 1, bytes: peers ? 1024 : 2 ** 26 })]),
  })),
  {
    id: "V-017",
    name: "reads in ten Regions during a minute",
    input: () => {
      const [first] = sweepEvents({ writes: 0 });
      if (!first) throw Error("missing sweep event");
      return logs(repeat(first, 10).map((e, i) => ({ ...e, region: `us-test-${String.fromCharCode(97 + i)}-1` })));
    },
  },
  ...[true, false].map((hosts) => ({
    id: "V-017a",
    name: hosts ? "one scanner reaches three interfaces" : "three scanner addresses reach one interface",
    input: () =>
      flow(
        [0, 1, 2].map((i) =>
          flowSourceRecord(`host-${hosts ? i : 0}`, `source-${hosts ? 0 : i}`, {
            network: "scan",
            ports: 1200,
            refused_ports: 1200,
            flows: 1600,
            rejected: 1200,
          }),
        ),
      ),
  })),
  ...[true, false].map((hostile) => ({
    id: "V-017a",
    name: hostile ? "a hostile source hammers one SSH endpoint" : "one source hammers two SSH endpoints",
    input: () =>
      flow(
        (hostile ? [0] : [0, 1]).map((i) =>
          flowSourceRecord(`host-${i}`, "peer", {
            ports: 1,
            flows: 100,
            top_port: 22,
            src_class: hostile ? "known_bad" : "unknown",
          }),
        ),
      ),
  })),
  ...(
    [
      ["bad_credentials", 5],
      ["bad_credentials", 3],
      ["no_such_user", 1],
    ] as const
  ).map(([reason, n]) => ({
    id: "V-017a",
    name: `${n} unanswered logins with ${reason}`,
    input: () =>
      logs(
        repeat(
          event({
            source: "signin.amazonaws.com",
            name: "ConsoleLogin",
            ip_class: "unknown",
            request: { ConsoleLogin: "Failure", LoginFailure: reason },
          }),
          n,
        ),
      ),
  })),
  ...(["Root", "AssumedRole", "IAMUser"] as const).map((type) => ({
    id: "V-017a",
    name: `new network for a ${type} with its observed MFA state`,
    input: () =>
      regionalInput({
        aggregates: warmAggregates(10),
        events: [
          event({
            principal_h: ALICE_H,
            type,
            mfa: type === "IAMUser",
            read_only: true,
            ip_class: "unknown",
            net_h: NEW_NET,
            name: "ListBuckets",
            source: "s3.amazonaws.com",
          }),
        ],
      }),
  })),
  {
    id: "V-017a",
    name: "twenty refused external calls to one API",
    input: () => logs(repeat(event({ in_org: false, error_code: "AccessDenied" }), 20)),
  },
  ...[3, 5].map((count) => ({
    id: "V-017a",
    name: `identity burst with ${count} distinct denied calls`,
    input: () =>
      logs(
        ["CreateRole", "DeleteRole", "CreateUser", "DeleteUser", "CreatePolicy"]
          .slice(0, count)
          .map((name) => event({ name, error_code: "AccessDenied", ip_class: count === 5 ? "org_egress" : "unknown" })),
      ),
  })),
  {
    id: "V-017a",
    name: "a hostile address signs in without a separate write",
    input: () =>
      logs([
        event({
          name: "ConsoleLogin",
          source: "signin.amazonaws.com",
          request: { ConsoleLogin: "Success" },
          ip_class: "tor_exit",
          read_only: true,
        }),
      ]),
  },
  {
    id: "V-017a",
    name: "five principals perform equal numbers of reads from one network",
    input: () =>
      logs(
        Array.from({ length: 5 }, (_, i) =>
          repeat(
            event({
              principal_h: String(i + 1).repeat(32),
              ip_class: "unknown",
              net_h: NEW_NET,
              read_only: true,
              name: "ListBuckets",
              source: "s3.amazonaws.com",
            }),
            3,
          ),
        ).flat(),
      ),
  },
  {
    id: "V-025",
    name: "an overrun with an unverified streak",
    input: () =>
      baseInput({ self: { signals: [{ code: "SWEEP_OVERRUN", account: ACCOUNT, facts: { streak: "3" } }] } }),
  },
  {
    id: "V-026",
    name: "two successful model requests do not launch a fleet",
    input: () =>
      baseInput({
        scoped_history: computeHistory(REGION2),
        events: [REGION, REGION2].map((region) => call("bedrock", "CreateFoundationModelAgreement", { region })),
      }),
  },
  ...[true, false].map((hostile) => ({
    id: "V-027",
    name: hostile ? "root modifies an ordinary bucket" : "many customer-key writes and sensitive reads",
    input: () =>
      baseInput({
        receipts: s3.streamReceipts(),
        evidence: [s3.dataTrail()],
        event_families: s3.objectDataRead(),
        policy: { sensitive_buckets_h: [s3.SENSITIVE_H] },
        events: hostile
          ? [
              s3.expireObjects(s3.minutesAgo(5), s3.DATA_H, 1, { type: "Root" }),
              s3.sseCWrite(s3.minutesAgo(5), s3.DATA_H, { type: "Root" }),
              s3.deleteObjects(s3.minutesAgo(5), 1000, s3.DATA_H, { type: "Root" }),
            ]
          : [...repeat(s3.sseCWrite(s3.minutesAgo(5)), 100), ...s3.getObjects(30, 10000, s3.SENSITIVE_H)],
      }),
  })),
  ...(["hostPid", "hostIpc"] as const).map((field) => ({
    id: "V-031",
    name: `a workload uses only ${field}`,
    input: () => v031Input([postureRecord("k8s.workload", "host", { [field]: true })]),
  })),
  {
    id: "V-017",
    name: "one write among calls in ten Regions during a minute",
    input: () => {
      const [first] = sweepEvents({ writes: 1 });
      if (!first) throw Error("missing sweep event");
      return logs(
        repeat(first, 10).map((e, i) => ({
          ...e,
          read_only: i > 0,
          region: `us-test-${String.fromCharCode(97 + i)}-1`,
        })),
      );
    },
  },
  {
    id: "V-009",
    name: "any principal of the organization that was read",
    input: () =>
      baseInput({
        evidence: [
          ...orgRecords(),
          roleRecord("shared", [
            { any: true, condition: [{ op: "StringEquals", key: "aws:PrincipalOrgID", values: [h32("o-example")] }] },
          ]),
        ],
      }),
  },
  {
    id: "V-009",
    name: "an unprivileged role an association binds to a pod",
    input: () =>
      baseInput({
        evidence: [
          ...orgRecords(),
          roleRecord("worker", [{ action: POD_IDENTITY_ACTIONS, service: ["pods.eks.amazonaws.com"] }]),
          podIdentityRecord("worker"),
        ],
      }),
  },
];
