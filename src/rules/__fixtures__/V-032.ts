// V-032 scenarios for src/rules/core/V-032.test.ts and the generated fixtures/rules/V-032/* files. Events are shaped
// as normalise/events.ts emits them (instances as display handles, `instanceIds.count` and `userData.count` as
// counts); every id is a keyed hash derived from a label. Nothing here names a real estate.
import type { z } from "zod";
import type { EventRecord, KeyedHash } from "../../model/index.js";
import { sha256Hex } from "../../model/index.js";
import type { RuleFixture } from "../fixtures.js";
import { baseInput, type EventOpts, event, healthyReceipts, NOW, receipt } from "./estate.js";

export function h(label: string): KeyedHash {
  return sha256Hex(label).slice(0, 32);
}
export const OPERATOR_H = h("arn:operator");
export const OUTSIDER_H = h("arn:outsider");
export const DEPLOYER_H = h("arn:deployer");

const NOW_MS = Date.parse(NOW);
export const minutesAgo = (m: number): string => new Date(NOW_MS - m * 60_000).toISOString();

export function hostCall(source: string, name: string, at: string, opts: EventOpts = {}): EventRecord {
  return event({
    time: at,
    source,
    name,
    principal_h: OPERATOR_H,
    type: "AssumedRole",
    mfa: true,
    ...opts,
  });
}

export const sendCommand = (at: string, instances = 2, opts: EventOpts = {}): EventRecord =>
  hostCall("ssm.amazonaws.com", "SendCommand", at, {
    request: { "instanceIds.count": instances, documentName: "res-31" },
    ...opts,
  });
export const startSession = (at: string, opts: EventOpts = {}): EventRecord =>
  hostCall("ssm.amazonaws.com", "StartSession", at, { request: { target: "res-32" }, ...opts });
export const pushKey = (at: string, serial = false, opts: EventOpts = {}): EventRecord =>
  hostCall("ec2-instance-connect.amazonaws.com", serial ? "SendSerialConsoleSSHPublicKey" : "SendSSHPublicKey", at, {
    request: { instanceId: "res-33" },
    ...opts,
  });
export const userData = (at: string, form: "value" | "attribute" = "value", opts: EventOpts = {}): EventRecord =>
  hostCall("ec2.amazonaws.com", "ModifyInstanceAttribute", at, {
    request:
      form === "value"
        ? { instanceId: "res-34", "userData.count": 1 }
        : { instanceId: "res-34", attribute: "userData" },
    ...opts,
  });
export const enableSerial = (at: string, opts: EventOpts = {}): EventRecord =>
  hostCall("ec2.amazonaws.com", "EnableSerialConsoleAccess", at, opts);

export function operatorDay(): EventRecord[] {
  return [
    sendCommand(minutesAgo(120)),
    sendCommand(minutesAgo(110), 3),
    startSession(minutesAgo(100)),
    pushKey(minutesAgo(90)),
    pushKey(minutesAgo(80), false, { principal_h: OUTSIDER_H, in_org: false, principal_account: "999988887777" }),
  ];
}

export function bootAndSerial(): EventRecord[] {
  return [
    userData(minutesAgo(60)),
    userData(minutesAgo(50), "attribute"),
    enableSerial(minutesAgo(40)),
    pushKey(minutesAgo(30), true),
  ];
}

// A deploy on the signed deployer list (run/event-policy.ts): each step carries the signed match beside is_deployer.
export function deployerPipeline(): EventRecord[] {
  const deployer = { principal_h: DEPLOYER_H, is_deployer: true };
  const signed = (e: EventRecord): EventRecord => ({ ...e, request: { ...e.request, signed_deployer: "matched" } });
  return [
    sendCommand(minutesAgo(70), 6, deployer),
    pushKey(minutesAgo(65), false, deployer),
    userData(minutesAgo(60), "value", deployer),
  ].map(signed);
}

export function quietDay(): EventRecord[] {
  return [
    // The deployer identity runs its own commands.
    sendCommand(minutesAgo(100), 4, { principal_h: DEPLOYER_H, is_deployer: true }),
    // State Manager acting for an association.
    sendCommand(minutesAgo(90), 1, { type: "AWSService", principal_h: h("ssm.amazonaws.com") }),
    // Refused calls run nothing.
    startSession(minutesAgo(80), { error_code: "AccessDenied" }),
    // An instance-type change is not host execution.
    hostCall("ec2.amazonaws.com", "ModifyInstanceAttribute", minutesAgo(70), {
      request: { instanceId: "res-34", attribute: "instanceType" },
    }),
  ];
}

export interface NamedFixture {
  path: string;
  fixture: z.input<typeof RuleFixture>;
}

export const V032_FIXTURES: readonly NamedFixture[] = [
  {
    path: "fixtures/rules/V-032/pos/commands-sessions-and-keys.json",
    fixture: {
      name: "an operator runs commands, opens a session and pushes a key; an outside principal pushes a key",
      rule_id: "V-032",
      kind: "positive",
      input: baseInput({ events: operatorDay() }),
      expect: {
        findings: 4,
        codes: ["RUN_COMMAND", "SHELL_SESSION", "SSH_KEY_PUSHED"],
        severities: { RUN_COMMAND: "high", SHELL_SESSION: "high" },
        facts: [{ code: "RUN_COMMAND", calls: 2, targets: 5 }],
        titles: [
          "Command run on hosts through SSM",
          "Interactive shell session opened on a host through SSM",
          "SSH key pushed to a host through EC2 Instance Connect",
        ],
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-032/pos/user-data-and-serial-console.json",
    fixture: {
      name: "user data rewritten twice, the serial console enabled and a key pushed to it",
      rule_id: "V-032",
      kind: "positive",
      input: baseInput({ events: bootAndSerial() }),
      expect: {
        findings: 3,
        codes: ["USER_DATA_CHANGED", "SERIAL_CONSOLE_ENABLED", "SERIAL_CONSOLE_KEY"],
        severities: { USER_DATA_CHANGED: "high", SERIAL_CONSOLE_ENABLED: "high", SERIAL_CONSOLE_KEY: "critical" },
        facts: [{ code: "USER_DATA_CHANGED", calls: 2, targets: 2 }],
        unobserved: false,
      },
    },
  },
  {
    path: "fixtures/rules/V-032/neg/deployer-service-and-denied.json",
    fixture: {
      name: "the deployer's commands, an AWS service's command, a refused session and an instance-type change",
      rule_id: "V-032",
      kind: "negative",
      input: baseInput({ events: quietDay() }),
      expect: { findings: 0, unobserved: false },
    },
  },
  {
    path: "fixtures/rules/V-032/empty/events-receipt-failed.json",
    fixture: {
      name: "the cloudtrail-events receipt failed",
      rule_id: "V-032",
      kind: "empty",
      input: baseInput({
        events: operatorDay(),
        receipts: [
          ...healthyReceipts().filter((r) => r.collector !== "cloudtrail-events"),
          receipt("cloudtrail-events", { status: "FAILED", reason: "AccessDenied" }),
        ],
      }),
      expect: { findings: 0, unobserved: true },
    },
  },
  {
    path: "fixtures/rules/V-032/neg/signed-deployer-pipeline.json",
    fixture: {
      name: "a signed deploy pipeline runs SSM, pushes an Instance Connect key and rewrites user data",
      rule_id: "V-032",
      kind: "negative",
      input: baseInput({ events: deployerPipeline() }),
      expect: { findings: 0, unobserved: false },
    },
  },
];
