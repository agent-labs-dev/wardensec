import type { HardenView, LiveSnapshot } from "../model/cases.js";
import { estate, say } from "../model/cases.js";
import { DemoScenario } from "./scenarios.js";

// a snapshot with HARDEN's rows on it, for the Harden page and the sign flow's tests.

export async function baseSnapshot(): Promise<LiveSnapshot> {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario("quiet", { wall: () => wall });
  wall = sc.clock.start + 200_000;
  return structuredClone(await sc.snapshot());
}

const ID = (c: string): HardenView["id"] => c.repeat(64) as HardenView["id"];

export function suppressionRow(findings: readonly string[], over: Partial<HardenView> = {}): HardenView {
  return {
    id: ID("a"),
    kind: "suppression",
    findings: [...findings] as HardenView["findings"],
    why: [
      say`This network was used on ${"22"} of ${"30"} days.`,
      say`The build role ${estate("ci-deploy")} signs in from it.`,
    ],
    refuter: "checked",
    counter: [],
    requires_counter_ack: false,
    rule: "V-013a",
    subject: estate("ci-deploy"),
    expires_days: 7,
    setting: null,
    value: null,
    replay_count: null,
    fix: null,
    ...over,
  };
}

export const contested = (findings: readonly string[], over: Partial<HardenView> = {}): HardenView =>
  suppressionRow(findings, {
    id: ID("b"),
    refuter: "contested",
    counter: ["first_use", "query"],
    requires_counter_ack: true,
    ...over,
  });

export const tighten = (over: Partial<HardenView> = {}): HardenView => ({
  id: ID("c"),
  kind: "rule.tighten",
  findings: [],
  why: [say`Three findings sat in shadow for ${"30"} days before they were raised.`],
  refuter: "not_checked",
  counter: [],
  requires_counter_ack: false,
  rule: "V-013a",
  subject: null,
  expires_days: null,
  setting: "rules.shadow_days",
  value: 3,
  replay_count: 2,
  fix: null,
  ...over,
});

export const fix = (findings: readonly string[], over: Partial<HardenView> = {}): HardenView => ({
  id: ID("d"),
  kind: "posture.fix",
  findings: [...findings] as HardenView["findings"],
  why: [say`The bucket ${estate("exports-prod")} is readable by anyone with the link.`],
  refuter: "not_checked",
  counter: [],
  requires_counter_ack: false,
  rule: "V-013a",
  subject: null,
  expires_days: null,
  setting: null,
  value: null,
  replay_count: null,
  fix: say`Turn on Block Public Access for ${estate("exports-prod")}.`,
  ...over,
});

export async function withHarden(
  rows: readonly HardenView[],
  state?: LiveSnapshot["agent"]["state"],
): Promise<LiveSnapshot> {
  const s = await baseSnapshot();
  s.harden = [...rows];
  if (state !== undefined) s.agent = { ...s.agent, state };
  return s;
}
