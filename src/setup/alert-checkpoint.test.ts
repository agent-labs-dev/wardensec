import { describe, expect, it } from "vitest";
import {
  CONFIRM_TOPIC_NAME,
  GLOBAL_PAGER_TOPIC_NAME,
  NOTICE_TOPIC_NAME,
  PAGER_TOPIC_NAME,
} from "../cli/defend-confirm.js";
import { WindowWorld } from "../install/__fixtures__/deploy-window.js";
import { regionalWindow } from "../install/__fixtures__/regional-window.js";
import { AwsCallError } from "../install/aws-call.js";
import { callerWindowPort } from "../install/deploy-window-caller.js";
import { ExitCode } from "../model/exit.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { ACT, ACT_RECORD } from "./act-record.js";
import { alertWindowReader, deployGrantReadback, goAlertCheckpoint } from "./alert-readback.js";
import {
  ALERT_CHECKPOINT_ACTS,
  ALERT_CHECKPOINT_WAIT,
  ALERT_DEPENDENCY_GRAPH,
  ALERT_ROUTE_DEPENDENCIES,
  ALERT_STEPS,
  type AlertGraphNode,
  type AlertTopicName,
  DEFEND_ALERT_GATE_ACTS,
  type DeployGrantReadback,
  parseAlertConfirmationInput,
  scrubConfirmationLinks,
  scrubConfirmationText,
  topicForAlertStep,
  waitForAlertCheckpoint,
} from "./alert-routes.js";
import type { SetupAws } from "./aws.js";
import { GO_ACTS } from "./go-plan.js";
import { SetupHeldSession } from "./held-session.js";
import { ECS_IN_PLACE_OF } from "./hosting-view.js";

const region = "eu-central-1";
const account = "111122223333";
const at = { partition: "aws", region, account };
const owner = "owner@example.test";
const alerts = "pager@example.test";
const answers = { firstOperatorEmail: owner, alertEmail: alerts };
const id = "11111111-1111-4111-8111-111111111111";
const resume = "warden setup go --plan-sha abc";
const arnOf = (topic: AlertTopicName) =>
  `arn:aws:sns:${topic === GLOBAL_PAGER_TOPIC_NAME ? "us-east-1" : region}:${account}:${topic}`;
const token = "ab".repeat(64);

function clock(start = Date.parse("2026-12-08T08:00:00Z")) {
  let current = start;
  const waits: number[] = [];
  return {
    now: () => current,
    sleep: (ms: number) => {
      waits.push(ms);
      current += ms;
      return Promise.resolve();
    },
    waits,
  };
}

type Route = "pending" | "confirmed" | "mismatch" | "denied" | "throttled";

/** SNS as setup reads it: each topic's state comes from `state()` at the moment of the read. */
function sns(state: (topic: AlertTopicName) => Route) {
  const reads: string[] = [];
  const aws = {
    call: (_s: string, _a: string, input: { TopicArn: string }) => {
      const topic = input.TopicArn.split(":").pop() as AlertTopicName;
      reads.push(topic);
      const now = state(topic);
      if (now === "denied")
        return Promise.reject(new AwsCallError("sns", "ListSubscriptionsByTopic", "AccessDenied", 403));
      if (now === "throttled")
        return Promise.reject(
          new AwsCallError("sns", "ListSubscriptionsByTopic", "Throttling", 400, undefined, null, null, {
            attempts: 10,
            elapsedMs: 0,
          }),
        );
      const endpoints = topic === GLOBAL_PAGER_TOPIC_NAME || topic === PAGER_TOPIC_NAME ? [alerts] : [owner];
      return Promise.resolve({
        Subscriptions: endpoints.map((endpoint) => ({
          Protocol: "email",
          Endpoint: now === "mismatch" ? "stranger@example.test" : endpoint,
          SubscriptionArn: now === "pending" ? "PendingConfirmation" : `${input.TopicArn}:${id}`,
        })),
      });
    },
  } as unknown as SetupAws;
  return { aws, reads };
}

/** The deploy role as the window leaves it: `attached` holds the grants attached right now, with a timeline. */
function deployRole() {
  const policyArns = [1, 2, 3, 4, 5, 6].map((n) => `arn:aws:iam::${account}:policy/Wardensec-Deploy-${n}`);
  const attached = new Set<string>();
  const reads: number[] = [];
  return {
    attached,
    reads,
    window: {
      policyArns,
      attachedPolicies: () => {
        reads.push(attached.size);
        return Promise.resolve([...attached, `arn:aws:iam::${account}:policy/SomethingElse`]);
      },
    },
  };
}

const closed = (): Promise<DeployGrantReadback> => Promise.resolve({ closed: true, access: true });

describe("A1: the written alert dependency graph", () => {
  it("every topic: its creator runs before every act that waits for it, and no act both waits and goes on without it", () => {
    const order = (act: string) => ACT_RECORD.findIndex((entry) => entry.id === act);
    for (const [topic, node] of Object.entries(ALERT_DEPENDENCY_GRAPH) as [AlertTopicName, AlertGraphNode][]) {
      expect(order(node.createdBy), topic).toBeGreaterThanOrEqual(0);
      expect(node.confirmedBefore.length, topic).toBeGreaterThan(0);
      for (const act of node.confirmedBefore) {
        expect(order(act), `${topic} before ${act}`).toBeGreaterThanOrEqual(order(node.createdBy));
        expect(node.independentActs, `${topic} ${act}`).not.toContain(act);
        expect(ALERT_CHECKPOINT_ACTS.has(act) || DEFEND_ALERT_GATE_ACTS.has(act), act).toBe(true);
      }
      for (const act of node.independentActs) expect(order(act) >= 0 || act === "A09" || act === "A10b").toBe(true);
      expect(node).toMatchObject(ALERT_ROUTE_DEPENDENCIES[topic]);
    }
    // Setup's three routes are each created by one of the acts that observe them, and all wait at the workload start.
    for (const step of ALERT_STEPS) {
      const topic = topicForAlertStep(step);
      expect(ALERT_DEPENDENCY_GRAPH[topic].createdBy).toBe(step);
      for (const act of ALERT_CHECKPOINT_ACTS) expect(ALERT_DEPENDENCY_GRAPH[topic].confirmedBefore).toContain(act);
    }
    expect(ALERT_DEPENDENCY_GRAPH[CONFIRM_TOPIC_NAME].confirmedBefore).toEqual([
      ACT.defend,
      ACT.defendHands,
      ACT.defendClusters,
    ]);
  });

  it.each(["eks", "ecs"] as const)(
    "a %s go run holds exactly one checkpoint, after every route's creator",
    (hosting) => {
      const acts = hosting === "ecs" ? GO_ACTS.map((act) => ECS_IN_PLACE_OF[act] ?? act) : [...GO_ACTS];
      const checkpoints = acts.filter((act) => ALERT_CHECKPOINT_ACTS.has(act));
      expect(checkpoints).toHaveLength(1);
      const at = acts.indexOf(checkpoints[0] as (typeof acts)[number]);
      for (const step of ALERT_STEPS) expect(acts.indexOf(step as (typeof acts)[number])).toBeLessThan(at);
    },
  );
});

describe("A1: waitForAlertCheckpoint, the run's one wait for a person", () => {
  const base = (over: {
    state: (topic: AlertTopicName) => Route;
    deployGrant?: () => Promise<DeployGrantReadback>;
  }) => {
    const c = clock();
    const s = sns(over.state);
    const said: string[][] = [];
    return {
      c,
      s,
      said,
      input: {
        at,
        aws: s.aws,
        answers,
        resume,
        deployGrant: over.deployGrant ?? closed,
        say: (lines: readonly string[]) => void said.push([...lines]),
        now: c.now,
        sleep: c.sleep,
      },
    };
  };

  it("passes at once, reading nothing else and waiting for nothing, when every route reads back confirmed", async () => {
    let grantReads = 0;
    const t = base({
      state: () => "confirmed",
      deployGrant: () => {
        grantReads += 1;
        return closed();
      },
    });
    const out = await waitForAlertCheckpoint(t.input);
    expect(out).toMatchObject({ state: "confirmed", polls: 0, waited: false });
    expect(grantReads).toBe(0);
    expect(t.c.waits).toEqual([]);
    expect(t.said).toEqual([]);
  });

  it("asks once, keeps the same run waiting, and goes on within one poll of the person's click", async () => {
    let confirmedAt = Number.POSITIVE_INFINITY;
    const t = base({ state: () => (t.c.now() >= confirmedAt ? "confirmed" : "pending") });
    confirmedAt = t.c.now() + 4 * 60_000 + 1;
    const out = await waitForAlertCheckpoint(t.input);
    expect(out.state).toBe("confirmed");
    expect(out.waited).toBe(true);
    // 120 s after the check the run is still in this wait, and it continues within 60 s of the confirmation.
    expect(t.c.waits.every((ms) => ms <= 5_000)).toBe(true);
    expect(out.waitedMs).toBeGreaterThan(120_000);
    expect(out.waitedMs - (confirmedAt - Date.parse("2026-12-08T08:00:00Z"))).toBeLessThanOrEqual(60_000);
    const text = t.said.flat().join("\n");
    expect(text.match(/Waiting for/g)).toHaveLength(1);
    expect(text).toContain(`  ${PAGER_TOPIC_NAME} (${region}): ${alerts}`);
    expect(text).toContain(`  ${NOTICE_TOPIC_NAME} (${region}): ${owner}`);
    expect(text).toContain(`  ${GLOBAL_PAGER_TOPIC_NAME} (us-east-1): ${alerts}`);
    expect(text).toContain("choose Confirm subscription; the run sees it and goes on");
    expect(text).toContain("warden alerts confirm --url-file <file>");
    expect(text).toContain("Alert delivery confirmed; continuing.");
    expect(text).not.toContain("ALERTS_UNCONFIRMED");
  });

  it("never waits for a person while a deploy grant is attached or the role cannot be read back", async () => {
    for (const grant of [
      () => Promise.resolve<DeployGrantReadback>({ closed: false, why: "1 Wardensec-Deploy policy is attached" }),
      () => Promise.reject(new Error("AccessDenied")),
    ]) {
      const t = base({ state: () => "pending", deployGrant: grant });
      const out = await waitForAlertCheckpoint(t.input);
      expect(out.state).toBe("stopped");
      expect(out.waited).toBe(false);
      expect(t.c.waits).toEqual([]);
      if (out.state !== "stopped") throw new Error("unreachable");
      expect(out.code).toBe(ExitCode.CONFIG_INVALID);
      expect(out.stop).toContain("ALERTS_UNCONFIRMED");
      expect(out.stop).toContain("could not be read back closed");
      expect(out.stop).toContain(`Next:\n  ${resume}`);
      expect(out.stop.replace(/\s+/g, " ")).toContain(
        "Setup did not wait, because the deploy window was not read back closed.",
      );
      expect(out.stop).not.toContain("window read back closed.");
    }
  });

  it.each([
    ["AccessDenied", 403, "Ask your AWS administrator"],
    ["Throttling", 429, "Wait for AWS to respond again"],
  ])("explains %s when reading the deploy window without exposing the provider message", async (code, status, next) => {
    const error = new AwsCallError("iam", "ListAttachedRolePolicies", code, status, "provider detail");
    const t = base({ state: () => "pending", deployGrant: () => Promise.reject(error) });
    const out = await waitForAlertCheckpoint(t.input);
    expect(out).toMatchObject({ state: "stopped", waited: false });
    if (out.state !== "stopped") throw new Error("expected a stop");
    expect(out.stop.replace(/\s+/g, " ")).toContain(`iam:ListAttachedRolePolicies (HTTP ${status}, ${code})`);
    expect(out.stop.replace(/\s+/g, " ")).toContain(next);
    expect(out.stop).not.toContain("provider detail");
  });

  it("uses the session outcome when the deploy-window read sees an expired session", async () => {
    const error = new AwsCallError("iam", "ListAttachedRolePolicies", "ExpiredToken", 403);
    const t = base({ state: () => "pending", deployGrant: () => Promise.reject(error) });
    expect(await waitForAlertCheckpoint(t.input)).toMatchObject({ state: "session", waited: false, polls: 0 });
    expect(t.said.flat().join(" ")).toContain("session expired while checking the deploy window");
    expect(t.c.waits).toEqual([]);
  });

  it("ends the wait at its bound with each topic's exact status and the resume command, the window closed", async () => {
    const t = base({ state: (topic) => (topic === NOTICE_TOPIC_NAME ? "confirmed" : "pending") });
    const out = await waitForAlertCheckpoint(t.input);
    if (out.state !== "stopped") throw new Error("expected a stop");
    expect(out.polls).toBe(ALERT_CHECKPOINT_WAIT.maxMs / ALERT_CHECKPOINT_WAIT.pollMs);
    expect(out.waitedMs).toBe(ALERT_CHECKPOINT_WAIT.maxMs);
    expect(out.code).toBe(ExitCode.CONFIG_INVALID);
    const stop = out.stop.replace(/\n(?!Next:| {2})/g, " ");
    expect(stop).toContain("Alert delivery was not confirmed within 30 min, so Warden has not started.");
    expect(stop).toContain(
      `${PAGER_TOPIC_NAME}: 0 confirmed email subscriptions, 1 awaiting confirmation. Inbox: ${alerts}.`,
    );
    expect(stop).toContain(`${NOTICE_TOPIC_NAME}: 1 confirmed email subscription, 0 awaiting confirmation.`);
    expect(stop).toContain("Nothing that pages has started, and the deploy window read back closed.");
    expect(stop).not.toContain("the run sees it and goes on");
    expect(out.stop).toContain(`Next:\n  ${resume}`);
  });

  it("is bounded by poll count even when the clock does not move, and by the session's end", async () => {
    const t = base({ state: () => "pending" });
    const frozen = await waitForAlertCheckpoint({ ...t.input, now: () => 0, sleep: () => Promise.resolve() });
    expect(frozen).toMatchObject({
      state: "stopped",
      polls: ALERT_CHECKPOINT_WAIT.maxMs / ALERT_CHECKPOINT_WAIT.pollMs,
    });
    // The session's end is not the bound: the run hands over to a fresh session, which waits again.
    const s = base({ state: () => "pending" });
    const ending = await waitForAlertCheckpoint({ ...s.input, deadlineMs: s.c.now() + 5 * 60_000 });
    expect(ending).toMatchObject({ state: "session", waited: true });
    expect(s.c.now()).toBeLessThanOrEqual(Date.parse("2026-12-08T08:05:00Z"));
    const text = s.said.flat().join("\n");
    expect(text).toContain("up to 5 min in this session");
    expect(text).toContain("setup needs a fresh session, which waits again");
  });

  it("one failure at every step: mismatch and a permanent denial stop at once; throttling keeps polling", async () => {
    const mismatch = base({ state: (topic) => (topic === PAGER_TOPIC_NAME ? "mismatch" : "pending") });
    const m = await waitForAlertCheckpoint(mismatch.input);
    expect(m).toMatchObject({ state: "stopped", waited: false });
    expect(mismatch.c.waits).toEqual([]);
    if (m.state === "stopped") expect(m.stop).toContain("confirmed recipient mismatch");

    const denied = base({ state: (topic) => (topic === GLOBAL_PAGER_TOPIC_NAME ? "denied" : "pending") });
    const d = await waitForAlertCheckpoint(denied.input);
    expect(d).toMatchObject({ state: "stopped", waited: false });
    if (d.state === "stopped") {
      expect(d.stop.replace(/\s+/g, " ")).toContain("subscription read failed (access, AccessDenied");
      expect(d.stop).toContain(`Next:\n  ${resume}`);
    }

    let reads = 0;
    const throttled = base({
      state: (topic) => {
        if (topic !== PAGER_TOPIC_NAME) return "confirmed";
        reads += 1;
        return reads < 3 ? "throttled" : "confirmed";
      },
    });
    const ok = await waitForAlertCheckpoint(throttled.input);
    expect(ok).toMatchObject({ state: "confirmed", waited: true });

    const late = base({
      state: (topic) => (topic === PAGER_TOPIC_NAME && late.c.waits.length > 1 ? "mismatch" : "pending"),
    });
    const l = await waitForAlertCheckpoint(late.input);
    expect(l).toMatchObject({ state: "stopped", waited: true, polls: 2 });
  });

  it("reads the deploy role back from the window: only Warden's own deploy grants count, and a failed read is never closed", async () => {
    const role = deployRole();
    expect(await deployGrantReadback(role.window)).toEqual({ closed: true, access: true });
    role.attached.add(role.window.policyArns[2] as string);
    expect(await deployGrantReadback(role.window)).toEqual({
      closed: false,
      why: "1 Wardensec-Deploy policy is attached",
    });
    role.attached.clear();
    // An ECS window attaches the ECS set, which policyArns does not list: it counts as attached all the same.
    role.attached.add(`arn:aws:iam::${account}:policy/Wardensec-Deploy-Ecs-3`);
    expect(await deployGrantReadback(role.window)).toEqual({
      closed: false,
      why: "1 Wardensec-Deploy policy is attached",
    });
    // A session with no window port holds no grant: the wait may go on, and its stop says so plainly.
    expect(await deployGrantReadback(undefined)).toEqual({ closed: true, access: false });
    await expect(
      deployGrantReadback({ policyArns: [], attachedPolicies: () => Promise.reject(new Error("denied")) }),
    ).rejects.toThrow();
  });

  it("holds an unreadable generation or missing serial reader and selects the legacy reader only for generation one", async () => {
    const world = new WindowWorld(account);
    const legacy = world.port();
    const serial = { ...world.port(), roleGeneration: "2" as const };
    await expect(alertWindowReader(undefined, legacy, serial, async () => null)()).rejects.toThrow(
      "could not be verified",
    );
    for (const reader of [undefined, legacy])
      await expect(alertWindowReader(undefined, legacy, reader, async () => "V2")()).rejects.toThrow(
        "could not be verified",
      );
    expect(await alertWindowReader(undefined, legacy, serial, async () => undefined)()).toBe(legacy);
  });

  it.each(["active", "resumed"])("reads the approved V2 role before waiting for mail (%s)", async (state) => {
    const world = new WindowWorld(account);
    const serial = await regionalWindow(world, "abcd2345", region);
    const held = new SetupHeldSession("a".repeat(64), "abcd2345", () => world.nowMs, world.nowMs + 3_600_000);
    const roles: string[] = [];
    const admin = recordingAws({
      "iam:ListAttachedRolePolicies": ({ RoleName }) => {
        roles.push(String(RoleName));
        if (RoleName !== "Wardensec-DeployV2")
          throw new AwsCallError("iam", "ListAttachedRolePolicies", "NoSuchEntity", 404);
        expect(held.active).toBe(false);
        return { AttachedPolicies: [...world.attached].map((PolicyArn) => ({ PolicyArn })), IsTruncated: false };
      },
      "iam:ListRoleTags": () => ({ Tags: [...world.tags].map(([Key, Value]) => ({ Key, Value })), IsTruncated: false }),
      "cloudformation:DescribeStacks": () => ({
        Stacks: [{ StackId: "wardensec-base", Parameters: [{ ParameterKey: "Hosting", ParameterValue: "ecs" }] }],
      }),
    });
    const legacy = callerWindowPort({ ...at, aws: admin });
    const v2 = callerWindowPort({ ...at, aws: admin, roleGeneration: "2" });
    if (state === "active") {
      expect((await held.acquire(serial.window, 60_000)).ok).toBe(true);
    }
    const active = held.readback;
    const reader = alertWindowReader(active && { ...active, attachedPolicies: v2.attachedPolicies }, legacy, v2, () => {
      if (state === "active") throw new Error("lost the live writer");
      return Promise.resolve("V2");
    });
    const c = clock();
    const result = await goAlertCheckpoint(
      ACT.ecsDeploy,
      {
        step: ACT.ecsDeploy,
        answers,
        at,
        retryCommand: resume,
        now: c.now,
        aws: sns(() => (c.waits.length ? "confirmed" : "pending")).aws,
        sleep: async (ms) => {
          expect(held.active).toBe(false);
          expect(world.leases()).toHaveLength(0);
          expect(roles).toEqual(["Wardensec-DeployV2"]);
          await c.sleep(ms);
        },
      },
      reader,
      () => undefined,
      () => undefined,
      undefined,
      () => held.finish(),
    );
    expect(result).toBe(true);
    expect(c.waits.length).toBeGreaterThan(0);
    expect(roles).toEqual(["Wardensec-DeployV2"]);
  });

  it("goAlertCheckpoint waits only before the workload start and prints its stop on the screen and in the log", async () => {
    const role = deployRole();
    const log: string[] = [];
    const screen: string[] = [];
    const c = clock();
    const input = {
      step: ACT.deploy,
      answers,
      at,
      aws: sns(() => "pending").aws,
      retryCommand: resume,
      now: c.now,
      sleep: c.sleep,
    };
    for (const act of ["A02", "A06", "A07", "A10", "A10b", "A11 close"])
      expect(
        await goAlertCheckpoint(
          act,
          input,
          role.window,
          (t) => log.push(t),
          (l) => screen.push(...l),
        ),
      ).toBe(true);
    expect(c.waits).toEqual([]);
    role.attached.add(role.window.policyArns[0] as string);
    const held = await goAlertCheckpoint(
      ACT.ecsDeploy,
      input,
      role.window,
      (t) => log.push(t),
      (l) => screen.push(...l),
    );
    expect(c.waits).toEqual([]);
    // The stop is returned whole for the run's own stop screen, never printed here as well.
    expect(held).toMatchObject({ code: "ALERTS_UNCONFIRMED", next: resume });
    expect(typeof held === "object" ? held.cause : "").toContain("1 Wardensec-Deploy policy is attached");
    expect(screen.join("\n")).not.toContain("ALERTS_UNCONFIRMED");
  });
});

describe("A2: confirmation links bound to this install's topics and approved addresses", () => {
  const link = (topic: AlertTopicName, extra = "", path = "/confirmation.html") => {
    const host = topic === GLOBAL_PAGER_TOPIC_NAME ? "us-east-1" : region;
    return `https://sns.${host}.amazonaws.com${path}?TopicArn=${encodeURIComponent(arnOf(topic))}&Token=${token}${extra}`;
  };

  it("accepts each topic's approved address and the query form, binding each link to its topic", () => {
    const parsed = parseAlertConfirmationInput(
      [
        link(PAGER_TOPIC_NAME, `&Endpoint=${encodeURIComponent(alerts)}`),
        link(PAGER_TOPIC_NAME, `&Endpoint=${encodeURIComponent(owner)}`),
        link(NOTICE_TOPIC_NAME, `&Endpoint=${encodeURIComponent(owner.toUpperCase())}`),
        link(GLOBAL_PAGER_TOPIC_NAME, `&Endpoint=${encodeURIComponent(alerts)}`, "/confirmation-v2.html"),
        link(CONFIRM_TOPIC_NAME, "&Action=ConfirmSubscription", "/"),
      ].join("\n"),
      at,
      answers,
    );
    expect(parsed).toMatchObject({ ok: true });
    if (!parsed.ok) return;
    expect(parsed.links.map((l) => [l.topic, l.region, l.endpoint])).toEqual([
      [PAGER_TOPIC_NAME, region, alerts],
      [NOTICE_TOPIC_NAME, region, owner],
      [GLOBAL_PAGER_TOPIC_NAME, "us-east-1", alerts],
      [CONFIRM_TOPIC_NAME, region, null],
    ]);
  });

  it.each([
    ["another topic in this account", link(PAGER_TOPIC_NAME).replace(PAGER_TOPIC_NAME, "someone-else"), "other_topic"],
    ["this topic in another account", link(PAGER_TOPIC_NAME).replace(account, "123456789012"), "other_topic"],
    ["this topic in another Region", link(NOTICE_TOPIC_NAME).replaceAll(region, "us-west-2"), "other_topic"],
    ["an address the answers never named", link(PAGER_TOPIC_NAME, "&Endpoint=x%40example.test"), "other_address"],
    [
      "the alert address on Notice",
      link(NOTICE_TOPIC_NAME, `&Endpoint=${encodeURIComponent(alerts)}`),
      "other_address",
    ],
    [
      "a host that is not SNS's",
      link(PAGER_TOPIC_NAME).replace("amazonaws.com", "amazonaws.com.example.net"),
      "malformed",
    ],
    ["no token", link(PAGER_TOPIC_NAME).replace(`&Token=${token}`, ""), "malformed"],
  ])("refuses %s, saying nothing of the link", (_name, text, refusal) => {
    const parsed = parseAlertConfirmationInput(text, at, answers);
    expect(parsed).toMatchObject({ ok: false, refusal });
    expect(JSON.stringify(parsed)).not.toContain(token);
  });

  it("refuses setup's routes when no approved answers are on this machine, and keeps one link per topic and token", () => {
    expect(parseAlertConfirmationInput(link(PAGER_TOPIC_NAME), at, null)).toMatchObject({
      ok: false,
      refusal: "no_answers",
    });
    const twice = parseAlertConfirmationInput(
      `${link(PAGER_TOPIC_NAME)}\n${link(PAGER_TOPIC_NAME, "&Action=ConfirmSubscription", "/")}`,
      at,
      answers,
    );
    expect(twice.ok && twice.links).toHaveLength(1);
  });

  it("scrubs every link and token from text bound for a screen, a log or a journal, and keeps plan hashes in the go log", () => {
    const plan = "c".repeat(64);
    const text = `pasted ${link(PAGER_TOPIC_NAME)} then Token=${token} and ${token} for plan sha256:${plan}`;
    for (const scrubbed of [scrubConfirmationText(text), scrubConfirmationLinks(text)]) {
      expect(scrubbed).not.toContain("sns.eu-central-1.amazonaws.com");
      expect(scrubbed).not.toContain(`Token=${token}`);
      expect(scrubbed).toContain(`sha256:${plan}`);
    }
    expect(scrubConfirmationText(text)).not.toContain(token);
  });
});

it("reports the serial deploy window closed with just the hosting fuse", async () => {
  const fuse = `arn:aws:iam::${account}:policy/Wardensec-Deploy-Fuse`;
  const port = {
    roleGeneration: "2" as const,
    policyScope: "eks" as const,
    policyArns: [`arn:aws:iam::${account}:policy/Wardensec-Deploy-1`],
    attachedPolicies: () => Promise.resolve([fuse]),
    roleTags: () => Promise.resolve({ "wardensec:hosting": "eks" }),
  };
  await expect(deployGrantReadback(port)).resolves.toEqual({ closed: true, access: true });
});
