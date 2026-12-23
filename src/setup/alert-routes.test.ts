import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it, vi } from "vitest";
import {
  CONFIRM_TOPIC_NAME,
  GLOBAL_PAGER_TOPIC_NAME,
  NOTICE_TOPIC_NAME,
  PAGER_TOPIC_NAME,
} from "../cli/defend-confirm.js";
import { wrapLines } from "../cli/terminal.js";
import { AwsCallError } from "../install/aws-call.js";
import { ExitCode } from "../model/exit.js";
import { BUILT_IN_ROOT_SHA256 } from "../release/root-pin.js";
import { ACT } from "./act-record.js";
import {
  checkWalkCompletedAlerts,
  formatAlertClosingLines,
  observeEarlyRegionalPager,
  observeGoAfterActAlert,
  runStandaloneActWithAlerts,
} from "./alert-readback.js";
import {
  ALERT_ROUTE_DEPENDENCIES,
  ALERT_TOPIC_PURPOSE,
  type AlertRouteCache,
  type AlertTopicName,
  alertConfirmationStop,
  alertRouteStop,
  alertRoutesReadback,
  confirmSetupAlertRoute,
  defendAlertTargets,
  gateDefendAlertRoutes,
  observeAlertRoutes,
  setupAlertRoute,
} from "./alert-routes.js";
import type { SetupAws } from "./aws.js";
import { preflightScreen, readPreflight } from "./preflight.js";

const homeRegion = "eu-central-1";
const account = "111122223333";
const at = { partition: "aws", region: homeRegion, account };
const globalTopic = `arn:aws:sns:us-east-1:${account}:${GLOBAL_PAGER_TOPIC_NAME}`;
const pagerTopic = `arn:aws:sns:${homeRegion}:${account}:${PAGER_TOPIC_NAME}`;
const noticeTopic = `arn:aws:sns:${homeRegion}:${account}:${NOTICE_TOPIC_NAME}`;
const defendTopic = `arn:aws:sns:${homeRegion}:${account}:${CONFIRM_TOPIC_NAME}`;
const id = "11111111-1111-4111-8111-111111111111";
const address = "owner@example.test";
const secondAddress = "ops@example.test";
const release = "0.5.0";
const pinnedConfirm = `warden --root-sha256=${BUILT_IN_ROOT_SHA256} alerts confirm`;

function fakeClock(startMs = Date.parse("2026-12-07T12:00:00Z")) {
  let current = startMs;
  const waits: number[] = [];
  return {
    now: () => current,
    sleep: (ms: number) => {
      waits.push(ms);
      current += ms;
      return Promise.resolve();
    },
    advance: (ms: number) => {
      current += ms;
    },
    waits,
  };
}

describe("observeAlertRoutes: four states, pagination, global Region and retries", () => {
  it.each([
    [
      "confirmed",
      [{ Protocol: "email", Endpoint: address, SubscriptionArn: `${pagerTopic}:${id}` }],
      "confirmed",
      null,
    ],
    [
      "pending (PendingConfirmation)",
      [{ Protocol: "email", Endpoint: address, SubscriptionArn: "PendingConfirmation" }],
      "pending",
      pinnedConfirm,
    ],
    ["pending (empty topic)", [], "pending", pinnedConfirm],
    [
      "mismatch (different confirmed address)",
      [{ Protocol: "email", Endpoint: "different@example.test", SubscriptionArn: `${pagerTopic}:${id}` }],
      "mismatch",
      pinnedConfirm,
    ],
    [
      "mismatch (wrong account ARN)",
      [
        {
          Protocol: "email",
          Endpoint: address,
          SubscriptionArn: `${pagerTopic.replace(account, "999999999999")}:${id}`,
        },
      ],
      "mismatch",
      pinnedConfirm,
    ],
  ] as const)("classifies %s accurately", async (_label, subscriptions, expectedState, expectedCommand) => {
    const clock = fakeClock();
    const [obs] = await observeAlertRoutes(
      {
        at,
        release,
        now: clock.now,
        sleep: clock.sleep,
        aws: () => ({ call: () => Promise.resolve({ Subscriptions: subscriptions }) }) as unknown as SetupAws,
      },
      [{ topic: PAGER_TOPIC_NAME, region: homeRegion, recipients: [address] }],
    );
    expect(obs?.state).toBe(expectedState);
    expect(obs?.topic).toBe(PAGER_TOPIC_NAME);
    expect(obs?.region).toBe(homeRegion);
    expect(obs?.destination).toBe(address);
    expect(obs?.observedAt).toBe("2026-12-07T12:00:00.000Z");
    expect(obs?.command).toBe(expectedCommand);
  });

  it("reads global us-east-1 Pager in us-east-1 and binds exact topic ARN and address", async () => {
    for (const [desc, returnedTopic, endpoint, expected] of [
      ["wrong account", globalTopic.replace(account, "999999999999"), address, "mismatch"],
      ["wrong address", globalTopic, "different@example.test", "mismatch"],
      ["pending", globalTopic, address, "pending"],
      ["matching route", globalTopic, address, "confirmed"],
    ] as const) {
      const route = await setupAlertRoute({
        step: ACT.watchers,
        answers: { firstOperatorEmail: address },
        at,
        release,
        aws: (region) => {
          expect(region).toBe("us-east-1");
          return {
            call: (_service: string, _action: string, input: { TopicArn: string }) => {
              expect(input.TopicArn).toBe(globalTopic);
              return Promise.resolve({
                Subscriptions: [
                  {
                    Protocol: "email",
                    Endpoint: endpoint,
                    SubscriptionArn: desc === "pending" ? "PendingConfirmation" : `${returnedTopic}:${id}`,
                  },
                ],
              });
            },
          } as unknown as SetupAws;
        },
      });
      expect(route.state).toBe(expected);
      expect(route.ready).toBe(expected === "confirmed");
    }
  });

  it("keeps multi-recipient Notice pending when one approved recipient is confirmed and the second is pending", async () => {
    const [obs] = await observeAlertRoutes(
      {
        at,
        release,
        aws: () =>
          ({
            call: () =>
              Promise.resolve({
                Subscriptions: [
                  { Protocol: "email", Endpoint: address, SubscriptionArn: `${noticeTopic}:${id}` },
                  { Protocol: "email", Endpoint: secondAddress, SubscriptionArn: "PendingConfirmation" },
                ],
              }),
          }) as unknown as SetupAws,
      },
      [{ topic: NOTICE_TOPIC_NAME, region: homeRegion, recipients: [address, secondAddress] }],
    );
    expect(obs?.state).toBe("pending");
    expect(obs?.destination).toBe(`${address}, ${secondAddress}`);
    expect(obs?.confirmedCount).toBe(1);
    expect(obs?.pendingCount).toBe(1);
  });

  it("requires a complete paginated listing: confirms across pages and returns read_failed when page 2 fails", async () => {
    const tokensSeen: (string | undefined)[] = [];
    const [ok] = await observeAlertRoutes(
      {
        at,
        release,
        aws: () =>
          ({
            call: (_s: string, _a: string, input: { NextToken?: string }) => {
              tokensSeen.push(input.NextToken);
              if (input.NextToken === undefined) {
                return Promise.resolve({
                  Subscriptions: [
                    {
                      Protocol: "sqs",
                      Endpoint: "arn:aws:sqs:eu-central-1:111122223333:q",
                      SubscriptionArn: `${pagerTopic}:${id}`,
                    },
                  ],
                  NextToken: "page-2",
                });
              }
              return Promise.resolve({
                Subscriptions: [{ Protocol: "email", Endpoint: address, SubscriptionArn: `${pagerTopic}:${id}` }],
              });
            },
          }) as unknown as SetupAws,
      },
      [{ topic: PAGER_TOPIC_NAME, region: homeRegion, recipients: [address] }],
    );
    expect(tokensSeen).toEqual([undefined, "page-2"]);
    expect(ok?.state).toBe("confirmed");

    // Page 1 contains the confirmed approved email, but NextToken is set and page 2 fails -> NEVER confirmed!
    const clock = fakeClock();
    const [page2Failed] = await observeAlertRoutes(
      {
        at,
        release,
        now: clock.now,
        sleep: clock.sleep,
        aws: () =>
          ({
            call: (_s: string, _a: string, input: { NextToken?: string }) => {
              if (input.NextToken === undefined) {
                return Promise.resolve({
                  Subscriptions: [{ Protocol: "email", Endpoint: address, SubscriptionArn: `${pagerTopic}:${id}` }],
                  NextToken: "page-2",
                });
              }
              return Promise.reject(new AwsCallError("sns", "ListSubscriptionsByTopic", "AccessDenied", 403));
            },
          }) as unknown as SetupAws,
      },
      [{ topic: PAGER_TOPIC_NAME, region: homeRegion, recipients: [address] }],
    );
    expect(page2Failed?.state).toBe("read_failed");
    expect(page2Failed?.errorClass).toBe("access");
    expect(page2Failed?.command).not.toContain("alerts confirm");
    expect(page2Failed?.line).not.toContain("confirm");
  });

  it.each([
    ["Throttling", new AwsCallError("sns", "ListSubscriptionsByTopic", "Throttling", 429)],
    ["503 ServiceUnavailable", new AwsCallError("sns", "ListSubscriptionsByTopic", "ServiceUnavailable", 503)],
    ["Timeout", new AwsCallError("sns", "ListSubscriptionsByTopic", "Timeout", null, "no answer in 5000 ms")],
  ] as const)("retries transient %s with bounded backoff and recovers in the same run", async (_label, err) => {
    const clock = fakeClock();
    let calls = 0;
    const [obs] = await observeAlertRoutes(
      {
        at,
        release,
        now: clock.now,
        sleep: clock.sleep,
        aws: () =>
          ({
            call: () => {
              calls += 1;
              if (calls < 3) return Promise.reject(err);
              return Promise.resolve({
                Subscriptions: [{ Protocol: "email", Endpoint: address, SubscriptionArn: `${pagerTopic}:${id}` }],
              });
            },
          }) as unknown as SetupAws,
      },
      [{ topic: PAGER_TOPIC_NAME, region: homeRegion, recipients: [address] }],
    );
    expect(calls).toBe(3);
    expect(clock.waits).toEqual([250, 500]);
    expect(obs?.state).toBe("confirmed");
  });

  it("exhausts bounded retries, reports topic/Region/error class/last-known age/retry command, and never retries permanent AccessDenied", async () => {
    const clock = fakeClock();
    const cache: AlertRouteCache = new Map();
    cache.set(PAGER_TOPIC_NAME, { state: "pending", observedAt: "2026-12-07T11:58:00.000Z" });
    let transientCalls = 0;
    const [exhausted] = await observeAlertRoutes(
      {
        at,
        release,
        retryCommand: `warden --root-sha256=${BUILT_IN_ROOT_SHA256} setup plan --to v${release}`,
        now: clock.now,
        sleep: clock.sleep,
        cache,
        aws: () =>
          ({
            call: () => {
              transientCalls += 1;
              return Promise.reject(new AwsCallError("sns", "ListSubscriptionsByTopic", "ServiceUnavailable", 503));
            },
          }) as unknown as SetupAws,
      },
      [{ topic: PAGER_TOPIC_NAME, region: homeRegion, recipients: [address] }],
    );
    expect(transientCalls).toBe(4);
    expect(clock.waits).toEqual([250, 500, 1000]);
    expect(exhausted).toMatchObject({
      state: "read_failed",
      topic: PAGER_TOPIC_NAME,
      region: homeRegion,
      errorClass: "temporary",
      errorCode: "ServiceUnavailable",
      lastKnownState: "pending",
      lastKnownAgeSec: 122,
    });
    expect(exhausted?.line).toContain(PAGER_TOPIC_NAME);
    expect(exhausted?.line).toContain(homeRegion);
    expect(exhausted?.line).toContain("temporary");
    expect(exhausted?.line).toContain("last known pending 122s ago");
    expect(exhausted?.command).toContain("setup plan");
    expect(exhausted?.command).not.toContain("alerts confirm");

    const deniedClock = fakeClock();
    let deniedCalls = 0;
    const [denied] = await observeAlertRoutes(
      {
        at,
        release,
        now: deniedClock.now,
        sleep: deniedClock.sleep,
        aws: () =>
          ({
            call: () => {
              deniedCalls += 1;
              return Promise.reject(new AwsCallError("sns", "ListSubscriptionsByTopic", "AccessDenied", 403));
            },
          }) as unknown as SetupAws,
      },
      [{ topic: NOTICE_TOPIC_NAME, region: homeRegion, recipients: [address] }],
    );
    expect(deniedCalls).toBe(1);
    expect(deniedClock.waits).toEqual([]);
    expect(denied?.state).toBe("read_failed");
    expect(denied?.errorClass).toBe("access");
    expect(denied?.errorCode).toBe("AccessDenied");
  });

  it("reads every alert topic back on one screen: confirmed, pending and read_failed without claiming confirm-mail on read_failed", async () => {
    const clock = fakeClock();
    const mixed = await alertRoutesReadback({
      step: ACT.hub,
      answers: { firstOperatorEmail: address },
      at,
      now: clock.now,
      sleep: clock.sleep,
      aws: () =>
        ({
          call: (_service: string, _action: string, input: { TopicArn: string }) =>
            Promise.resolve({
              Subscriptions: input.TopicArn.endsWith(`:${PAGER_TOPIC_NAME}`)
                ? [{ Protocol: "email", Endpoint: address, SubscriptionArn: `${input.TopicArn}:${id}` }]
                : input.TopicArn.endsWith(`:${NOTICE_TOPIC_NAME}`)
                  ? [{ Protocol: "email", Endpoint: address, SubscriptionArn: "PendingConfirmation" }]
                  : [],
            }),
        }) as unknown as SetupAws,
    });
    expect(mixed.alertsConfirmed).toBe(false);
    expect(mixed.alertRoutes).toEqual([
      `wardensec-pager: 1 confirmed email subscription, 0 awaiting confirmation.`,
      `wardensec-notice: 0 confirmed email subscriptions, 1 awaiting confirmation. Inbox: ${address}.`,
      `wardensec-pager-global: 0 confirmed email subscriptions, 0 awaiting confirmation. Inbox: ${address}.`,
    ]);

    const readFailedOnly = await alertRoutesReadback({
      step: ACT.hub,
      answers: { firstOperatorEmail: address },
      at,
      release,
      now: clock.now,
      sleep: clock.sleep,
      aws: () =>
        ({
          call: (_s: string, _a: string, input: { TopicArn: string }) =>
            input.TopicArn.endsWith(`:${NOTICE_TOPIC_NAME}`)
              ? Promise.reject(new AwsCallError("sns", "ListSubscriptionsByTopic", "AccessDenied", 403))
              : Promise.resolve({
                  Subscriptions: [{ Protocol: "email", Endpoint: address, SubscriptionArn: `${input.TopicArn}:${id}` }],
                }),
        }) as unknown as SetupAws,
    });
    expect(readFailedOnly.alertsConfirmed).toBe(false);
    expect(readFailedOnly.alertAction).toContain("could not be read");
    expect(readFailedOnly.alertAction).toContain("setup plan");
    expect(readFailedOnly.alertAction).not.toContain("alerts confirm");
    expect(readFailedOnly.alertAction).not.toContain("Paste the links");
  });
});

describe("Defend channel-opening safety gate vs independent acts", () => {
  it.each(["pending", "mismatch", "read_failed"] as const)(
    "refuses Defend channel-opening when required delivery is %s",
    async (fault) => {
      const clock = fakeClock();
      const aws = () =>
        ({
          call: (_s: string, _a: string, input: { TopicArn: string }) => {
            if (input.TopicArn === defendTopic) {
              if (fault === "read_failed")
                return Promise.reject(new AwsCallError("sns", "ListSubscriptionsByTopic", "AccessDenied", 403));
              return Promise.resolve({
                Subscriptions: [
                  {
                    Protocol: "email",
                    Endpoint: fault === "mismatch" ? "wrong@example.test" : address,
                    SubscriptionArn: fault === "pending" ? "PendingConfirmation" : `${defendTopic}:${id}`,
                  },
                ],
              });
            }
            return Promise.resolve({
              Subscriptions: [{ Protocol: "email", Endpoint: address, SubscriptionArn: `${input.TopicArn}:${id}` }],
            });
          },
        }) as unknown as SetupAws;

      const gated = await gateDefendAlertRoutes(
        { at, release, now: clock.now, sleep: clock.sleep, aws },
        defendAlertTargets(at, { firstOperatorEmail: address }),
      );
      expect(gated.ok).toBe(false);
      if (!gated.ok) {
        expect(gated.stop).toContain("ALERTS_UNCONFIRMED");
        if (fault === "read_failed") expect(gated.stop).not.toContain("alerts confirm");
      }

      // Standalone Defend act (A17) also refuses before running the act.
      const runAct = vi.fn(async () => ExitCode.OK);
      const stderr: string[] = [];
      const code = await runStandaloneActWithAlerts({
        actId: ACT.defend,
        catalogueActIds: [ACT.bootstrap, ACT.hub, ACT.watchers, ACT.defend],
        genesisLanded: async () => false,
        alertInput: (step, cache) => ({
          step,
          answers: { firstOperatorEmail: address },
          at,
          release,
          now: clock.now,
          sleep: clock.sleep,
          cache,
          aws: () =>
            ({
              call: (_s: string, _a: string, input: { TopicArn: string }) => {
                if (input.TopicArn === pagerTopic) {
                  if (fault === "read_failed")
                    return Promise.reject(new AwsCallError("sns", "ListSubscriptionsByTopic", "AccessDenied", 403));
                  return Promise.resolve({
                    Subscriptions: [
                      {
                        Protocol: "email",
                        Endpoint: fault === "mismatch" ? "wrong@example.test" : address,
                        SubscriptionArn: fault === "pending" ? "PendingConfirmation" : `${pagerTopic}:${id}`,
                      },
                    ],
                  });
                }
                return Promise.resolve({
                  Subscriptions: [{ Protocol: "email", Endpoint: address, SubscriptionArn: `${input.TopicArn}:${id}` }],
                });
              },
            }) as unknown as SetupAws,
        }),
        runAct,
        stdout: () => undefined,
        stderr: (t) => stderr.push(t),
      });
      expect(code).toBe(ExitCode.CONFIG_INVALID);
      expect(runAct).not.toHaveBeenCalled();
      expect(stderr.join("")).toContain("ALERTS_UNCONFIRMED");
    },
  );

  it("passes Defend channel-opening when pager and defend-confirm are both verified confirmed", async () => {
    const gated = await gateDefendAlertRoutes(
      {
        at,
        release,
        aws: () =>
          ({
            call: (_s: string, _a: string, input: { TopicArn: string }) =>
              Promise.resolve({
                Subscriptions: [{ Protocol: "email", Endpoint: address, SubscriptionArn: `${input.TopicArn}:${id}` }],
              }),
          }) as unknown as SetupAws,
      },
      defendAlertTargets(at, { firstOperatorEmail: address }),
    );
    expect(gated.ok).toBe(true);
  });

  it("continues independent Watch acts on pending and read_failed across standalone, walk, go and early ECS callers, while refusing mismatch", async () => {
    const clock = fakeClock();
    const makeAws = (mode: "pending" | "read_failed" | "mismatch"): SetupAws =>
      ({
        call: (_s: string, _a: string, input: { TopicArn: string }) => {
          if (mode === "read_failed")
            return Promise.reject(new AwsCallError("sns", "ListSubscriptionsByTopic", "AccessDenied", 403));
          return Promise.resolve({
            Subscriptions: [
              {
                Protocol: "email",
                Endpoint: mode === "mismatch" ? "wrong@example.test" : address,
                SubscriptionArn: mode === "pending" ? "PendingConfirmation" : `${input.TopicArn}:${id}`,
              },
            ],
          });
        },
      }) as unknown as SetupAws;

    for (const mode of ["pending", "read_failed"] as const) {
      const out: string[] = [];
      const err: string[] = [];
      const code = await runStandaloneActWithAlerts({
        actId: ACT.cluster,
        catalogueActIds: [ACT.bootstrap, ACT.stock, ACT.cluster],
        genesisLanded: async () => false,
        alertInput: (step, cache) => ({
          step,
          answers: { firstOperatorEmail: address },
          at,
          release,
          now: clock.now,
          sleep: clock.sleep,
          cache,
          aws: () => makeAws(mode),
        }),
        runAct: async () => ExitCode.OK,
        stdout: (t) => out.push(t),
        stderr: (t) => err.push(t),
      });
      expect(code).toBe(ExitCode.OK);
      expect(err).toEqual([]);
      expect(out.join("")).toContain(PAGER_TOPIC_NAME);
      if (mode === "pending") {
        expect(out.join("")).toContain(address);
        expect(out.join("")).toContain(pinnedConfirm);
      } else {
        expect(out.join("")).not.toContain("alerts confirm");
        expect(out.join("")).toContain("setup plan");
      }

      const walkOk = await checkWalkCompletedAlerts(
        {
          lines: [
            { act: { id: ACT.bootstrap }, state: "done" },
            { act: { id: ACT.cluster }, state: "todo" },
          ],
          cursor: ACT.cluster,
        },
        new Set(),
        (step) => ({
          step,
          answers: { firstOperatorEmail: address },
          at,
          release,
          now: clock.now,
          sleep: clock.sleep,
          aws: () => makeAws(mode),
        }),
        () => undefined,
      );
      expect(walkOk).toBe(true);

      const goAfter = await observeGoAfterActAlert(
        ACT.bootstrap,
        {
          step: ACT.bootstrap,
          answers: { firstOperatorEmail: address },
          at,
          release,
          now: clock.now,
          sleep: clock.sleep,
          aws: () => makeAws(mode),
        },
        () => undefined,
        () => undefined,
      );
      expect(goAfter).toBe(true);

      const early = await observeEarlyRegionalPager({
        answers: { firstOperatorEmail: address },
        at,
        aws: makeAws(mode),
        release,
        now: clock.now,
        sleep: clock.sleep,
        stderr: () => undefined,
      });
      expect(early).not.toBeNull();
      expect(early?.length).toBeGreaterThan(0);
    }

    // Mismatch still stops independent acts.
    const mismatchStderr: string[] = [];
    const mismatchEarly = await observeEarlyRegionalPager({
      answers: { firstOperatorEmail: address },
      at,
      aws: makeAws("mismatch"),
      release,
      now: clock.now,
      sleep: clock.sleep,
      stderr: (t) => mismatchStderr.push(t),
    });
    expect(mismatchEarly).toBeNull();
    expect(mismatchStderr.join("")).toContain("ALERTS_UNCONFIRMED");

    // confirmSetupAlertRoute respects forAct (Defend refuses pending, independent continues).
    let defendShown = "";
    expect(
      await confirmSetupAlertRoute(
        {
          step: ACT.bootstrap,
          forAct: ACT.defend,
          answers: { firstOperatorEmail: address },
          at,
          release,
          aws: () => makeAws("pending"),
        },
        (line) => {
          defendShown = line;
        },
      ),
    ).toBe(false);
    expect(defendShown).toContain("ALERTS_UNCONFIRMED");
  });
});

describe("formatting, preflight denial and source-walking guard", () => {
  it("wraps alert stop and closing readback cleanly at 80 columns, naming inbox, purpose and pinned command", () => {
    const stop = alertConfirmationStop(
      "wardensec-notice: 0 confirmed email subscriptions, 1 awaiting confirmation.",
      [address],
      { topic: NOTICE_TOPIC_NAME, command: pinnedConfirm },
    );
    const wrapped = wrapLines(stop.split("\n"), 80);
    expect(stop).toContain(address);
    expect(stop).toContain(ALERT_TOPIC_PURPOSE[NOTICE_TOPIC_NAME]);
    expect(stop).not.toContain(". Then rerun");
    for (const line of wrapped) {
      expect(line).not.toMatch(/^\s*[.,:]/);
      if (line.trimStart().startsWith("warden ")) {
        expect(line.trim()).toBe(pinnedConfirm);
      }
    }

    const readFailedStop = alertRouteStop({
      state: "read_failed",
      topic: NOTICE_TOPIC_NAME,
      region: homeRegion,
      destination: address,
      recipients: [address],
      observedAt: "2026-12-07T12:00:00.000Z",
      command: `warden --root-sha256=${BUILT_IN_ROOT_SHA256} setup plan --to v${release}`,
      line: `${NOTICE_TOPIC_NAME} (${homeRegion}): subscription read failed (access, AccessDenied).`,
      errorClass: "access",
      errorCode: "AccessDenied",
    });
    expect(readFailedStop).not.toContain("alerts confirm");
    for (const line of wrapLines(readFailedStop.split("\n"), 80)) {
      expect(line).not.toMatch(/^\s*[.,:]/);
    }

    const closing = formatAlertClosingLines(
      [
        {
          state: "pending",
          topic: NOTICE_TOPIC_NAME,
          region: homeRegion,
          destination: address,
          recipients: [address],
          observedAt: "2026-12-07T12:00:00.000Z",
          command: pinnedConfirm,
          line: `${NOTICE_TOPIC_NAME}: 0 confirmed email subscriptions, 1 awaiting confirmation. Inbox: ${address}.`,
        },
      ],
      release,
    );
    expect(closing.join("\n")).toContain(address);
    expect(closing.join("\n")).toContain(ALERT_TOPIC_PURPOSE[NOTICE_TOPIC_NAME]);
    for (const line of wrapLines(closing, 80)) {
      expect(line).not.toMatch(/^\s*[.,:]/);
    }
  });

  it("surfaces permanent missing sns:ListSubscriptionsByTopic permission in preflight for an existing topic and skips post-A02 topics on a fresh account", async () => {
    const baseHandlers = (gateExists: boolean): SetupAws => {
      const calls: string[] = [];
      return {
        call: (service, action, input, output) => {
          const key = `${service}:${action}`;
          calls.push(key);
          if (key === "sts:GetCallerIdentity")
            return Promise.resolve(
              output.parse({ Account: account, Arn: `arn:aws:sts::${account}:assumed-role/Wardensec-Installer/me` }),
            );
          if (key === "cloudformation:DescribeStacks") {
            if (gateExists && input.StackName === "wardensec-gate") {
              return Promise.resolve(
                output.parse({
                  Stacks: [
                    {
                      StackName: "wardensec-gate",
                      StackStatus: "CREATE_COMPLETE",
                      Outputs: [{ OutputKey: "PagerTopicArn", OutputValue: pagerTopic }],
                    },
                  ],
                }),
              );
            }
            return Promise.reject(
              new AwsCallError("cloudformation", "DescribeStacks", "ValidationError", 400, "Stack does not exist"),
            );
          }
          if (key === "sns:ListSubscriptionsByTopic") {
            return Promise.reject(new AwsCallError("sns", "ListSubscriptionsByTopic", "AuthorizationError", 403));
          }
          if (key === "lambda:GetAccountSettings")
            return Promise.resolve(
              output.parse({ AccountLimit: { ConcurrentExecutions: 1000, UnreservedConcurrentExecutions: 900 } }),
            );
          if (key === "logs:DescribeResourcePolicies") return Promise.resolve(output.parse({ resourcePolicies: [] }));
          if (key === "organizations:DescribeOrganization")
            return Promise.reject(
              new AwsCallError("organizations", "DescribeOrganization", "AWSOrganizationsNotInUseException", 400),
            );
          return Promise.resolve(output.parse({}));
        },
      };
    };

    const existing = await readPreflight(baseHandlers(true), {
      region: homeRegion,
      cluster: "",
      hosting: "ecs",
      additionalStacks: ["wardensec-gate"],
    });
    expect(
      existing.deniedSourceReads?.some((r) => r.check === "sns:ListSubscriptionsByTopic" && r.target === pagerTopic),
    ).toBe(true);
    const screen = preflightScreen(existing);
    expect(screen.rows.some((row) => row.sentence.includes("sns:ListSubscriptionsByTopic"))).toBe(true);

    const fresh = await readPreflight(baseHandlers(false), {
      region: homeRegion,
      cluster: "",
      hosting: "ecs",
      additionalStacks: ["wardensec-gate"],
    });
    expect(fresh.deniedSourceReads?.some((r) => r.check === "sns:ListSubscriptionsByTopic")).toBe(false);
  });

  it("source-walking guard: every alert-readiness check in src/setup/ routes through observeAlertRoutes and declares all four topics", () => {
    const setupDir = join(process.cwd(), "src/setup");
    const walkTs = (dir: string): string[] => {
      const files: string[] = [];
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        if (entry.name === "__fixtures__") continue;
        const full = join(dir, entry.name);
        if (entry.isDirectory()) files.push(...walkTs(full));
        else if (entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts")) files.push(full);
      }
      return files;
    };

    const directCallers: { file: string; count: number }[] = [];
    for (const file of walkTs(setupDir)) {
      const text = readFileSync(file, "utf8");
      const matches = text.match(/ListSubscriptionsByTopic/g);
      if (!matches) continue;
      const rel = file.slice(setupDir.length + 1);
      directCallers.push({ file: rel, count: matches.length });
    }
    // Only alert-routes.ts (observeAlertRoutes) and defend.ts's post-ConfirmSubscription awaitListed poll may call
    // ListSubscriptionsByTopic directly; preflight, dispatch, closing and alerts confirm all route through observeAlertRoutes.
    expect(directCallers.map((c) => c.file).sort()).toEqual(["alert-routes.ts", "defend.ts", "preflight.ts"]);
    expect(directCallers.find((c) => c.file === "defend.ts")?.count).toBe(1);
    const preflightText = readFileSync(join(setupDir, "preflight.ts"), "utf8");
    expect(preflightText).toContain("probeExistingAlertTopics");
    expect(preflightText).not.toMatch(/callAll(?:Listed|Pages)\([^)]*ListSubscriptionsByTopic/);

    const dispatchText = readFileSync(join(setupDir, "dispatch.ts"), "utf8");
    expect(dispatchText).not.toContain("ListSubscriptionsByTopic");
    expect(dispatchText).not.toContain("setupAlertRoute(");
    expect(dispatchText).not.toContain("confirmSetupAlertRoute(");

    const topics = Object.keys(ALERT_ROUTE_DEPENDENCIES).sort() as AlertTopicName[];
    expect(topics).toEqual([CONFIRM_TOPIC_NAME, PAGER_TOPIC_NAME, GLOBAL_PAGER_TOPIC_NAME, NOTICE_TOPIC_NAME].sort());
    expect(ALERT_ROUTE_DEPENDENCIES[PAGER_TOPIC_NAME].dependentSafetyGates).toContain(ACT.defend);
    expect(ALERT_ROUTE_DEPENDENCIES[CONFIRM_TOPIC_NAME].dependentSafetyGates).toContain(ACT.defend);
  });
});
