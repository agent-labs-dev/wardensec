import { describe, expect, it } from "vitest";
import { AwsCallError } from "../install/aws-call.js";
import { recordingAws } from "./__fixtures__/verified.js";
import { upgradeAddressStop } from "./alert-routes.js";

const at = { partition: "aws", region: "eu-central-1", account: "123456789012" };
const PAGER = "arn:aws:sns:eu-central-1:123456789012:wardensec-pager";
const NOTICE = "arn:aws:sns:eu-central-1:123456789012:wardensec-notice";
const OLD_HUB = 'FilterPolicy: {"audience": [{"exists": false}]}';
const NEW_HUB = "FilterPolicyScope: MessageAttributes";
const denied = (service: "sns" | "cloudformation", action: string) => () => {
  throw new AwsCallError(service, action, "AccessDenied", 403, "private provider details");
};

type Lists = {
  confirmed: Record<string, string[]>;
  pending?: Record<string, string[]>;
  direct?: { PagerProtocol: string; PagerEndpoint: string };
  /** Hub resources whose subscription AWS has deleted, though the address is on the topic again. */
  replaced?: string[];
};

const RESOURCES: Record<string, string> = {
  NoticeSubscription: "team@example.com",
  NoticeChannelSubscription1: "first@example.com",
  NoticeChannelSubscription3: "third@example.com",
};
const subscription = (topic: string, address: string) =>
  `${topic}:00000000-0000-4000-8000-${Buffer.from(address).toString("hex").slice(0, 12)}`;

function install({ confirmed, pending = {}, replaced = [], direct }: Lists, template: string | null = OLD_HUB) {
  const parameters: Record<string, Record<string, string>> = {
    "wardensec-gate": { PagerEmail: "owner@example.com" },
    "wardensec-hub": {
      OwnerEmail: "owner@example.com",
      ...direct,
      AlertTopicSubscriptions: "",
      NoticeEmail: "team@example.com",
      NoticeTopicSubscriptions: "first@example.com,,Third@example.com",
    },
  };
  return recordingAws({
    "cloudformation:DescribeStacks": ({ StackName }) => ({
      Stacks: [
        {
          StackName,
          StackStatus: "UPDATE_COMPLETE",
          CreationTime: new Date(0),
          Parameters: Object.entries(parameters[String(StackName)] ?? {}).map(([ParameterKey, ParameterValue]) => ({
            ParameterKey,
            ParameterValue,
          })),
        },
      ],
    }),
    "cloudformation:GetTemplate":
      template === null ? denied("cloudformation", "GetTemplate") : () => ({ TemplateBody: template }),
    "cloudformation:DescribeStackResources": ({ LogicalResourceId }) => {
      const id = String(LogicalResourceId);
      const address = RESOURCES[id];
      if (address === undefined) return expect.unreachable(`${id} holds no address`);
      const PhysicalResourceId = replaced.includes(id) ? `${NOTICE}:gone` : subscription(NOTICE, address);
      return { StackResources: [{ PhysicalResourceId }] };
    },
    "sns:ListSubscriptionsByTopic": ({ TopicArn }) => {
      const topic = String(TopicArn);
      return {
        Subscriptions: [
          ...(confirmed[topic] ?? []).map((Endpoint) => ({
            SubscriptionArn: subscription(topic, Endpoint),
            Protocol: "email",
            Endpoint,
          })),
          ...(pending[topic] ?? []).map((Endpoint) => ({
            SubscriptionArn: "PendingConfirmation",
            Protocol: "email",
            Endpoint,
          })),
        ],
      };
    },
  });
}

const ALL = ["owner@example.com", "team@example.com", "first@example.com", "third@example.com"];
const without = (address: string) => ALL.filter((a) => a !== address);

async function look(lists: Lists, template?: string | null, signed?: boolean) {
  const said: string[] = [];
  const aws = install(lists, template);
  const stop = await upgradeAddressStop(aws, at, "0.1.1", (lines) => said.push(...lines), signed);
  return { stop: stop?.replace(/\s+/g, " ") ?? null, said, actions: aws.calls.map((c) => c.action) };
}

describe("the alert addresses before an upgrade is signed", () => {
  it("says nothing when AWS holds every address as confirmed, in any letter case", async () => {
    const lists = { confirmed: { [PAGER]: ["owner@example.com"], [NOTICE]: ALL } };
    const r = await look(lists);
    expect(r).toMatchObject({ stop: null, said: [] });
    expect(r.actions.filter((action) => action === "DescribeStackResources")).toHaveLength(3);
    expect((await look(lists, NEW_HUB)).actions).not.toContain("DescribeStackResources");
  });

  it("stops for the install's notice address when AWS has dropped it, and names the page that changes it", async () => {
    const { stop, said } = await look({
      confirmed: { [PAGER]: ["owner@example.com"], [NOTICE]: without("team@example.com") },
    });
    expect(stop).toMatch(/^ALERTS_UNCONFIRMED: /);
    expect(stop).toContain("team@example.com (wardensec-notice, no longer subscribed)");
    expect(stop).toContain("wardensec-hub rolls back");
    expect(stop).toContain("Change or clear the install's own notice address in Install › Parameters");
    expect(stop).toContain("Give a different address");
    expect(stop).not.toContain("Settings › Alerts");
    expect(stop).toMatch(/Next: .*upgrade.* --plan/);
    expect(said).toEqual([]);
  });

  it("stops for an approver's notice address AWS has dropped, and says to replace it", async () => {
    const { stop } = await look({
      confirmed: { [PAGER]: ["owner@example.com"], [NOTICE]: without("first@example.com") },
    });
    expect(stop).toContain("first@example.com (wardensec-notice, no longer subscribed)");
    expect(stop).toContain("Replace an approver's notice address in Settings › Alerts");
    expect(stop).toContain("Give a different address");
    expect(stop).not.toContain("Install › Parameters");
  });

  it("names no settings page once the release is signed, because the console refuses the change then", async () => {
    const confirmed = { [PAGER]: ["owner@example.com"], [NOTICE]: ["owner@example.com", "third@example.com"] };
    const { stop } = await look({ confirmed }, OLD_HUB, true);
    expect(stop).toContain("team@example.com (wardensec-notice, no longer subscribed), first@example.com");
    expect(stop).toContain("the console cannot change this address now");
    expect(stop).toContain("contact support");
    expect(stop).not.toMatch(/Install › Parameters|Settings › Alerts|Give a different address/);
    expect(stop).toMatch(/Next: .*upgrade/);
    expect(stop).not.toContain("--plan");
    const pending = {
      confirmed: { ...confirmed, [NOTICE]: without("team@example.com") },
      pending: { [NOTICE]: ["team@example.com"] },
    };
    const waits = (await look(pending, OLD_HUB, true)).stop;
    expect(waits).toMatch(/alerts confirm$/);
    expect(waits).not.toContain("contact support");
  });

  it("stops for an address that was dropped and then subscribed again by hand", async () => {
    const lists = {
      confirmed: { [PAGER]: ["owner@example.com"], [NOTICE]: ALL },
      replaced: ["NoticeChannelSubscription3"],
    };
    const { stop } = await look(lists);
    expect(stop).toContain(
      "this notice address: Third@example.com (wardensec-notice, subscribed again outside Warden)",
    );
    expect((await look(lists, NEW_HUB)).stop).toBeNull();
  });

  it("still finds a dropped address when AWS refuses the read of the hub's resources", async () => {
    const said: string[] = [];
    const held = install({ confirmed: { [PAGER]: ["owner@example.com"], [NOTICE]: without("team@example.com") } });
    const aws: typeof held = {
      calls: held.calls,
      call: (s, a, input, output) =>
        a === "DescribeStackResources" ? denied("cloudformation", a)() : held.call(s, a, input, output),
    };
    expect(await upgradeAddressStop(aws, at, "0.1.1", (lines) => said.push(...lines))).toContain("team@example.com");
    expect(said).toHaveLength(1);
  });

  it("stops for a slot that awaits its confirmation, and says to confirm it", async () => {
    const { stop } = await look({
      confirmed: { [PAGER]: ["owner@example.com"], [NOTICE]: without("third@example.com") },
      pending: { [NOTICE]: ["third@example.com"] },
    });
    expect(stop).toContain("Third@example.com (wardensec-notice, awaiting confirmation)");
    expect(stop).not.toContain("Give a different address");
    expect(stop).toMatch(/alerts confirm$/);
  });

  it("goes on with a line for an address the upgrade does not change", async () => {
    const { stop, said } = await look({ confirmed: { [NOTICE]: ALL } });
    expect(stop).toBeNull();
    expect(said).toEqual([
      "These addresses get no alerts: owner@example.com (wardensec-pager, no longer subscribed). Confirm or replace them in Install › Parameters.",
    ]);
  });

  it("warns about the hub's own pager email even when every other subscription is confirmed", async () => {
    const confirmed = { [PAGER]: ["owner@example.com"], [NOTICE]: ALL };
    const direct = { PagerProtocol: "email", PagerEndpoint: "direct@example.com" };
    expect(await look({ confirmed, direct })).toMatchObject({
      stop: null,
      said: [
        "These addresses get no alerts: direct@example.com (wardensec-pager, no longer subscribed). Confirm or replace them in Install › Parameters.",
      ],
    });
    expect(
      (await look({ confirmed: { ...confirmed, [PAGER]: ["owner@example.com", direct.PagerEndpoint] }, direct })).said,
    ).toEqual([]);
    for (const PagerProtocol of ["https", "sms"])
      expect((await look({ confirmed, direct: { PagerProtocol, PagerEndpoint: "private" } })).said).toEqual([]);
  });

  it("only warns once the deployed hub has no filter left to take off", async () => {
    const lists = { confirmed: { [PAGER]: ["owner@example.com"], [NOTICE]: without("team@example.com") } };
    const { stop, said } = await look(lists, NEW_HUB);
    expect(stop).toBeNull();
    expect(said.join()).toContain("team@example.com");
    expect((await look(lists, null)).stop).toContain("team@example.com");
  });

  it.each([
    ["cloudformation", "DescribeStacks"],
    ["sns", "ListSubscriptionsByTopic"],
  ] as const)("goes on with a line when AWS refuses %s %s", async (service, action) => {
    const said: string[] = [];
    const held = install({ confirmed: {} });
    const refuse = denied(service, action);
    const aws: typeof held = {
      calls: held.calls,
      call: (s, a, input, output) => (s === service && a === action ? refuse() : held.call(s, a, input, output)),
    };
    expect(await upgradeAddressStop(aws, at, "0.1.1", (lines) => said.push(...lines))).toBeNull();
    expect(said).toEqual([
      "Setup could not read which alert addresses are confirmed (AccessDenied). Check them in Settings › Alerts before you sign: the hub update rolls back when AWS has deleted one.",
    ]);
  });
});
