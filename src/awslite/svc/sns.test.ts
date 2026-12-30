import {
  GetDataProtectionPolicyCommand,
  GetSubscriptionAttributesCommand,
  GetTopicAttributesCommand,
  ListSubscriptionsByTopicCommand,
  PublishCommand,
  SNSClient,
  SubscribeCommand,
  UnsubscribeCommand,
} from "@aws-sdk/client-sns";
import { describe, expect, it } from "vitest";
import {
  answer,
  awsliteRequest,
  Fake,
  holdRequests,
  REQUEST_ID,
  rejection,
  sdkConfig,
  sdkRequest,
  sdkSend,
  serviceOptions,
  xmlAnswer,
} from "../../testing/__fixtures__/awslite-fake.js";
import type { Transport } from "../http.js";
import { collectPages, ProtocolInputError } from "../protocol.js";
import { snsClient } from "./sns.js";

// SNS (3.8 steps 9 and 18, 3.11): the Witness publishes alarms and reports, the courier subscribes verified channels,
// and the plane check reads the pager's attributes, subscriptions and data-protection policy.

const TOPIC = "arn:aws:sns:eu-west-1:111122223333:wardensec-witness-alarm";
const SUB = `${TOPIC}:2bcfbf39-05c3-41de-beaa-fcfcc21c8f55`;
const MAIL = `Install mark: ember ash vigil cinder
Code: RUN_WITHOUT_FOOTPRINT (critical)
Subject: run 01JA6K1W9S3Q5T7V9X1Z3B5D7F (full)`;

function wrap(op: string, result: string): string {
  return `<${op}Response xmlns="http://sns.amazonaws.com/doc/2010-03-31/"><${op}Result>${result}</${op}Result><ResponseMetadata><RequestId>${REQUEST_ID}</RequestId></ResponseMetadata></${op}Response>`;
}

function attributes(entries: Record<string, string>): string {
  const esc = (s: string) =>
    s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;");
  return `<Attributes>${Object.entries(entries)
    .map(([k, v]) => `<entry><key>${esc(k)}</key><value>${esc(v)}</value></entry>`)
    .join("")}</Attributes>`;
}

describe("SNS request bytes equal the recorded examples, and the recording is what the SDK sends", async () => {
  const sdk = () => new SNSClient(sdkConfig());
  const sns = (t: Transport) => snsClient(serviceOptions(t));
  await holdRequests(new URL("./__fixtures__/sns.requests.json", import.meta.url), [
    {
      name: "Publish an alarm mail with a subject",
      sdk: () =>
        sdkRequest(
          sdk(),
          new PublishCommand({
            TopicArn: TOPIC,
            Message: MAIL,
            Subject: "Warden witness: CRITICAL RUN_WITHOUT_FOOTPRINT",
          }),
        ),
      awslite: () =>
        awsliteRequest((t) =>
          sns(t).publish(TOPIC, MAIL, { subject: "Warden witness: CRITICAL RUN_WITHOUT_FOOTPRINT" }),
        ),
    },
    {
      name: "Subscribe an email channel, asking for the subscription ARN",
      sdk: () =>
        sdkRequest(
          sdk(),
          new SubscribeCommand({
            TopicArn: TOPIC,
            Protocol: "email",
            Endpoint: "keeper+wd@example.com",
            ReturnSubscriptionArn: true,
          }),
        ),
      awslite: () => awsliteRequest((t) => sns(t).subscribe(TOPIC, "email", "keeper+wd@example.com")),
    },
    {
      name: "Unsubscribe",
      sdk: () => sdkRequest(sdk(), new UnsubscribeCommand({ SubscriptionArn: SUB })),
      awslite: () => awsliteRequest((t) => sns(t).unsubscribe(SUB)),
    },
    {
      name: "GetTopicAttributes",
      sdk: () => sdkRequest(sdk(), new GetTopicAttributesCommand({ TopicArn: TOPIC })),
      awslite: () => awsliteRequest((t) => sns(t).getTopicAttributes(TOPIC)),
    },
    {
      name: "ListSubscriptionsByTopic with a token",
      sdk: () => sdkRequest(sdk(), new ListSubscriptionsByTopicCommand({ TopicArn: TOPIC, NextToken: "tok/+=" })),
      awslite: () => awsliteRequest((t) => sns(t).listSubscriptionsByTopic(TOPIC, "tok/+=")),
    },
    {
      name: "GetSubscriptionAttributes",
      sdk: () => sdkRequest(sdk(), new GetSubscriptionAttributesCommand({ SubscriptionArn: SUB })),
      awslite: () => awsliteRequest((t) => sns(t).getSubscriptionAttributes(SUB)),
    },
    {
      name: "GetDataProtectionPolicy",
      sdk: () => sdkRequest(sdk(), new GetDataProtectionPolicyCommand({ ResourceArn: TOPIC })),
      awslite: () => awsliteRequest((t) => sns(t).getDataProtectionPolicy(TOPIC)),
    },
  ]);
});

// the install gate's Subscribe to the confirm topic names the record it applies in its User-Agent, which CloudTrail
// records and wardensec-defend.yaml ConfirmWatcherRule reads; the header is not signed, so the request bytes the SDK
// comparison holds are unchanged.
describe("a Subscribe that names the record it applies", () => {
  it("sends the given User-Agent, and refuses one that is not plain words", async () => {
    const seen: string[] = [];
    const fake = new Fake((req) => {
      seen.push(req.headers["user-agent"] ?? "");
      return xmlAnswer(wrap("Subscribe", `<SubscriptionArn>${SUB}</SubscriptionArn>`));
    });
    const ua = `wardensec-gate/defend-apply/${"a".repeat(64)}`;
    await snsClient(serviceOptions(fake.transport)).subscribe(TOPIC, "email", "keeper@example.com", { userAgent: ua });
    expect(seen).toEqual([ua]);
    for (const bad of ["", "x\r\ny", "a".repeat(257), "naïve"]) {
      await expect(
        snsClient(serviceOptions(fake.transport)).subscribe(TOPIC, "email", "keeper@example.com", { userAgent: bad }),
      ).rejects.toThrow();
    }
    expect(seen).toHaveLength(1);
    await snsClient(serviceOptions(fake.transport)).subscribe(TOPIC, "email", "keeper@example.com");
    expect(seen).toEqual([ua, "wardensec"]);
  });
});

describe("Publish and the courier's subscriptions", () => {
  it("returns the message id; a throttled publish is throttled, never sent", async () => {
    const ok = await snsClient(
      serviceOptions(
        new Fake(() => xmlAnswer(wrap("Publish", "<MessageId>94f20ce6-13c5-43a0-9a9e-ca52d816e90b</MessageId>")))
          .transport,
      ),
    ).publish(TOPIC, MAIL, { subject: "Warden: test" });
    expect(ok).toEqual({ messageId: "94f20ce6-13c5-43a0-9a9e-ca52d816e90b" });

    const body = `<ErrorResponse><Error><Type>Sender</Type><Code>Throttled</Code><Message>Rate exceeded</Message></Error><RequestId>${REQUEST_ID}</RequestId></ErrorResponse>`;
    const e = await rejection(
      snsClient(serviceOptions(new Fake(() => answer(400, body)).transport)).publish(TOPIC, MAIL, {
        subject: "Warden: test",
      }),
    );
    // "Throttled" is not on the SDK's list; 400 types it "client". A 429 is throttled whatever the code.
    expect(e).toMatchObject({ code: "Throttled" });
    const e429 = await rejection(
      snsClient(serviceOptions(new Fake(() => answer(429, body)).transport)).publish(TOPIC, MAIL, {
        subject: "Warden: test",
      }),
    );
    expect(e429).toMatchObject({ kind: "throttled" });
  });

  it("a publish answered without a message id is malformed, never read as sent", async () => {
    const e = await rejection(
      snsClient(serviceOptions(new Fake(() => xmlAnswer(wrap("Publish", ""))).transport)).publish(TOPIC, MAIL, {
        subject: "Warden: test",
      }),
    );
    expect(e).toMatchObject({ kind: "malformed", operation: "Publish" });
  });

  it("Subscribe returns the subscription ARN, which must belong to the topic's form", async () => {
    const ok = await snsClient(
      serviceOptions(
        new Fake(() => xmlAnswer(wrap("Subscribe", `<SubscriptionArn>${SUB}</SubscriptionArn>`))).transport,
      ),
    ).subscribe(TOPIC, "https", "https://hooks.example.com/wd");
    expect(ok).toEqual({ subscriptionArn: SUB });
    const e = await rejection(
      snsClient(
        serviceOptions(
          new Fake(() => xmlAnswer(wrap("Subscribe", "<SubscriptionArn>pending confirmation</SubscriptionArn>")))
            .transport,
        ),
      ).subscribe(TOPIC, "email", "a@example.com"),
    );
    expect(e).toMatchObject({ kind: "malformed" });
  });

  it("refuses input SNS would refuse, before any request", async () => {
    const fake = new Fake(() => xmlAnswer(wrap("Publish", "<MessageId>m</MessageId>")));
    const sns = snsClient(serviceOptions(fake.transport));
    const refused = [
      () => sns.publish("arn:aws:sqs:eu-west-1:111122223333:q", MAIL),
      () => sns.publish(TOPIC, ""),
      () => sns.publish(TOPIC, "x".repeat(262_145)),
      () => sns.publish(TOPIC, "é".repeat(131_073)),
      () => sns.publish(TOPIC, MAIL, { subject: "line\nbreak" }),
      () => sns.publish(TOPIC, MAIL, { subject: "x".repeat(100) }),
      () => sns.publish(TOPIC, MAIL, { subject: " leading space" }),
      () => sns.publish(TOPIC, MAIL, { subject: "naïve" }),
      // no subject would mail under SNS's default one.
      () => sns.publish(TOPIC, MAIL),
      () => sns.publish(TOPIC, MAIL, { subject: "AWS Notification Message" }),
      () => sns.subscribe(TOPIC, "carrier-pigeon" as "email", "a@example.com"),
      () => sns.subscribe(TOPIC, "email", "a@example.com\r\nBcc: b@example.com"),
      () => sns.unsubscribe(TOPIC),
      () => sns.getSubscriptionAttributes("PendingConfirmation"),
      () => sns.listSubscriptionsByTopic(TOPIC, ""),
    ];
    for (const call of refused) await expect(call()).rejects.toBeInstanceOf(ProtocolInputError);
    expect(fake.requests).toHaveLength(0);
  });
});

describe("the pager reads the plane check makes", () => {
  it("GetTopicAttributes reads a map with no prototype, a 30 KiB policy included, as the SDK does", async () => {
    const policy = JSON.stringify({ Version: "2012-10-17", Statement: [{ Sid: "x".repeat(30_000) }] });
    const res = xmlAnswer(
      wrap(
        "GetTopicAttributes",
        attributes({ Policy: policy, TopicArn: TOPIC, SubscriptionsConfirmed: "1", ["__proto__"]: "just a key" }),
      ),
    );
    const attrs = await snsClient(serviceOptions(new Fake(() => res).transport)).getTopicAttributes(TOPIC);
    const out = (await sdkSend(new SNSClient(sdkConfig(res)), new GetTopicAttributesCommand({ TopicArn: TOPIC }))) as {
      Attributes: Record<string, string>;
    };
    expect(Object.getPrototypeOf(attrs)).toBeNull();
    expect(attrs.Policy).toBe(policy);
    expect({ ...attrs }).toEqual({ ...out.Attributes });
    expect(Object.hasOwn(attrs, "__proto__")).toBe(true);
  });

  it("an attribute named twice is malformed, never one of the two", async () => {
    const res = xmlAnswer(
      wrap(
        "GetTopicAttributes",
        "<Attributes><entry><key>Policy</key><value>a</value></entry><entry><key>Policy</key><value>b</value></entry></Attributes>",
      ),
    );
    const e = await rejection(snsClient(serviceOptions(new Fake(() => res).transport)).getTopicAttributes(TOPIC));
    expect(e).toMatchObject({ kind: "malformed" });
  });

  it("ListSubscriptionsByTopic pages through collectPages; a pending subscription keeps its marker", async () => {
    const member = (arn: string, protocol: string, endpoint: string) =>
      `<member><TopicArn>${TOPIC}</TopicArn><Protocol>${protocol}</Protocol><SubscriptionArn>${arn}</SubscriptionArn><Owner>111122223333</Owner><Endpoint>${endpoint}</Endpoint></member>`;
    const pages = [
      xmlAnswer(
        wrap(
          "ListSubscriptionsByTopic",
          `<Subscriptions>${member(SUB, "email", "a@example.com")}</Subscriptions><NextToken>n1</NextToken>`,
        ),
      ),
      xmlAnswer(
        wrap(
          "ListSubscriptionsByTopic",
          `<Subscriptions>${member("PendingConfirmation", "https", "https://x.example.com/")}</Subscriptions>`,
        ),
      ),
    ];
    const fake = new Fake((_r, n) => pages[n] as ReturnType<typeof xmlAnswer>);
    const sns = snsClient(serviceOptions(fake.transport));
    const subs = await collectPages((t) => sns.listSubscriptionsByTopic(TOPIC, t), { maxPages: 5, maxItems: 100 });
    expect(subs).toEqual([
      { subscriptionArn: SUB, owner: "111122223333", protocol: "email", endpoint: "a@example.com", topicArn: TOPIC },
      {
        subscriptionArn: "PendingConfirmation",
        owner: "111122223333",
        protocol: "https",
        endpoint: "https://x.example.com/",
        topicArn: TOPIC,
      },
    ]);
    expect(fake.form(1).get("NextToken")).toBe("n1");
  });

  it("GetSubscriptionAttributes reads a filter policy, so the plane can refuse one", async () => {
    const res = xmlAnswer(
      wrap("GetSubscriptionAttributes", attributes({ FilterPolicy: '{"code":["nothing"]}', Protocol: "email" })),
    );
    const attrs = await snsClient(serviceOptions(new Fake(() => res).transport)).getSubscriptionAttributes(SUB);
    expect(attrs.FilterPolicy).toBe('{"code":["nothing"]}');
  });

  it("GetDataProtectionPolicy returns the policy, or null for an empty or missing one", async () => {
    const sns = (body: string) => snsClient(serviceOptions(new Fake(() => xmlAnswer(body)).transport));
    const doc = '{"Name":"x","Version":"2021-06-01","Statement":[]}';
    expect(
      await sns(
        wrap("GetDataProtectionPolicy", `<DataProtectionPolicy>${doc.replace(/"/g, "&quot;")}</DataProtectionPolicy>`),
      ).getDataProtectionPolicy(TOPIC),
    ).toBe(doc);
    expect(
      await sns(
        wrap("GetDataProtectionPolicy", "<DataProtectionPolicy></DataProtectionPolicy>"),
      ).getDataProtectionPolicy(TOPIC),
    ).toBeNull();
    expect(await sns(wrap("GetDataProtectionPolicy", "")).getDataProtectionPolicy(TOPIC)).toBeNull();
  });
});
