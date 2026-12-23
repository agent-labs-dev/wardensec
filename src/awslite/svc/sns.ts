import { isWardenSubject, pagerSubject } from "../pager-subject.js";
import { ProtocolInputError } from "../protocol.js";
import { queryClient } from "../query.js";
import { list, map, opt, req, str, struct } from "../shape.js";
import { hasControlCharacter } from "../sigv4.js";
import { XML_LIMITS, type XmlLimits } from "../xml.js";
import { ARN, checkPattern, checkText, checkToken, clientOptions, type ServiceOptions, utf8Bytes } from "./service.js";

// SNS (query): the Witness's alarm and report topics (3.8 step 18, 3.11) and the plane reads of the pager (3.8 step 9,
// PAGER).

const VERSION = "2010-03-31";

const TOPIC_ARN = /^arn:aws(-[a-z]+)*:sns:[a-z0-9-]+:\d{12}:[A-Za-z0-9_-]{1,256}(\.fifo)?$/;
const SUBSCRIPTION_ARN = /^arn:aws(-[a-z]+)*:sns:[a-z0-9-]+:\d{12}:[A-Za-z0-9_-]{1,256}(\.fifo)?:[0-9a-f-]{36}$/;
// AWS's rule for a subject: ASCII, starting with a letter, number or punctuation mark, no line break or control
// character, under 100 characters.
const SUBJECT = /^[A-Za-z0-9!-/:-@[-`{-~][\x20-\x7e]{0,98}$/;
const MESSAGE_BYTES = 262_144;
const ATTRIBUTES_TEXT: XmlLimits = Object.freeze({ ...XML_LIMITS, maxTextChars: 65_536 });

export type SubscriptionProtocol =
  | "http"
  | "https"
  | "email"
  | "email-json"
  | "sms"
  | "sqs"
  | "application"
  | "lambda"
  | "firehose";
const PROTOCOLS: ReadonlySet<string> = new Set<SubscriptionProtocol>([
  "http",
  "https",
  "email",
  "email-json",
  "sms",
  "sqs",
  "application",
  "lambda",
  "firehose",
]);

export interface PublishOptions {
  readonly subject?: string | undefined;
}

export interface Subscription {
  // An ARN, or "PendingConfirmation" until the endpoint confirms.
  readonly subscriptionArn: string;
  readonly owner: string | null;
  readonly protocol: string;
  readonly endpoint: string | null;
  readonly topicArn: string;
}

export interface SnsClient {
  publish(topicArn: string, message: string, opts?: PublishOptions): Promise<{ readonly messageId: string }>;
  /** `userAgent`: what CloudTrail records as the caller's agent (the install gate names the record it applies). */
  subscribe(
    topicArn: string,
    protocol: SubscriptionProtocol,
    endpoint: string,
    o?: { readonly userAgent?: string },
  ): Promise<{ readonly subscriptionArn: string }>;
  unsubscribe(subscriptionArn: string): Promise<void>;
  getTopicAttributes(topicArn: string): Promise<Readonly<Record<string, string>>>;
  listSubscriptionsByTopic(
    topicArn: string,
    token: string | null,
  ): Promise<{ readonly items: readonly Subscription[]; readonly next: string | null }>;
  getSubscriptionAttributes(subscriptionArn: string): Promise<Readonly<Record<string, string>>>;
  // Null when the topic has no data-protection policy.
  getDataProtectionPolicy(topicArn: string): Promise<string | null>;
}

const Attributes = map(str({ maxLength: 65_536 }), { maxEntries: 64 });

function topic(v: string): string {
  return checkPattern(v, TOPIC_ARN, "topic ARN");
}

function subscription(v: string): string {
  return checkPattern(v, SUBSCRIPTION_ARN, "subscription ARN");
}

export function snsClient(opts: ServiceOptions): SnsClient {
  const client = queryClient({ ...clientOptions("sns", opts), version: VERSION, flavor: "query" });
  const attributesCall = { xmlLimits: ATTRIBUTES_TEXT };
  return {
    async publish(topicArn, message, o = {}) {
      checkText(message, "message", { max: MESSAGE_BYTES });
      if (utf8Bytes(message) > MESSAGE_BYTES) throw new ProtocolInputError("message is over 256 KiB");
      // Warden publishes nothing under SNS's default subject: a publish without its own is refused here.
      if (!isWardenSubject(o.subject)) throw new ProtocolInputError("a subject of its own is required");
      checkPattern(o.subject, SUBJECT, "subject");
      const subject = pagerSubject(o.subject);
      checkPattern(subject, SUBJECT, "subject");
      const r = await client.call(
        "Publish",
        // In the order the SDK sends them, so the bytes equal its bytes.
        { Message: message, TopicArn: topic(topicArn), Subject: subject },
        struct({ MessageId: req(str({ pattern: /^[\x21-\x7e]{1,128}$/ })) }),
      );
      return { messageId: r.value.MessageId };
    },

    async subscribe(topicArn, protocol, endpoint, o = {}) {
      if (!PROTOCOLS.has(protocol)) throw new ProtocolInputError("protocol is not one SNS has");
      checkText(endpoint, "endpoint", { max: 2048 });
      if (hasControlCharacter(endpoint)) throw new ProtocolInputError("endpoint holds a control character");
      const r = await client.call(
        "Subscribe",
        { TopicArn: topic(topicArn), Protocol: protocol, Endpoint: endpoint, ReturnSubscriptionArn: true },
        struct({ SubscriptionArn: req(str({ pattern: SUBSCRIPTION_ARN })) }),
        o.userAgent === undefined ? {} : { userAgent: o.userAgent },
      );
      return { subscriptionArn: r.value.SubscriptionArn };
    },

    async unsubscribe(subscriptionArn) {
      await client.call("Unsubscribe", { SubscriptionArn: subscription(subscriptionArn) }, struct({}));
    },

    async getTopicAttributes(topicArn) {
      const r = await client.call(
        "GetTopicAttributes",
        { TopicArn: topic(topicArn) },
        struct({ Attributes: opt(Attributes) }),
        attributesCall,
      );
      return r.value.Attributes ?? Object.freeze(Object.create(null) as Record<string, string>);
    },

    async listSubscriptionsByTopic(topicArn, token) {
      const r = await client.call(
        "ListSubscriptionsByTopic",
        { TopicArn: topic(topicArn), NextToken: checkToken(token) },
        struct({
          Subscriptions: opt(
            list(
              struct({
                SubscriptionArn: req(str({ maxLength: 2048 })),
                Owner: opt(str({ maxLength: 64 })),
                Protocol: req(str({ maxLength: 64 })),
                Endpoint: opt(str({ maxLength: 2048 })),
                TopicArn: req(str({ pattern: ARN })),
              }),
              { maxItems: 100 },
            ),
          ),
          NextToken: opt(str({ maxLength: 8192 })),
        }),
      );
      return {
        items: (r.value.Subscriptions ?? []).map((s) => ({
          subscriptionArn: s.SubscriptionArn,
          owner: s.Owner,
          protocol: s.Protocol,
          endpoint: s.Endpoint,
          topicArn: s.TopicArn,
        })),
        next: r.value.NextToken,
      };
    },

    async getSubscriptionAttributes(subscriptionArn) {
      const r = await client.call(
        "GetSubscriptionAttributes",
        { SubscriptionArn: subscription(subscriptionArn) },
        struct({ Attributes: opt(Attributes) }),
        attributesCall,
      );
      return r.value.Attributes ?? Object.freeze(Object.create(null) as Record<string, string>);
    },

    async getDataProtectionPolicy(topicArn) {
      const r = await client.call(
        "GetDataProtectionPolicy",
        { ResourceArn: topic(topicArn) },
        struct({ DataProtectionPolicy: opt(str({ maxLength: 65_536 })) }),
        attributesCall,
      );
      // AWS answers an empty element for a topic with no policy.
      const p = r.value.DataProtectionPolicy;
      return p === null || p === "" ? null : p;
    },
  };
}
