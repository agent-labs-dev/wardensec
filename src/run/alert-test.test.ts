import { ListSubscriptionsByTopicCommand, PublishCommand } from "@aws-sdk/client-sns";
import { expect, it, vi } from "vitest";
import { fold } from "../authority/kernel/fold.js";
import { stateKeys } from "../model/index.js";
import * as history from "../notify/alert-publishes.js";
import { alertTestTime } from "../notify/alert-test.js";
import { silentLog } from "../state/__fixtures__/fakes.js";
import type { StateStore } from "../state/index.js";
import { ACCOUNT, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { publishNoticeTests } from "./alert-test.js";
import type { GateContext } from "./lifecycle.js";

it("publishes a labelled Notice test before scan selection, once per signed request", async () => {
  const ledger = new Ledger();
  const keeper = keeperId(1);
  const key = newKey(keeper);
  ledger.genesis([key]);
  const notice = ledger.put("witness.test", keeper, { route: "notice" }, { key });
  ledger.put("witness.test", keeper, { route: "pager" }, { key });
  const state = fold(ledger.input(), ledger.now());
  const topic = `arn:aws:sns:eu-west-1:${ACCOUNT}:wardensec-notice`;
  const send = vi.fn((command: ListSubscriptionsByTopicCommand | PublishCommand) =>
    Promise.resolve(
      command instanceof ListSubscriptionsByTopicCommand
        ? !command.input.NextToken
          ? { Subscriptions: [], NextToken: "second-page" }
          : { Subscriptions: [{ TopicArn: topic, Protocol: "email", SubscriptionArn: `${topic}:fixture` }] }
        : { MessageId: "fixture" },
    ),
  );
  const client = vi.fn(() => ({ send }));
  const ctx = {
    run: { home_region: "eu-west-1", config: { config: { partition: "aws" } }, clock: { now: () => ledger.t } },
    clients: { client },
    log: silentLog,
  } as unknown as GateContext;
  const bytes = new Map<string, Uint8Array>();
  const scope = { instance_id: "wd-1", profile: "full" } satisfies StateStore["scope"];
  const store = {
    scope,
    getBytes: (name: string) => Promise.resolve(bytes.get(name) ?? null),
    putBytesOnce: (name: string, value: Uint8Array) => {
      if (bytes.has(name)) return Promise.resolve("idempotent");
      bytes.set(name, value);
      return Promise.resolve("written");
    },
  } as unknown as StateStore;
  const received = vi.spyOn(history, "recordNotice").mockRejectedValue(new Error("receipt unavailable"));
  await publishNoticeTests(ctx, state, store, ACCOUNT);
  expect(received).toHaveBeenCalledExactlyOnceWith(store, ledger.t, "alert-test", "fixture");
  await publishNoticeTests(ctx, state, store, ACCOUNT);
  expect(client).toHaveBeenCalledWith("sns", { account: ACCOUNT, region: "eu-west-1" }, { singleAttempt: true });
  const messages = send.mock.calls.flatMap(([cmd]) => (cmd instanceof PublishCommand ? [cmd.input] : []));
  expect(messages).toEqual([
    {
      TopicArn: topic,
      Subject: "Warden alert test",
      Message: "TEST RUN: this is a test notice from Warden",
    },
  ]);
  expect(alertTestTime(bytes.get(stateKeys.alertTest(scope, notice.body_sha256, "receipt")) ?? null)).toBe(ledger.t);
});
