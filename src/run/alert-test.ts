import { ListSubscriptionsByTopicCommand } from "@aws-sdk/client-sns";
import type { FoldState } from "../authority/kernel/fold.js";
import { stateKeys } from "../model/index.js";
import { recordNotice } from "../notify/alert-publishes.js";
import { alertTests, alertTestTime, publishAlertTest } from "../notify/alert-test.js";
import { ALERT_TEST_MAIL } from "../notify/words.js";
import { errorInfo } from "../obs/errors.js";
import type { StateStore } from "../state/index.js";
import { removalStarted } from "../verifier/removal.js";
import type { GateContext } from "./lifecycle.js";
import { pagerPublishCommand } from "./pager-publish.js";
import { noticeTopicArn } from "./push.js";
import { scanReadPass } from "./scan-read.js";

export async function publishNoticeTests(
  ctx: GateContext,
  state: FoldState,
  store: StateStore,
  account: string,
): Promise<void> {
  if (removalStarted(state) !== undefined) return;
  const tests = alertTests(state, "notice");
  if (tests.length === 0) return;
  const region = ctx.run.home_region;
  const sns = ctx.clients.client("sns", { account, region }, { singleAttempt: true });
  const topic = noticeTopicArn(ctx.run.config.config.partition, region, account);
  const claim = (hash: string) => stateKeys.alertTest(store.scope, hash, "claim");
  const receipt = (hash: string) => stateKeys.alertTest(store.scope, hash, "receipt");
  for (const test of tests) {
    try {
      await publishAlertTest(test, {
        now: () => ctx.run.clock.now(),
        acceptedAt: async (hash) =>
          alertTestTime(await scanReadPass("cases_and_render_state", () => store.getBytes(receipt(hash), 48))),
        confirmedRoute: async () => {
          let token: string | undefined;
          const signal = AbortSignal.timeout(3_000);
          for (let i = 0; i < 10; i++) {
            const page = await scanReadPass("cases_and_render_state", () =>
              sns.send(new ListSubscriptionsByTopicCommand({ TopicArn: topic, NextToken: token }), {
                abortSignal: signal,
              }),
            );
            if (
              (page.Subscriptions ?? []).some(
                (s) =>
                  s.TopicArn === topic &&
                  (s.Protocol === "email" || s.Protocol === "email-json") &&
                  s.SubscriptionArn?.startsWith(`${topic}:`) === true,
              )
            )
              return true;
            token = page.NextToken;
            if (!token) break;
          }
          return false;
        },
        claim: async (hash) =>
          (await store.putBytesOnce(claim(hash), Buffer.from("{}"), "application/json")) === "written",
        publish: async () => {
          const accepted = await sns.send(
            pagerPublishCommand({
              TopicArn: topic,
              Subject: ALERT_TEST_MAIL.subject,
              Message: ALERT_TEST_MAIL.message,
            }),
            { abortSignal: AbortSignal.timeout(3_000) },
          );
          if (!accepted.MessageId) throw new Error("Alert test acknowledgement missing");
          await recordNotice(store, ctx.run.clock.now(), "alert-test", accepted.MessageId).catch((e) =>
            ctx.log.warn("push.notify.undelivered", { destination: "email", error: errorInfo(e) }),
          );
        },
        accept: async (hash, at) => {
          await store.putBytesOnce(receipt(hash), Buffer.from(String(at)), "application/json");
        },
      });
    } catch (e) {
      ctx.log.warn("push.notify.undelivered", { destination: "notice", error: errorInfo(e) });
    }
  }
}
