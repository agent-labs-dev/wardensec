import { emberDisposition, emberPrincipalHash, isExpectedEmberTouch } from "../../embers/controls.js";
import { buildMatchSet, matchEvent } from "../../embers/match.js";
import type { TrailEvent } from "../event.js";
import { hit, type LaneHit, type LaneReason, type LaneRuleContext } from "./lr-shared.js";

export function lr02(e: TrailEvent, ctx: LaneRuleContext): readonly LaneHit[] {
  const em = ctx.embers;
  if (em === null || em.watch.length === 0) return [];

  const u = e.userIdentity;
  const touches = matchEvent(em.match ?? buildMatchSet(em.salt, em.watch, null), {
    eventSource: e.eventSource,
    awsRegion: e.awsRegion ?? e.region,
    recipientAccountId: e.account,
    userIdentity: { type: u.type, accessKeyId: u.accessKeyId, sessionContext: { sessionIssuer: u.sessionIssuer } },
    requestParameters: e.requestParameters?.structure(),
    resources: e.resources?.structure(),
  });
  if (touches.length === 0) return [];

  const principals = [
    emberPrincipalHash(u.arn),
    u.type === "AssumedRole" ? emberPrincipalHash(u.sessionIssuer?.arn) : undefined,
  ];
  let expected: LaneReason<"LR-02"> | undefined;
  for (const touch of touches) {
    const disposition =
      em.controls && em.registered?.has(touch.h)
        ? emberDisposition(em.controls, touch, {
            time: e.eventTime,
            source: e.eventSource,
            name: e.eventName,
            principals,
          })
        : undefined;
    if (isExpectedEmberTouch(disposition?.label)) {
      if (disposition?.label === "drill") expected = "ember_drill";
      else expected ??= "ember_excepted";
      continue;
    }
    const reason: LaneReason<"LR-02"> =
      disposition?.label === "during_drill"
        ? "ember_during_drill"
        : touch.kind === "access_key"
          ? "ember_credential"
          : touch.via === "caller"
            ? "ember_session"
            : "ember_resource";
    return [hit("LR-02", "critical", e, reason)];
  }
  return expected === undefined ? [] : [hit("LR-02", "info", e, expected)];
}
