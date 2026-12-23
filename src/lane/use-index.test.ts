import { describe, expect, it } from "vitest";
import { ACCT, OTHER, ROLE, T0, USER } from "./rules/__fixtures__/lane.js";
import { UseIndex } from "./use-index.js";

const role = ROLE("Worker");
const target = `arn:aws:iam::${ACCT}:role/service-role/tasks/Worker`;
const creator = USER("Creator");
const eventTime = new Date(T0).toISOString();

describe("live role activity", () => {
  it("holds a path-qualified role for a live session even without the assume event", () => {
    const index = new UseIndex();
    index.add({ eventTime, userIdentity: role });
    const used = (arn: string, start = T0) => index.used({ kind: "role", arn }, start, creator.arn);
    expect(used(target)).toBe(true);
    expect(used(target.replace(ACCT, OTHER))).toBe(false);
    expect(used(target, T0 + 1)).toBe(false);
  });

  it("links only the creator's known session key across role path spellings", () => {
    const index = new UseIndex();
    index.add({
      eventTime,
      userIdentity: creator,
      eventSource: "sts.amazonaws.com",
      eventName: "AssumeRole",
      requestParameters: { roleArn: target },
      responseElements: { credentials: { accessKeyId: role.accessKeyId } },
    });
    const arn = role.sessionContext.sessionIssuer.arn;
    expect(index.used({ kind: "role", arn }, T0, null)).toBe(true);
    index.add({ eventTime, userIdentity: role });
    expect(index.used({ kind: "role", arn: target }, T0, creator.arn)).toBe(false);
    index.add({ eventTime, userIdentity: { ...role, accessKeyId: "another-session" } });
    expect(index.used({ kind: "role", arn: target }, T0, creator.arn)).toBe(true);
  });
});
