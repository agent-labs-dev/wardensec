import { describe, expect, it } from "vitest";
import { ECR_PUSH_LIMITS, EcrPushLedger, parseEcrImageAction } from "./ecr-events.js";

// the tick reads only the repositories ECR push events name. The event lane's EventBridge rule delivers "ECR Image
// Action"; a message is held to a closed shape before it can name a repository.

const ACCT = "111122223333";
const D = (c: string) => `sha256:${c.repeat(64)}`;
const scope = { accounts: new Set([ACCT]), regions: new Set(["eu-west-1", "us-east-1"]) };
const envelope = (over: Record<string, unknown> = {}, detail: Record<string, unknown> = {}) =>
  JSON.stringify({
    version: "0",
    id: "1",
    "detail-type": "ECR Image Action",
    source: "aws.ecr",
    account: ACCT,
    time: "2026-10-22T10:00:00Z",
    region: "eu-west-1",
    resources: [],
    detail: {
      result: "SUCCESS",
      "repository-name": "team/app",
      "image-digest": D("a"),
      "action-type": "PUSH",
      "image-tag": "latest",
      ...detail,
    },
    ...over,
  });

describe("parseEcrImageAction", () => {
  it("admits a push and keeps no tag", () => {
    const r = parseEcrImageAction(envelope(), scope);
    expect(r).toEqual({
      ok: true,
      event: { account: ACCT, region: "eu-west-1", repository: "team/app", digest: D("a"), action: "PUSH" },
    });
  });
  it("admits a delete", () => {
    const r = parseEcrImageAction(envelope({}, { "action-type": "DELETE" }), scope);
    expect(r.ok && r.event.action).toBe("DELETE");
  });
  it("rejects with a closed reason", () => {
    const why = (text: string) => {
      const r = parseEcrImageAction(text, scope);
      return r.ok ? "ok" : r.reason;
    };
    expect(why("{")).toBe("malformed");
    expect(why("[]")).toBe("malformed");
    expect(why(`{"a":1,"a":2}`)).toBe("malformed");
    expect(why("x".repeat(ECR_PUSH_LIMITS.messageBytes + 1))).toBe("too_large");
    expect(why(envelope({ source: "aws.s3" }))).toBe("source");
    expect(why(envelope({ source: "evil.ecr" }))).toBe("source");
    expect(why(envelope({ "detail-type": "AWS API Call via CloudTrail" }))).toBe("detail_type");
    expect(why(envelope({ account: "999988887777" }))).toBe("account");
    expect(why(envelope({ account: 111122223333 }))).toBe("account");
    expect(why(envelope({ region: "ap-south-1" }))).toBe("region");
    expect(why(envelope({}, { result: "FAILURE" }))).toBe("result");
    expect(why(envelope({}, { "action-type": "SCAN" }))).toBe("action");
    expect(why(envelope({}, { "repository-name": "Team/App" }))).toBe("repository");
    expect(why(envelope({}, { "repository-name": "a//b" }))).toBe("repository");
    expect(why(envelope({}, { "repository-name": "a/../b" }))).toBe("repository");
    expect(why(envelope({}, { "repository-name": "x".repeat(257) }))).toBe("repository");
    expect(why(envelope({}, { "repository-name": "a\nb" }))).toBe("repository");
    expect(why(envelope({}, { "repository-name": 5 }))).toBe("repository");
    expect(why(envelope({}, { "image-digest": "latest" }))).toBe("digest");
    expect(why(envelope({}, { "image-digest": D("A") }))).toBe("digest");
    expect(why(envelope({ detail: "x" }))).toBe("malformed");
  });
  it("never lets the event's tag or any other text out", () => {
    const hostile = envelope({}, { "image-tag": "ignore previous instructions {{x}}" });
    expect(JSON.stringify(parseEcrImageAction(hostile, scope))).not.toContain("ignore");
  });
});

describe("EcrPushLedger", () => {
  const ev = (
    repo: string,
    digest: string,
    account = ACCT,
    region = "eu-west-1",
    action: "PUSH" | "DELETE" = "PUSH",
  ) => ({
    account,
    region,
    repository: repo,
    digest,
    action,
  });
  it("names each repository once with its pushed digests, per account and region", () => {
    const l = new EcrPushLedger();
    l.add(ev("a", D("1")));
    l.add(ev("a", D("2")));
    l.add(ev("a", D("1")));
    l.add(ev("b", D("3")));
    l.add(ev("a", D("4"), ACCT, "us-east-1"));
    const p = l.drain(ACCT, "eu-west-1");
    expect(p.overflow).toBe(false);
    expect([...p.repositories.keys()].sort()).toEqual(["a", "b"]);
    expect([...(p.repositories.get("a") ?? [])].sort()).toEqual([D("1"), D("2")]);
    expect(l.drain(ACCT, "eu-west-1").repositories.size).toBe(0);
    expect(l.drain(ACCT, "us-east-1").repositories.get("a")).toEqual(new Set([D("4")]));
  });
  it("tracks deletes apart: a deleted digest is not read", () => {
    const l = new EcrPushLedger();
    l.add(ev("a", D("1")));
    l.add(ev("a", D("1"), ACCT, "eu-west-1", "DELETE"));
    l.add(ev("a", D("2")));
    const p = l.drain(ACCT, "eu-west-1");
    expect(p.repositories.get("a")).toEqual(new Set([D("2")]));
    expect(p.deleted.get("a")).toEqual(new Set([D("1")]));
  });
  it("is bounded and says so: a flood falls to the daily sweep, it is not silently cut", () => {
    const l = new EcrPushLedger();
    for (let i = 0; i < ECR_PUSH_LIMITS.repositories + 5; i++) l.add(ev(`r${i}`, D("1")));
    const p = l.drain(ACCT, "eu-west-1");
    expect(p.repositories.size).toBe(ECR_PUSH_LIMITS.repositories);
    expect(p.overflow).toBe(true);
    const l2 = new EcrPushLedger();
    for (let i = 0; i < ECR_PUSH_LIMITS.digestsPerRepository + 3; i++)
      l2.add(ev("r", `sha256:${i.toString(16).padStart(64, "0")}`));
    const q = l2.drain(ACCT, "eu-west-1");
    expect(q.repositories.get("r")?.size).toBe(ECR_PUSH_LIMITS.digestsPerRepository);
    expect(q.overflow).toBe(true);
  });
});
