import { describe, expect, it } from "vitest";
import { delivered, envelope, indexOf, SCOPE } from "./__fixtures__/night.js";
import { ACCT, ADMIN_DOCUMENT, at, attachUserPolicy, event, mallory } from "./__fixtures__/templates.js";
import { knownPolicies } from "./known-policies.js";

// The policy reader (T3): the document of a customer policy, as the policy writes an index proves set it.

describe("the customer policies the index proves", () => {
  const arn = `arn:aws:iam::${ACCT}:policy/break-glass`;
  const policy = (eventName: string, s: number, request: Record<string, unknown>, response: unknown = null) =>
    event({
      userIdentity: mallory(),
      eventName,
      eventTime: at(s),
      readOnly: false,
      requestParameters: request,
      responseElements: response,
    });
  const create = (doc: unknown, s: number) =>
    policy("CreatePolicy", s, { policyName: "break-glass", policyDocument: JSON.stringify(doc) }, { policy: { arn } });
  const read = (records: Record<string, unknown>[]) => {
    const trigger = attachUserPolicy(mallory(), "ops", arn, 60);
    const bodies = [...records, trigger].map(envelope);
    return knownPolicies(delivered(trigger), bodies, indexOf(bodies), SCOPE);
  };

  it("names the document of a policy made or given a new default version minutes before", () => {
    expect(read([create(ADMIN_DOCUMENT, 0)])?.document(arn)).toBe(JSON.stringify(ADMIN_DOCUMENT));
    const v2 = policy("CreatePolicyVersion", 10, {
      policyArn: arn,
      policyDocument: JSON.stringify(ADMIN_DOCUMENT),
      setAsDefault: true,
    });
    expect(read([create({ Statement: [] }, 0), v2])?.document(arn)).toBe(JSON.stringify(ADMIN_DOCUMENT));
    const notDefault = policy("CreatePolicyVersion", 10, { policyArn: arn, policyDocument: "{}" });
    expect(read([create(ADMIN_DOCUMENT, 0), notDefault])?.document(arn)).toBe(JSON.stringify(ADMIN_DOCUMENT));
  });

  it("says nothing of a policy switched to another version, written twice in one second, or never seen", () => {
    const set = policy("SetDefaultPolicyVersion", 10, { policyArn: arn, versionId: "v1" });
    expect(read([create(ADMIN_DOCUMENT, 0), set])?.document(arn)).toBeNull();
    const same = policy("CreatePolicyVersion", 0, { policyArn: arn, policyDocument: "{}", setAsDefault: true });
    expect(read([create(ADMIN_DOCUMENT, 0), same])?.document(arn)).toBeNull();
    expect(read([])?.document(arn)).toBeNull();
  });

  it("is not held up by a failed write or another service's same-named write, whose bodies are never kept", () => {
    const trigger = attachUserPolicy(mallory(), "ops", arn, 60);
    const creation = create(ADMIN_DOCUMENT, 0);
    const failed = { ...create(ADMIN_DOCUMENT, 5), errorCode: "AccessDenied" };
    const other = { ...create(ADMIN_DOCUMENT, 6), eventSource: "iot.amazonaws.com" };
    const bodies = [creation, trigger].map(envelope);
    const index = indexOf([...bodies, envelope(failed), envelope(other)]);
    expect(knownPolicies(delivered(trigger), bodies, index, SCOPE)?.document(arn)).toBe(JSON.stringify(ADMIN_DOCUMENT));
  });

  it("requires the exact indexed write and a strictly earlier, fresh and unambiguous default", () => {
    const trigger = attachUserPolicy(mallory(), "ops", arn, 60);
    const creation = create(ADMIN_DOCUMENT, 1);
    const index = indexOf([envelope(creation)]);
    for (const bodies of [[], [envelope({ ...creation, requestParameters: { policyDocument: "{}" } })]])
      expect(knownPolicies(delivered(trigger), bodies, index, SCOPE)).toBeNull();
    expect(read([create(ADMIN_DOCUMENT, -900)])?.document(arn)).toBeNull();
    expect(read([create(ADMIN_DOCUMENT, 60)])?.document(arn)).toBeNull();
    expect(read([creation, policy("DeletePolicy", 30, { policyArn: arn })])?.document(arn)).toBeNull();
  });
});
