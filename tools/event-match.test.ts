import { describe, expect, it } from "vitest";
import { matchesEvent, renderInput } from "./event-match.js";

// The offline matcher answers as EventBridge documents each operator
// (https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-create-pattern-operators.html), and refuses the rest.

describe("the offline EventBridge matcher", () => {
  it("matches prefix, suffix and wildcard on strings only", () => {
    expect(matchesEvent({ a: [{ prefix: "ward" }] }, { a: "wardensec-hub" })).toBe(true);
    expect(matchesEvent({ a: [{ suffix: "/Role" }] }, { a: "arn:aws:iam::1:role/Role" })).toBe(true);
    expect(matchesEvent({ a: [{ suffix: "/Role" }] }, { a: "arn:aws:iam::1:role/RoleX" })).toBe(false);
    expect(matchesEvent({ a: [{ wildcard: "arn:*:x/wd-*" }] }, { a: "arn:aws:x/wd-1" })).toBe(true);
    expect(matchesEvent({ a: [{ wildcard: "arn:*:x/wd-*" }] }, { a: "arn:aws:x/other" })).toBe(false);
    expect(matchesEvent({ a: [{ prefix: "1" }] }, { a: 1 })).toBe(false);
  });

  it("matches a prefix or suffix in any case under equals-ignore-case", () => {
    const blind = { a: [{ suffix: { "equals-ignore-case": "/Wardensec-Defend-DenyAll" } }] };
    expect(matchesEvent(blind, { a: "arn:aws:iam::1:policy/wardensec/Wardensec-Defend-DenyAll" })).toBe(true);
    expect(matchesEvent(blind, { a: "ARN:AWS:IAM::1:POLICY/WARDENSEC/WARDENSEC-DEFEND-DENYALL" })).toBe(true);
    expect(matchesEvent(blind, { a: "arn:aws:iam::1:policy/wardensec/wardensec-defend-denyallx" })).toBe(false);
    expect(matchesEvent({ a: [{ prefix: { "equals-ignore-case": "WARD" } }] }, { a: "wardensec-hub" })).toBe(true);
    expect(() => matchesEvent({ a: [{ wildcard: { "equals-ignore-case": "w*" } }] }, { a: "w" })).toThrow();
    expect(() =>
      matchesEvent({ a: [{ "anything-but": { prefix: { "equals-ignore-case": "w" } } }] }, { a: "x" }),
    ).toThrow();
  });

  it("never matches anything-but on a missing field, and takes a list or a prefix", () => {
    expect(matchesEvent({ a: [{ "anything-but": "x" }] }, {})).toBe(false);
    expect(matchesEvent({ a: [{ "anything-but": ["x", "y"] }] }, { a: "y" })).toBe(false);
    expect(matchesEvent({ a: [{ "anything-but": ["x", "y"] }] }, { a: "z" })).toBe(true);
    expect(matchesEvent({ a: [{ "anything-but": { prefix: "wd" } }] }, { a: "wd-1" })).toBe(false);
    expect(matchesEvent({ a: [{ "anything-but": { prefix: "wd" } }] }, { a: "other" })).toBe(true);
  });

  it("matches a boolean literally and an array field when any element matches", () => {
    expect(matchesEvent({ a: [false] }, { a: false })).toBe(true);
    expect(matchesEvent({ a: [false] }, { a: true })).toBe(false);
    expect(matchesEvent({ a: ["x"] }, { a: ["y", "x"] })).toBe(true);
    expect(matchesEvent({ a: { n: [{ prefix: "wd" }] } }, { a: [{ n: "app" }, { n: "wd-1" }] })).toBe(true);
    expect(matchesEvent({ a: { n: [{ prefix: "wd" }] } }, { a: [{ n: "app" }] })).toBe(false);
  });

  it("refuses an operator it does not model and a two-leaf pattern over an array of objects", () => {
    expect(() => matchesEvent({ a: [{ numeric: [">", 1] }] }, { a: 2 })).toThrow(/not modeled/);
    expect(() => matchesEvent({ a: { n: ["x"], m: ["y"] } }, { a: [{ n: "x", m: "y" }] })).toThrow(/one leaf/);
  });

  it("renders an input transformer's quoted template, a missing path as nothing", () => {
    const t = { InputPathsMap: { who: "$.detail.who", gone: "$.detail.gone" }, InputTemplate: '"<who> did it<gone>."' };
    expect(renderInput(t, { detail: { who: "arn:aws:iam::1:user/a" } })).toBe("arn:aws:iam::1:user/a did it.");
    expect(() => renderInput({ ...t, InputTemplate: '"<nobody>"' }, {})).toThrow(/do not define/);
  });
});
