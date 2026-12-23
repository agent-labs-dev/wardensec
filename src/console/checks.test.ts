import { describe, expect, it } from "vitest";
import { CHECK_IDS, CHECK_REFUSED, type CheckAnswer, type CheckId } from "../checks/catalogue.js";
import { createObsLogger } from "../log.js";
import { checksCaller, invokeCheck, parseCheckAnswer } from "./checks.js";

const answer = (check: CheckId, over: Record<string, unknown> = {}): Record<string, unknown> => ({
  check,
  status: "needed",
  source: "aws",
  at: "2026-10-22T09:00:00Z",
  items: [{ subject: "wardensec.example.com", status: "needed", reason: "ns_mismatch" }],
  ...over,
});

describe("the checks function's answer, for every check Install offers", () => {
  it("takes each check's own answer, and only for that check", () => {
    for (const id of CHECK_IDS) {
      const a = answer(id) as unknown as CheckAnswer;
      expect(parseCheckAnswer(a, id), id).toEqual(a);
      const other = CHECK_IDS.find((c) => c !== id) as CheckId;
      expect(parseCheckAnswer(a, other), id).toBeNull();
    }
  });

  it("refuses a status, reason, subject or field outside the closed shape", () => {
    const id: CheckId = "dns_delegation";
    const item = (over: Record<string, unknown>) => ({
      items: [{ subject: "wardensec.example.com", status: "needed", reason: "ns_mismatch", ...over }],
    });
    for (const bad of [
      answer(id, { status: "fine" }),
      answer(id, { source: "attacker" }),
      answer(id, { at: "yesterday" }),
      answer(id, { extra: 1 }),
      answer(id, item({ reason: "free text" })),
      answer(id, item({ status: "limited" })),
      answer(id, item({ subject: '<img src=x onerror="1">' })),
      answer(id, item({ label: "x" })),
      answer(id, { items: Array.from({ length: 201 }, () => item({}).items[0]) }),
      null,
      "done",
    ]) {
      expect(parseCheckAnswer(bad, id), JSON.stringify(bad)?.slice(0, 80)).toBeNull();
    }
  });

  it("accepts bounded masked email recipients and rejects unmasked addresses", () => {
    const valid = answer("email_confirmed", {
      email_recipients: { "wardensec-pager": [{ hint: "a***@e***", state: "gone" }] },
    });
    expect(parseCheckAnswer(valid, "email_confirmed")).toEqual(valid);
    expect(parseCheckAnswer({ ...valid, check: "dns_delegation" }, "dns_delegation")).toBeNull();
    expect(
      parseCheckAnswer(
        {
          ...valid,
          email_recipients: { "wardensec-pager": [{ hint: "alice@example.invalid", state: "gone" }] },
        },
        "email_confirmed",
      ),
    ).toBeNull();
  });

  it("falls back to the legacy email request only on an explicit refusal", async () => {
    const legacy = answer("email_confirmed");
    const absent = {
      check: null,
      status: null,
      source: null,
      at: null,
      items: null,
      seen_at: null,
      probes: null,
      email_recipients: null,
      refused: null,
    };
    const bodies: unknown[] = [];
    expect(
      await invokeCheck("email_confirmed", (body) => {
        bodies.push(body);
        return Promise.resolve({ ...absent, ...(body.recipient_states ? { refused: CHECK_REFUSED } : legacy) });
      }),
    ).toEqual(legacy);
    expect(bodies).toEqual([{ check: "email_confirmed", recipient_states: true }, { check: "email_confirmed" }]);

    const limited = answer("email_confirmed", { status: "limited", at: null, source: null, items: [] });
    bodies.length = 0;
    expect(
      await invokeCheck("email_confirmed", (body) => {
        bodies.push(body);
        return Promise.resolve(limited);
      }),
    ).toEqual(limited);
    expect(bodies).toHaveLength(1);
  });

  it("never invokes for an id outside the list", async () => {
    const call = checksCaller({}, createObsLogger({ level: "silent" }));
    expect(await call("secrets_dump" as CheckId)).toBeNull();
  });
});
