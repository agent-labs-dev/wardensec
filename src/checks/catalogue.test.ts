import { describe, expect, it } from "vitest";
import { MAX_PRICE } from "../llm/tiers.js";
import {
  CHECK_IDS,
  CHECK_REFUSED,
  CHECKS,
  CHECKS_PLACEMENT_ACTIONS,
  CHECKS_ROLE_ACTIONS,
  callClaimKey,
  MAX_PROBES_PER_DAY,
  minuteKey,
  overallStatus,
  PROBE_WORST_USD,
  parseCheckRequest,
  probeClaimKey,
  probeClaimPrefix,
  probeSpend,
  REASON_WORDS,
  REASONS,
} from "./catalogue.js";

// The checks function's input is one check id from a fixed enum, and nothing else.

describe("the checks catalog", () => {
  it("is the closed list of the guided steps that read", () => {
    expect([...CHECK_IDS]).toEqual([
      "bedrock_access",
      "dns_delegation",
      "email_confirmed",
      "eks_access_entries",
      "org_trusted_access",
    ]);
    for (const id of CHECK_IDS) {
      expect(CHECKS[id].id).toBe(id);
      expect(CHECKS[id].step.length).toBeGreaterThan(0);
      expect(CHECKS[id].console).toMatch(/^https:\/\/([a-z{}]+\.)?console\.aws\.amazon\.com\//);
    }
  });

  it("makes each check's reads as its own role (a member account's cluster through that account's read role)", () => {
    for (const id of CHECK_IDS) {
      for (const action of CHECKS[id].reads) {
        const roleActions = expect(CHECKS_ROLE_ACTIONS, `${id} ${action}`);
        if (action === "bedrock:InvokeModel") roleActions.not.toContain(action);
        else roleActions.toContain(action);
      }
    }
  });

  it("gives its role only claim writes and no wildcard", () => {
    for (const action of [...CHECKS_ROLE_ACTIONS, ...CHECKS_PLACEMENT_ACTIONS]) expect(action).not.toMatch(/[*?]/);
    const writes = CHECKS_ROLE_ACTIONS.filter(
      (a) => !/^[a-z0-9-]+:(Get|List|Describe)/.test(a) && a !== "sts:AssumeRole",
    );
    expect(writes).toEqual(["s3:PutObject"]);
  });

  it("words every reason, and says only what a read proved", () => {
    expect(Object.keys(REASON_WORDS).sort()).toEqual([...REASONS].sort());
    for (const r of REASONS) expect(REASON_WORDS[r]).toMatch(/^[A-Z].*[.]$/);
  });

  it("calls a set of items done only when every one is done or not needed", () => {
    const i = (status: "done" | "needed" | "unknown" | "not_needed") => ({
      subject: "s",
      status,
      reason: "ns_match" as const,
    });
    expect(overallStatus([])).toBe("unknown");
    expect(overallStatus([i("done"), i("done")])).toBe("done");
    expect(overallStatus([i("done"), i("not_needed")])).toBe("done");
    expect(overallStatus([i("not_needed")])).toBe("not_needed");
    expect(overallStatus([i("done"), i("needed")])).toBe("needed");
    expect(overallStatus([i("needed"), i("unknown")])).toBe("unknown");
  });
});

describe("the request", () => {
  it("is exactly {check: <id>}", () => {
    for (const id of CHECK_IDS) expect(parseCheckRequest({ check: id })).toEqual({ ok: true, check: id });
    expect(parseCheckRequest(JSON.parse('{"check":"dns_delegation"}'))).toEqual({ ok: true, check: "dns_delegation" });
  });

  it("allows a literal recipient opt-in only for the email check", () => {
    expect(parseCheckRequest({ check: "email_confirmed", recipient_states: true })).toEqual({
      ok: true,
      check: "email_confirmed",
      recipient_states: true,
    });
    for (const event of [
      { check: "email_confirmed", recipient_states: false },
      { check: "email_confirmed", recipient_states: true, topic: "other" },
      { check: "dns_delegation", recipient_states: true },
    ])
      expect(parseCheckRequest(event)).toEqual({ ok: false, code: CHECK_REFUSED });
  });

  it("refuses an address, an account, a URL, unexpected keys or anything that is not a plain object", () => {
    const refused = { ok: false, code: CHECK_REFUSED };
    for (const event of [
      null,
      undefined,
      "bedrock_access",
      ["bedrock_access"],
      {},
      { check: "bedrock_access", account: "111122223333" },
      { check: "dns_delegation", zone: "example.invalid" },
      { check: "https://example.invalid/" },
      { check: "BEDROCK_ACCESS" },
      { check: "bedrock_access " },
      { check: 1 },
      { check: ["bedrock_access"] },
      { id: "bedrock_access" },
      Object.assign(Object.create({ polluted: true }) as object, { check: "bedrock_access" }),
      new (class {
        check = "bedrock_access";
      })(),
    ])
      expect(parseCheckRequest(event), JSON.stringify(event) ?? String(event)).toEqual(refused);
  });
});

describe("the claims", () => {
  const at = new Date("2026-10-22T09:41:37.123Z");

  it("claims a check per UTC minute and a probe per slot per UTC day, under the function's own prefix", () => {
    expect(minuteKey(at)).toBe("20261022T0941");
    expect(callClaimKey("wardensec", "email_confirmed", at)).toBe(
      "wardensec/wardensec/checks/calls/email_confirmed/20261022T0941.json",
    );
    expect(probeClaimKey("wardensec", at, 1)).toBe("wardensec/wardensec/checks/probes/2026-10-22/01.json");
    expect(probeClaimKey("wardensec", at, 10)).toBe("wardensec/wardensec/checks/probes/2026-10-22/10.json");
    for (const slot of [0, 11, 1.5]) expect(() => probeClaimKey("wardensec", at, slot)).toThrow(RangeError);
  });

  it("prices the day's probes for the agents' day budget, counting each slot once and no other key", () => {
    const keys = [
      probeClaimKey("wardensec", at, 1),
      probeClaimKey("wardensec", at, 2),
      probeClaimKey("wardensec", at, 2),
      probeClaimKey("wardensec", new Date("2026-10-21T23:59:00Z"), 3),
      `${probeClaimPrefix("wardensec", "2026-10-22")}11.json`,
      `${probeClaimPrefix("wardensec", "2026-10-22")}../01.json`,
      callClaimKey("wardensec", "bedrock_access", at),
    ];
    expect(probeSpend(keys, "2026-10-22")).toEqual({ day: "2026-10-22", usd: 2 * PROBE_WORST_USD });
    expect(probeSpend([], "2026-10-22").usd).toBe(0);
  });

  it("holds a probe's worst case above what one probe can cost at the dearest list price", () => {
    const worst = (64 * MAX_PRICE.prompt + 1 * MAX_PRICE.completion) / 1_000_000;
    expect(PROBE_WORST_USD).toBeGreaterThanOrEqual(worst);
    expect(MAX_PROBES_PER_DAY).toBe(10);
  });
});
