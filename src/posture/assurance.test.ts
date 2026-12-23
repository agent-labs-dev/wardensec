import { describe, expect, it } from "vitest";
import { ASSURANCE_ROWS, assuranceDriftCodes } from "../rules/selfcodes/core.js";
import { assuranceLine, organisationLine } from "../witness/courier/letter.js";
import { baselineFacts } from "./__fixtures__/posture.js";
import {
  type AssuranceRow,
  assuranceOf,
  assuranceText,
  driftCodes,
  driftRead,
  letterAssuranceOf,
  PostureFacts,
  parsePosture,
  summaryLines,
} from "./assurance.js";

// the assurance panel. Every row of 9.1 carries its fixed attacker_needs sentence and its step up; a row without one
// fails here. Posture never raises a code; only drift does.

// The 16 rows of 9.1, in order. The two posture rows of 9.2 (node, installer_mfa) follow.
const NINE_ONE = [
  "keys",
  "clone_detection",
  "keepers",
  "locks",
  "critical_confirmation",
  "floors",
  "witness",
  "guard",
  "containment_hold",
  "defend_code",
  "records_kept",
  "notice_channels",
  "signing_page_name",
  "cluster_audit_log",
  "licence",
] as const;
// Rows whose design step up is "(none)" in the baseline.
const NO_STEP_UP = new Set(["records_kept", "licence", "installer_mfa"]);

const byId = (rows: readonly AssuranceRow[]) => new Map(rows.map((r) => [r.id, r]));

it("counts an observed network sensor departure in Health", () => {
  const rows = assuranceOf(baselineFacts({ flow_logs: { signed: "on", live: "off" } }));
  expect(rows.find((r) => r.id === "flow_logs")).toMatchObject({
    drift: true,
    attacker_needs: "The hub stack holds off. The signed value is on.",
  });
  expect(summaryLines(rows)).toContain("1 row departed from what was signed: Network sensor.");
});

describe("the panel's rows", () => {
  const rows = assuranceOf(baselineFacts());

  it("has every row of 9.1 in order, then the two posture rows, each exactly once", () => {
    expect(rows.map((r) => r.id)).toEqual([...NINE_ONE, "node", "installer_mfa"]);
    expect(rows.map((r) => r.id)).toEqual(ASSURANCE_ROWS.filter((id) => id !== "flow_logs"));
  });

  it("gives every row a fixed attacker_needs sentence and, unless the design says none, a step up", () => {
    for (const r of rows) {
      expect(r.attacker_needs, r.id).toMatch(/^[A-Z0-9].*[.]$/);
      expect(r.label.length, r.id).toBeGreaterThan(0);
      if (NO_STEP_UP.has(r.id)) expect(r.step_up, r.id).toBeNull();
      else {
        expect(r.step_up, r.id).not.toBeNull();
        expect(r.step_up?.text, r.id).toMatch(/^[A-Z].*[.]$/);
      }
    }
  });

  it("says the baseline sentences of 9.1", () => {
    const m = byId(rows);
    expect(m.get("keys")?.attacker_needs).toBe(
      "Ana: synced passkey. To sign as Ana, someone needs their password-manager account and a device it runs on.",
    );
    expect(m.get("clone_detection")?.attacker_needs).toContain("cannot tell a copy of a synced passkey");
    expect(m.get("keepers")?.attacker_needs).toContain("One approver. Dangerous changes wait");
    expect(m.get("locks")?.attacker_needs).toBe(
      "Quieting 12 hours. Access, people and keys 24 hours. Defend settings 24 hours. Orders 24 hours, then a day of rehearsal. Trust, model, egress 72 hours. Critical acts 15 minutes, early reverts 30.",
    );
    expect(m.get("floors")?.attacker_needs).toBe("Every passkey may sign everything.");
    expect(m.get("witness")?.attacker_needs).toContain(
      "In this account. An administrator of this account can silence it.",
    );
    expect(m.get("guard")?.step_up?.text).toContain("not in the account that creates the organization.");
    expect(m.get("guard")?.step_up?.text).not.toContain("Watchdog");
    expect(m.get("defend_code")?.attacker_needs).toContain("2 identities besides the deploy role");
    expect(m.get("signing_page_name")?.attacker_needs).toBe(
      "An AWS-assigned name (sign-abc123.example-aws.com). Losing that resource means starting approvals over.",
    );
    expect(m.get("licence")?.attacker_needs).toBe("Defend.");
    expect(m.get("installer_mfa")?.attacker_needs).toContain("MFA is your identity provider's job");
    expect(m.get("node")?.attacker_needs).toContain("The scanner shares nodes with your workloads");
  });

  it("offers the member-account guard step only when Warden is in a member account", () => {
    const m = byId(assuranceOf(baselineFacts({ guard: { signed: "none", live: "none", member_account: true } })));
    expect(m.get("guard")?.step_up?.text).toContain("Add the organization policy with Warden in a member account");
  });

  it("has no step up for an own domain, and offers the spare before the hardware key", () => {
    const m = byId(
      assuranceOf(
        baselineFacts({
          signing: { kind: "own_domain", host: "sign.example.org" },
          keepers: [{ name: "Ana", key_class: "synced", keys: 2 }],
        }),
      ),
    );
    expect(m.get("signing_page_name")?.step_up).toBeNull();
    expect(m.get("signing_page_name")?.attacker_needs).toContain("Your domain (sign.example.org)");
    expect(m.get("keys")?.step_up?.text).toContain("Add a hardware key");
    expect(byId(rows).get("keys")?.step_up?.text).toContain("Add a spare passkey");
  });
});

describe("posture versus drift", () => {
  it("the baseline has no drift and raises no code", () => {
    const rows = assuranceOf(baselineFacts());
    expect(rows.filter((r) => r.drift)).toEqual([]);
    expect(driftCodes(rows)).toEqual([]);
    expect(driftRead(rows).rows.every((r) => !r.drift)).toBe(true);
  });

  it("marks drift only where the live state is weaker than signed", () => {
    const cases: [Partial<PostureFacts>, string][] = [
      [{ keepers_at_signed: 2 }, "keepers"],
      [{ key_class_at_signed: "attested_hardware" }, "keys"],
      [{ confirmation: { signed: "terminal_hardware", live: "email" } }, "critical_confirmation"],
      [{ floors_unmet: 1 }, "floors"],
      [{ witness: { signed: "separate_account", live: "this_account", checks_ok: null } }, "witness"],
      [{ witness: { signed: "separate_account", live: "separate_account", checks_ok: false } }, "witness"],
      [{ guard: { signed: "organisation", live: "none", member_account: true } }, "guard"],
      [{ containment: { signed: "organisation", live: "reassertion" } }, "containment_hold"],
      [{ defend_code: { identities: 3, at_signed: 2 } }, "defend_code"],
      [{ records: { locked: false } }, "records_kept"],
      [{ channels: { email: 1, other: 0, at_signed: 2 } }, "notice_channels"],
      [{ audit_log: { signed: "on", live: "off" } }, "cluster_audit_log"],
      [{ node: { signed_dedicated: true, live_dedicated: false } }, "node"],
    ];
    for (const [over, id] of cases) {
      const drifted = assuranceOf(baselineFacts(over)).filter((r) => r.drift);
      expect(
        drifted.map((r) => r.id),
        id,
      ).toEqual([id]);
    }
  });

  it("raises ASSURANCE_DRIFT by severity table: critical for the guard, high for an approver lost since signing", () => {
    const guard = driftCodes(
      assuranceOf(baselineFacts({ guard: { signed: "organisation", live: "none", member_account: true } })),
    );
    expect(guard).toEqual([{ code: "ASSURANCE_DRIFT", subject: "guard", severity: "critical" }]);
    // No code is wired to exactly the keepers row's drift yet, so ASSURANCE_DRIFT says it.
    expect(driftCodes(assuranceOf(baselineFacts({ keepers_at_signed: 2 })))).toEqual([
      { code: "ASSURANCE_DRIFT", subject: "keepers", severity: "high" },
    ]);
    expect(assuranceDriftCodes(driftRead(assuranceOf(baselineFacts({ records: { locked: false } }))).rows)).toEqual([
      { code: "ASSURANCE_DRIFT", subject: "records_kept", severity: "high" },
    ]);
  });

  it("a stronger live state than signed is never drift", () => {
    const rows = assuranceOf(
      baselineFacts({
        keepers: [
          { name: "Ana", key_class: "attested_hardware", keys: 2 },
          { name: "Ben", key_class: "attested_hardware", keys: 1 },
        ],
        witness: { signed: "this_account", live: "separate_account", checks_ok: true },
        guard: { signed: "none", live: "organisation", member_account: true },
        audit_log: { signed: "off", live: "on" },
        channels: { email: 1, other: 1, at_signed: 1 },
        node: { signed_dedicated: false, live_dedicated: true },
      }),
    );
    expect(rows.filter((r) => r.drift)).toEqual([]);
  });
});

describe("the facts are parsed, and slots carry only what 9.1 allows", () => {
  it("refuses a fact that is not exactly the declared shape", () => {
    expect(parsePosture(baselineFacts())).not.toBeNull();
    const bad: unknown[] = [
      { ...baselineFacts(), extra: 1 },
      baselineFacts({ keepers: [{ name: "Ana‮", key_class: "synced", keys: 1 }] }),
      baselineFacts({ keepers: [{ name: "Ana\n", key_class: "synced", keys: 1 }] }),
      { ...baselineFacts(), signing: { kind: "aws_assigned", host: "<b>x</b>" } },
      { ...baselineFacts(), licence: "everything" },
      { ...baselineFacts(), signed_on: "yesterday" },
      null,
    ];
    for (const b of bad) expect(parsePosture(b)).toBeNull();
  });

  it("names Defend's identities by count only, never by name", () => {
    const keys = Object.keys(PostureFacts.shape.defend_code.unwrap().shape);
    expect(keys.sort()).toEqual(["at_signed", "identities"]);
  });
});

describe("the letter line and the text form", () => {
  it("gives the daily letter its one line from the facts", () => {
    const a = letterAssuranceOf(baselineFacts());
    expect(assuranceLine(a)).toBe("Approvers: 1, synced passkey, as signed on 1 Oct 2026.");
    expect(a === null ? null : organisationLine(a)).toBe("Organization policy: none.");
    expect(letterAssuranceOf(baselineFacts({ signed_on: null }))).toBeNull();
  });

  it("prints every row with its sentence and step up, drifted rows named first", () => {
    const text = assuranceText(assuranceOf(baselineFacts({ records: { locked: false } }))).join("\n");
    expect(text.split("\n")[0]).toBe("1 row departed from what was signed: Records kept.");
    for (const id of NINE_ONE) expect(text).toContain(assuranceOf(baselineFacts()).find((r) => r.id === id)?.label);
    expect(text).toContain("Step up: Add a spare passkey");
    expect(assuranceText(assuranceOf(baselineFacts()))[0]).toBe("Every row is as signed.");
  });
});

describe("a live value no run read", () => {
  const unreadCases: readonly [string, Partial<PostureFacts>, string][] = [
    ["guard", { guard: { signed: "none", live: null, member_account: null } }, "guard"],
    ["containment_hold", { containment: { signed: "reassertion", live: null } }, "containment_hold"],
    ["defend_code", { defend_code: null }, "defend_code"],
    ["records_kept", { records: { locked: null } }, "records_kept"],
    ["notice_channels", { channels: null }, "notice_channels"],
    ["cluster_audit_log", { audit_log: null }, "cluster_audit_log"],
    ["licence", { licence: null }, "licence"],
    ["node", { node: { signed_dedicated: null, live_dedicated: null } }, "node"],
  ];

  it.each(unreadCases)("%s: the row says not read, cannot depart, and is not counted as signed", (_n, over, id) => {
    const facts = parsePosture(baselineFacts(over));
    expect(facts).not.toBeNull();
    const rows = assuranceOf(facts as PostureFacts);
    // Every row is still there, once, in the same order.
    expect(rows.map((r) => r.id)).toEqual(assuranceOf(baselineFacts()).map((r) => r.id));
    const row = rows.find((r) => r.id === id);
    expect(row).toMatchObject({ value: "unknown", drift: false, unread: true, step_up: null });
    expect(rows.filter((r) => r.unread === true)).toHaveLength(1);
    const lines = summaryLines(rows);
    expect(lines[0]).toBe("No row that was read departed from what was signed.");
    expect(lines[1]).toBe(`1 row not read: ${row?.label}.`);
    expect(assuranceText(rows).join("\n")).toContain(`${row?.label} (not read)`);
  });

  it("raises no drift code for a row it did not read, and still reports a row it read that departed", () => {
    const facts = baselineFacts({ defend_code: null, records: { locked: false } });
    const rows = assuranceOf(facts);
    expect(driftCodes(rows).map((c) => c.subject)).toEqual(["records_kept"]);
    expect(summaryLines(rows)[0]).toBe("1 row departed from what was signed: Records kept.");
  });

  it("writes the letter's guard as not read, not as absent", () => {
    const a = letterAssuranceOf(baselineFacts({ guard: { signed: "none", live: null, member_account: null } }));
    expect(a?.organisation_guard).toBeNull();
    // Not read is never printed as absent: the letter lists it under "Not read" (src/witness/mail.test.ts).
    expect(a === null ? "absent" : organisationLine(a)).toBeNull();
    expect(assuranceLine(a)).toBe("Approvers: 1, synced passkey, as signed on 1 Oct 2026.");
  });

  it("shows no Watchdog row, and no departure, for a signed ledger that binds none", () => {
    const rows = assuranceOf(baselineFacts({ witness: { signed: "none", live: "none", checks_ok: null } }));
    expect(rows.find((r) => r.id === "witness")).toBeUndefined();
    expect(rows.some((r) => r.drift)).toBe(false);
    expect(JSON.stringify(rows)).not.toContain("Watchdog");
  });
});
