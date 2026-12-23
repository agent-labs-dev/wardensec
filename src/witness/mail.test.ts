import { createHash, generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { seal } from "../authority/kernel/seal.js";
import { gateMail } from "../notify/deliver.js";
import { assuranceLine, type LetterInput, letterDraft, letterDue, letterSubject } from "./courier/letter.js";
import {
  courierMark,
  framedSubject,
  frameMail,
  installSeal,
  MAIL_LINE_MAX_CHARS,
  MAIL_RULE,
  MAIL_RULE_LINES,
  mailText,
  wrapWords,
} from "./courier/mail.js";

// Warden mail: the result first, the install check words and the one mail rule at the foot, the daily letter with
// its approvers line, and the courier mark a webhook body carries.

const GENESIS = createHash("sha256").update("genesis").digest("hex");

describe("the install fingerprint and the notifier mark (C34)", () => {
  it("the notifier mark is four seal words of sha256(domain ‖ sending key SPKI)", () => {
    const spki = () =>
      generateKeyPairSync("ec", { namedCurve: "P-256" }).publicKey.export({ type: "spki", format: "der" });
    const k = spki();
    const expected = seal(
      createHash("sha256")
        .update(Buffer.concat([Buffer.from("wardensec.mark.v1\0"), k]))
        .digest("hex"),
    );
    expect(courierMark(k)).toBe(expected?.words.slice(0, 4).join(" "));
    expect(courierMark(k).split(" ")).toHaveLength(4);
    expect(courierMark(spki())).not.toBe(courierMark(k));
  });

  it("the install fingerprint is the six words of the first-signature hash, and nothing for anything else", () => {
    expect(installSeal(GENESIS)).toBe(seal(GENESIS)?.words.join(" "));
    expect(installSeal(null)).toBeNull();
    expect(installSeal("not a hash")).toBeNull();
  });

  it("frames every mail: the result first, then the install check words, what to compare them with, and the rule", () => {
    const m = frameMail({ subject: "s", lines: ["Body."] }, { install_seal: "a b c d e f" });
    expect(m.lines).toEqual([
      "Body.",
      "",
      "Install check words: a b c d e f",
      "Your console's Ledger shows the same words on its first record.",
      "",
      ...MAIL_RULE_LINES,
    ]);
    // Mechanism is said once, where it belongs: four words and claims about omitted contents stay out of the frame.
    expect(mailText(m)).not.toMatch(/four words|https?:|carries no findings|names no resource/);
    const bare = frameMail({ subject: "s", lines: ["Body."] }, { install_seal: null });
    expect(bare.lines[0]).toBe("Body.");
    expect(bare.lines).toContain("Install check words not read.");
    const beforeSignature = frameMail(
      { subject: "s", lines: ["Body."] },
      { install_seal: null, install_id: "abcdefgh" },
    );
    expect(beforeSignature.lines).toContain("Install check words not read. Install ID: abcdefgh.");
    // No line names a Witness or a signature: the mail is the framed lines, joined.
    const text = mailText(m);
    expect(text).not.toMatch(/Watchdog|Signature:/);
    expect(text.split("\n")).toEqual(m.lines);
  });

  it("names the account in the subject by its last four digits, within what SNS accepts", () => {
    expect(
      frameMail({ subject: "Under attack: case k-1", lines: ["x"] }, { install_seal: null, account: "111122223333" })
        .subject,
    ).toBe("Under attack: case k-1 (account ending 3333)");
    expect(framedSubject("s", undefined)).toBe("s");
    expect(framedSubject("s", "not-an-account")).toBe("s");
    const long = framedSubject("x".repeat(120), "111122223333");
    expect(long.length).toBeLessThanOrEqual(99);
    expect(long.endsWith("... (account ending 3333)")).toBe(true);
  });
});

describe("the mail rule", () => {
  it("has one footer with only subscription and unsubscribe instructions", () => {
    const expected = [
      "Paste unopened subscription links into warden alerts confirm",
      "in an AWS session. Ignore the unsubscribe link AWS adds below.",
    ];
    expect(MAIL_RULE_LINES).toEqual(expected);
    expect(MAIL_RULE).toBe(expected.join(" "));
    expect(MAIL_RULE_LINES.every((line) => line.length <= MAIL_LINE_MAX_CHARS)).toBe(true);
    expect(MAIL_RULE.split(/\s+/).length).toBeLessThanOrEqual(40);
  });

  it("wraps on words and cuts only a word longer than a line", () => {
    expect(wrapWords("a b c", 3)).toEqual(["a b", "c"]);
    expect(wrapWords(`${"x".repeat(85)} y`)).toEqual(["x".repeat(78), "xxxxxxx y"]);
  });
});

it("prints the configured console host as plain text, and the gate admits it", () => {
  const mail = frameMail({ subject: "Run", lines: [] }, { install_seal: null, consoleHost: "console.example.test" });
  expect(mailText(mail)).toContain("Use your saved console address.");
  expect(mailText(mail)).toContain("console.example.test.");
  expect(
    mailText(
      frameMail({ subject: "Run", lines: [] }, { install_seal: null, consoleHost: "https://example.test/path" }),
    ),
  ).not.toContain("example.test");
  expect(mailText(mail)).not.toContain("https://");
  // The run mail with its console line still passes the install service's mail gate: no link, no ask.
  const run = frameMail(
    { subject: "Warden full run COMPLETE: 0 new, 0 critical open at run end", lines: ["Run: full, COMPLETE."] },
    { install_seal: null, consoleHost: "console.example.test" },
  );
  expect(gateMail(run, "run", { packs: ["core"], canaries: ["wardensec-canary-7QmZ"] })).toMatchObject({ ok: true });
});

describe("the daily letter", () => {
  const input: LetterInput = {
    runs: { full_complete: 1, log_complete: 23, failed: 0 },
    findings: { new: 2, changed: 0, resolved: 1, open_critical: 0, open_high: 3 },
    unread_scopes: 1,
    chain: {
      full: { count: 412, seal: "kindle quiet basalt lantern spark morrow" },
      log: { count: 9120, seal: "hollow tinder slate ward decoy north" },
    },
    authority: { landed: 1, kinds: ["suppress"], keepers: 1 },
    license: [],
    delivery: { email_sent: 3, webhook_accepted: 25, webhook_sent: 25 },
    assurance: {
      keepers: 1,
      key_class: "synced",
      organisation_guard: false,
      signed_on: "2026-10-01",
    },
  };

  it("reads as the design has it, every line within 80 columns and no link", () => {
    const d = letterDraft(input);
    expect(d.subject).toBe("Daily report: 2 new findings, 0 critical open");
    const text = d.lines.join("\n");
    expect(d.lines.slice(0, 2).join(" ")).toBe(
      "Daily report for the last 24 hours. Review it on the Runs page of your console.",
    );
    expect(text).toContain("Runs: 1 Full scan and 23 Change checks complete.");
    expect(text).not.toMatch(/COMPLETE|0 failed/);
    expect(text).toContain("Findings: 2 new, 0 changed, 1 fixed. Open: 0 critical, 3 high.");
    expect(text).toContain("Not read in yesterday's scans: 1 scope. The Coverage page lists it.");
    expect(d.lines.join(" ")).toContain(
      "Chain: full #412 kindle quiet basalt lantern spark morrow; log #9120 hollow tinder slate ward decoy north.",
    );
    expect(text).toContain("Signed records: 1 new (suppress), by 1 approver.");
    expect(text).toContain("Yesterday AWS accepted 3 mails; 25 of 25 webhooks were accepted.");
    expect(text).toContain("Organization policy: none.");
    expect(text).not.toContain("Not read:");
    expect(text).not.toMatch(/Watchdog|watchdog/);
    expect(d.lines.every((l) => l.length <= MAIL_LINE_MAX_CHARS)).toBe(true);
    expect(text).not.toMatch(/https?:/);
  });

  it("says the counts cover the report day and where the scans and resources are, only when findings were read", () => {
    const line = "Counts cover the report day. Open Runs for the scans and Findings for resource details.";
    expect(letterDraft(input).lines.join(" ")).toContain(line);
    expect(letterDraft({ ...input, findings: null }).lines.join(" ")).not.toContain(line);
  });

  it("carries the assurance line, and says when it was not read", () => {
    expect(assuranceLine(input.assurance)).toBe("Approvers: 1, synced passkey, as signed on 1 Oct 2026.");
    expect(letterDraft(input).lines.join(" ")).toContain("Approvers: 1, synced passkey, as signed on 1 Oct 2026.");
    expect(assuranceLine(null)).toBe("Approvers: not read.");
    const unreadGuard = letterDraft({
      ...input,
      assurance: { ...(input.assurance as NonNullable<LetterInput["assurance"]>), organisation_guard: null },
    }).lines.join(" ");
    expect(unreadGuard).toContain("Not read: organization policy.");
    expect(unreadGuard).not.toContain("Organization policy: none.");
    expect(
      assuranceLine({
        ...(input.assurance as NonNullable<LetterInput["assurance"]>),
        keepers: 2,
        key_class: "attested_hardware",
        organisation_guard: true,
      }),
    ).toBe("Approvers: 2, verified hardware key, as signed on 1 Oct 2026.");
  });

  it("never prints a pass for what it did not read", () => {
    const none = letterDraft({ ...input, runs: null, findings: null, unread_scopes: null });
    expect(none.subject).toBe("Daily report: findings not read");
    expect(letterSubject({ ...input, findings: null })).toBe("Daily report: findings not read");
    const text = none.lines.join("\n");
    expect(text).toContain("Not read: runs, findings, coverage.");
    expect(text).not.toMatch(/Runs: |Findings: /);
    expect(text).not.toContain("PASS");
  });

  it("caps every number at nine digits, so no line holds twelve in a row", () => {
    const big = letterDraft({ ...input, runs: { full_complete: 1e15, log_complete: 1e15, failed: 1e15 } });
    expect(big.lines.join("\n")).not.toMatch(/[0-9]{12}/);
  });

  it("goes in the first cycle at or after 07:00 local time", () => {
    const at = (iso: string) => Date.parse(iso);
    expect(letterDue(at("2026-10-19T07:05:00Z"), at("2026-10-19T06:05:00Z"), 0)).toBe(true);
    expect(letterDue(at("2026-10-19T08:05:00Z"), at("2026-10-19T07:05:00Z"), 0)).toBe(false);
    expect(letterDue(at("2026-10-19T06:59:00Z"), at("2026-10-19T05:59:00Z"), 0)).toBe(false);
    expect(letterDue(at("2026-10-19T09:00:00Z"), null, 0)).toBe(true);
    // UTC+2: 07:00 local is 05:00Z.
    expect(letterDue(at("2026-10-19T05:10:00Z"), at("2026-10-19T04:10:00Z"), 120)).toBe(true);
    // A missed morning is caught by the next cycle the same day.
    expect(letterDue(at("2026-10-19T11:00:00Z"), at("2026-10-19T03:00:00Z"), 0)).toBe(true);
  });
});
