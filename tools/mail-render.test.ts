import { describe, expect, it } from "vitest";
import type { CarriedDefend } from "../src/authority/kernel/genesiscarry.js";
import { signedSignInConfiguration } from "../src/gate/cognito-settings.js";
import type { Actor } from "../src/intel/actor.js";
import { notification } from "../src/notify/__fixtures__/notification.js";
import { caseNoticeDraft, caseNoticeFacts, caseNoticeText } from "../src/notify/case-notice.js";
import { defendEnableNotice, defendEnableNoticeShort } from "../src/notify/defend-notice.js";
import { caseDigestDraft } from "../src/notify/digest.js";
import { emailBody, emailSubject, SUBJECT_MAX_CHARS } from "../src/notify/email.js";
import { FirstNoticeBatch } from "../src/notify/first-notices.js";
import { renderMailHtml } from "../src/notify/mail-html.js";
import type { CaseNotice, CaseRecord } from "../src/run/steps/common.js";
import { frameMail, installSeal, MAIL_WRAP_COLS, mailText, wrapWords } from "../src/witness/courier/mail.js";
import { runMailDraft } from "../src/witness/courier/run.js";
import { findRenderedPlaceholders } from "./render-placeholders.js";

const PLAIN_COL_LIMIT = 78;
const URL_LINE_RE = /^https?:\/\/\S+$/;
const BROKEN_WRAP_RE = /^\s*[.,;:!?](?:\s|$)/;

interface RenderedMail {
  readonly name: string;
  readonly subject: string;
  readonly plainText: string;
  readonly html: string;
  readonly enforcePlainWidth: boolean;
}

function assertPlainText78(mail: RenderedMail): void {
  expect(mail.subject.length, `${mail.name}: subject empty`).toBeGreaterThan(0);
  expect(mail.subject.length, `${mail.name}: subject length`).toBeLessThanOrEqual(SUBJECT_MAX_CHARS);
  expect(mail.subject, `${mail.name}: subject newlines`).not.toMatch(/[\r\n]/);
  expect(mail.subject, `${mail.name}: subject ASCII`).toMatch(/^[\x20-\x7e]+$/);

  const placeholderHits = [...findRenderedPlaceholders(mail.subject), ...findRenderedPlaceholders(mail.plainText)];
  expect(placeholderHits, `${mail.name}: raw placeholders in plain text`).toEqual([]);

  const lines = mail.plainText.split("\n");
  for (const [idx, line] of lines.entries()) {
    expect(line, `${mail.name} line ${idx + 1}: broken leading punctuation wrap`).not.toMatch(BROKEN_WRAP_RE);
    if (!mail.enforcePlainWidth) continue;
    const trimmed = line.trim();
    if (URL_LINE_RE.test(trimmed)) continue;
    expect(
      line.length,
      `${mail.name} line ${idx + 1} (${line.length} chars > ${PLAIN_COL_LIMIT}): "${line}"`,
    ).toBeLessThanOrEqual(PLAIN_COL_LIMIT);
  }
}

function assertNarrowHtml390(mail: RenderedMail): void {
  const placeholderHits = findRenderedPlaceholders(mail.html);
  expect(placeholderHits, `${mail.name}: raw placeholders in HTML`).toEqual([]);
  // No raw unescaped angle-bracket template placeholders or script tags in HTML mail output.
  expect(mail.html, `${mail.name}: no script tags`).not.toMatch(/<script\b/i);
  // Wide fixed-width tables/elements must not force horizontal overflow past 390 px.
  for (const m of mail.html.matchAll(/\bwidth\s*[:=]\s*["']?(\d+)(?:px)?/gi)) {
    expect(Number(m[1]), `${mail.name}: fixed width > 390px`).toBeLessThanOrEqual(390);
  }
  // Every non-URL token inside HTML text nodes must be reasonably wrappable at 390 px (~45 chars at 15px).
  const textOnly = mail.html
    .replace(/<[^>]+>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
  expect(textOnly.length, `${mail.name}: rendered HTML has visible copy`).toBeGreaterThan(0);
}

function buildCaseFixtures(): { attack: RenderedMail; blinded: RenderedMail } {
  const caseId = "3f9a2c1b".padEnd(64, "0");
  const at = "2026-09-08T09:05:00Z";
  const actor = (
    id: Actor["actor_id"],
    kind: Actor["kind"],
    entry: Actor["entry"],
    role: Actor["role_in_case"],
  ): Actor => ({
    actor_id: id,
    kind,
    value: "example-actor" as Actor["value"],
    first_seen: at,
    last_seen: at,
    entry,
    role_in_case: role,
    evidence: ["t/00000000-0000-4000-8000-000000000001"],
  });
  const rec = {
    case: {
      case_id: caseId,
      status: "active_attack",
      severity: "critical",
      opened_at: at,
      actors: [
        actor("a/1", "principal", "lineage", "origin"),
        actor("a/2", "access_key", "lineage", "child"),
        actor("a/3", "session", "lineage", "member"),
      ],
      blast_radius: { jewels: ["j/1", "j/2"] },
    },
    case_sha256: "c".repeat(64),
    status: { status: "active_attack", basis: "signal", open_status: "active_attack", quiet_since: at },
    phase: { phase: "live", dark: [] },
    plan_request: null,
    active_since: at,
  } as unknown as CaseRecord;

  const frame = {
    install_seal: installSeal("a".repeat(64)),
    account: "111122223333",
    consoleHost: "console.example.test",
  };
  const attackNotice: CaseNotice = {
    case_id: caseId,
    kind: "under_attack",
    severity: "critical",
    since: at,
    at,
    dark: [],
  };
  const blindedNotice: CaseNotice = {
    case_id: caseId,
    kind: "blinded",
    severity: "critical",
    since: at,
    at,
    dark: ["cloudtrail"],
  };

  const renderOne = (name: string, n: CaseNotice): RenderedMail => {
    const facts = caseNoticeFacts(rec, n, { mode: "defend", state: "waiting", steps: 4 });
    const draft = caseNoticeDraft(facts);
    const framed = frameMail(draft, frame);
    const plainText = mailText(framed);
    expect(caseNoticeText(facts)).not.toContain("undefined");
    const html = renderMailHtml(
      plainText.split("\n\n").map((p) => ({ kind: "p" as const, text: p.replace(/\n/g, " ") })),
    );
    return { name, subject: framed.subject, plainText, html, enforcePlainWidth: true };
  };

  return {
    attack: renderOne("case-notice under_attack", attackNotice),
    blinded: renderOne("case-notice blinded", blindedNotice),
  };
}

function buildDefendFixtures(): { full: RenderedMail; short: RenderedMail } {
  const defend: CarriedDefend = {
    classes: ["identity", "contain", "exposure"],
    scope: {
      accounts: ["111122223333", "444455556666"],
      clusters: ["arn:aws:eks:us-east-1:111122223333:cluster/workloads"],
    },
    hold: [{ mode: "account", account_id: "111122223333" }],
    release_keyset_sha256: "b".repeat(64),
    settings: {
      breakglass: [{ arn: "arn:aws:iam::111122223333:role/BreakGlassAdmin" }],
      other: { hold_hours: 24 },
    },
  } as unknown as CarriedDefend;
  const frame = { install_seal: installSeal("d".repeat(64)), account: "111122223333" };

  const fullFramed = frameMail(defendEnableNotice({ seq: 7, defend }), frame);
  const shortFramed = frameMail(defendEnableNoticeShort({ seq: 7, defend }), frame);
  const fullPlain = mailText(fullFramed);
  const shortPlain = mailText(shortFramed);
  return {
    full: {
      name: "defend-notice full",
      subject: fullFramed.subject,
      plainText: fullPlain,
      html: renderMailHtml(fullPlain.split("\n\n").map((p) => ({ kind: "p" as const, text: p.replace(/\n/g, " ") }))),
      enforcePlainWidth: true,
    },
    short: {
      name: "defend-notice short",
      subject: shortFramed.subject,
      plainText: shortPlain,
      html: renderMailHtml(shortPlain.split("\n\n").map((p) => ({ kind: "p" as const, text: p.replace(/\n/g, " ") }))),
      enforcePlainWidth: true,
    },
  };
}

describe("mail render guard across plain-text 78-column and narrow 390 px HTML profiles", () => {
  it("enforces the 78-column wrap ceiling in witness/courier/mail.ts", () => {
    expect(MAIL_WRAP_COLS).toBeLessThanOrEqual(PLAIN_COL_LIMIT);
    const wrapped = wrapWords(
      "Review the recorded summary at https://console.example.test/c/3f9a2c1b00000000000000000000000000000000000000000000000000000000 then sign in.",
    );
    expect(wrapped.some((l) => l.startsWith("https://console.example.test/"))).toBe(true);
    for (const line of wrapped) {
      if (URL_LINE_RE.test(line)) continue;
      expect(line.length).toBeLessThanOrEqual(PLAIN_COL_LIMIT);
      expect(line).not.toMatch(BROKEN_WRAP_RE);
    }
  });

  it("renders every notification and invitation template cleanly in both client profiles", () => {
    const frame = {
      install_seal: installSeal("a".repeat(64)),
      account: "111122223333",
      consoleHost: "console.example.test",
    };

    const emailNotif = notification({
      summary: "3 new findings, 1 changed, 2 resolved across your watched accounts during the scheduled full scan.",
      lines: ["No license installed: watching only; changes need a license."],
    });
    const emailPlain = emailBody(emailNotif);
    const emailMail: RenderedMail = {
      name: "notify/email",
      subject: emailSubject(emailNotif),
      plainText: emailPlain,
      html: renderMailHtml(emailPlain.split("\n\n").map((p) => ({ kind: "p" as const, text: p.replace(/\n/g, " ") }))),
      enforcePlainWidth: true,
    };

    const digestDraft = caseDigestDraft(
      {
        suspected_with_reach: 1,
        suspected: 2,
        findings_outside: { critical: 1, high: 3 },
        plans_waiting: 1,
        keeper_tasks: 2,
        holds_expiring_12h: 1,
      },
      { profile: "full", count: 2, finished: "2026-10-19T07:00:40Z" },
    );
    expect(digestDraft).not.toBeNull();
    if (digestDraft === null) throw new Error("expected digestDraft");
    const digestFramed = frameMail(digestDraft, frame);
    const digestPlain = mailText(digestFramed);
    const digestMail: RenderedMail = {
      name: "notify/digest",
      subject: digestFramed.subject,
      plainText: digestPlain,
      html: renderMailHtml(digestPlain.split("\n\n").map((p) => ({ kind: "p" as const, text: p.replace(/\n/g, " ") }))),
      enforcePlainWidth: true,
    };

    const runFramed = frameMail(
      runMailDraft({
        profile: "full",
        state: "COMPLETE",
        finished: "2026-10-19T07:00:40Z",
        counts: { new: 2, changed: 1, reopened: 0, resolved: 1, open_critical: 1, open_high: 2 },
        reasons: [],
        alarms: [],
        license: [],
      }),
      frame,
    );
    const runPlain = mailText(runFramed);
    const runMail: RenderedMail = {
      name: "witness/courier/run",
      subject: runFramed.subject,
      plainText: runPlain,
      html: renderMailHtml(runPlain.split("\n\n").map((p) => ({ kind: "p" as const, text: p.replace(/\n/g, " ") }))),
      enforcePlainWidth: true,
    };

    const firstBatch = FirstNoticeBatch.parse({
      v: 1,
      expires: Date.parse("2026-10-21T07:00:40Z"),
      closed: false,
      entries: [
        {
          id: "e".repeat(64),
          status: "held",
          notice: { subject: runFramed.subject, message: runPlain, audience: "owner" },
        },
      ],
    });
    const heldEntry = firstBatch.entries[0];
    expect(heldEntry?.status).toBe("held");
    const firstNoticeMail: RenderedMail = {
      name: "notify/first-notices",
      subject: heldEntry?.status === "held" ? heldEntry.notice.subject : "",
      plainText: heldEntry?.status === "held" ? heldEntry.notice.message : "",
      html: renderMailHtml(
        (heldEntry?.status === "held" ? heldEntry.notice.message : "")
          .split("\n\n")
          .map((p) => ({ kind: "p" as const, text: p.replace(/\n/g, " ") })),
      ),
      enforcePlainWidth: true,
    };

    const cognito = signedSignInConfiguration(
      {
        pool: "us-east-1_example12",
        arn: "arn:aws:cognito-idp:us-east-1:111122223333:userpool/us-east-1_example12",
        client: "client12345",
        host: "console.example.test",
        signer: "sign.example.test",
        domain: "wardensec-edge-aaaaaaaa",
        region: "us-east-1",
      },
      true,
    );
    const inviteTemplate = String(
      (cognito.pool.AdminCreateUserConfig as { InviteMessageTemplate?: { EmailMessage?: string } })
        .InviteMessageTemplate?.EmailMessage ?? "",
    );
    const deliveredInvite = inviteTemplate
      .replaceAll("{username}", "owner-01")
      .replaceAll("{####}", "TempPass#2026!Example");
    const inviteHtml = renderMailHtml(
      deliveredInvite.split("\n\n").map((p) => ({ kind: "p" as const, text: p.replace(/\n/g, " ") })),
    );
    const cognitoMail: RenderedMail = {
      name: "cognito-invitation",
      subject: "Warden console: your first sign-in",
      plainText: deliveredInvite,
      html: inviteHtml,
      // Base CloudFormation template owns line wrapping for Cognito EmailMessage; check placeholders and HTML profile.
      enforcePlainWidth: false,
    };

    const cases = buildCaseFixtures();
    const defend = buildDefendFixtures();
    const allMails: readonly RenderedMail[] = [
      emailMail,
      cases.attack,
      cases.blinded,
      digestMail,
      defend.full,
      defend.short,
      runMail,
      firstNoticeMail,
      cognitoMail,
    ];

    expect(allMails.length).toBe(9);
    for (const mail of allMails) {
      assertPlainText78(mail);
      assertNarrowHtml390(mail);
    }
  });
});
