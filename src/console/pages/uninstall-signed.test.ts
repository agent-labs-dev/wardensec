import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";
import type { DecommissionView } from "../../authority/kernel/fold.js";
import { removalStackDigest } from "../../authority/kernel/kinds/removal-stacks.js";
import { inventory } from "../../footprint/__fixtures__/uninstall.js";
import { stackRows } from "../../install/removal-stack-binding.js";
import { UNINSTALL_STACKS } from "../../install/removal-target.js";
import { escHtml } from "../../render/escape.js";
import { ONBOARDING_WORDS } from "../words/onboarding.js";
import { UNINSTALL_WORDS } from "../words/uninstall.js";
import { DEFAULT_CHOICES, firstSignatureForm, firstSignatureRemovalDisclosure, reviewBody } from "./onboarding.js";
import { type UninstallView, uninstallPageState, uninstallSections } from "./uninstall.js";

// REMOVAL-SIGNED: every console state around removal, from the one state machine. Rows,
// (disclosure; the locks themselves do not move).

const REL = "a".repeat(64);
const NOW = Date.UTC(2026, 9, 22, 10, 0, 0);
const read = <T>(value: T) => ({ kind: "read" as const, value });
const unread = { kind: "unread" as const };
const preview = {
  region: "us-east-1",
  targets: Object.fromEntries(
    UNINSTALL_STACKS.map((name) => [
      name,
      name === "wardensec-hub" || name === "wardensec-base"
        ? `arn:aws:cloudformation:us-east-1:111111111111:stack/${name}/00000000-0000-0000-0000-000000000001`
        : null,
    ]),
  ),
  statuses: { "wardensec-hub": "CREATE_COMPLETE", "wardensec-base": "DELETE_FAILED" },
  singleAccount: false,
  issued_ms: NOW - 60_000,
  expires_ms: NOW + 9 * 60_000,
};
const stackTargets = stackRows(preview.targets, preview.region);
const stackDigest = removalStackDigest(stackTargets);
const READY_INVENTORY = inventory();
const decom = (status: DecommissionView["status"]): DecommissionView => ({
  body_sha256: "b".repeat(64),
  seq: 4,
  release_sha256: REL,
  stack_digest: stackDigest,
  stack_targets: stackTargets,
  reason: "retire",
  status,
  from_ms: status === "waiting" ? null : NOW + 3_600_000,
  until_ms: status === "waiting" ? null : NOW + 86_400_000,
  effective_at_ms: status === "waiting" ? null : NOW + 3_600_000,
});
const base = (o: Partial<UninstallView> = {}): UninstallView => ({
  genesis: read("founded"),
  bootstrapClose: "pending",
  defendNeverEnabled: false,
  installId: "abcd2345",
  inventory: read(READY_INVENTORY),
  stackPreview: preview,
  defend: read({ on: false, live_items: 0 }),
  decommissions: read([]),
  release_sha256: REL,
  progress: read(null),
  draft_intent: "intent-1",
  now_ms: NOW,
  ...o,
});
const html = (o: Partial<UninstallView> = {}): string => uninstallSections(base(o));
const FORM = 'action="/authority/install.decommission/draft"';

const GENESIS = { unread, unfounded: read("unfounded" as const), founded: read("founded" as const) };
const PREVIEWS = {
  missing: { stackPreview: undefined },
  fresh: { stackPreview: preview },
  expired: { stackPreview: { ...preview, issued_ms: NOW - 20 * 60_000, expires_ms: NOW - 10 * 60_000 } },
};
const DEFENDS = {
  unread: { defend: unread },
  never: { defend: read({ on: false, live_items: 0 }), defendNeverEnabled: true },
  clear: { defend: read({ on: false, live_items: 0 }) },
  held: { defend: read({ on: true, live_items: 2 }) },
};
const SCANS = {
  ready: { inventory: read(READY_INVENTORY) },
  none: { inventory: read(null) },
  unread: { inventory: unread },
};
const SIGNED = {
  none: { decommissions: read([]) },
  signed: { decommissions: read([decom("in_force")]) },
  ledger_unread: { decommissions: unread },
};

describe("uninstallPageState over every combination of reads", () => {
  it("holds its invariants in all 324 cells and never strands the reader", () => {
    let cells = 0;
    for (const [gName, genesis] of Object.entries(GENESIS))
      for (const [pName, pv] of Object.entries(PREVIEWS))
        for (const [dName, df] of Object.entries(DEFENDS))
          for (const [sName, sc] of Object.entries(SCANS))
            for (const [kName, kd] of Object.entries(SIGNED)) {
              cells++;
              const v = base({ genesis, ...pv, ...df, ...sc, ...kd });
              const state = uninstallPageState(v);
              const page = uninstallSections(v);
              const cell = `${gName}/${pName}/${dName}/${sName}/${kName} -> ${state.kind}`;
              // Unsafe Defend advice appears in no state (rendered side).
              expect(page, cell).not.toContain("warden defend on");
              expect(page, cell).not.toContain("reload Install before signing");
              if (gName === "unread") {
                expect(state.kind, cell).toBe("genesis_unread");
                expect(page, cell).not.toContain(UNINSTALL_WORDS.pre_signature_title);
                expect(page, cell).not.toContain(FORM);
                expect(page, cell).not.toContain("uninstall --wait");
                continue;
              }
              if (gName === "unfounded") {
                expect(state.kind, cell).toBe("pre_signature");
                continue;
              }
              if (kName === "ledger_unread") {
                expect(state.kind, cell).toBe("decommissions_unread");
                expect(page, cell).not.toContain(FORM);
                continue;
              }
              if (kName === "signed") {
                expect(state.kind, cell).toBe("signed");
                // The signed reference survives every scan and preview state.
                expect(page, cell).toContain(stackDigest.slice(0, 12));
                expect(page, cell).toContain("wardensec-hub");
                expect(page, cell).not.toContain(FORM);
                continue;
              }
              if (pName !== "fresh") {
                expect(state.kind, cell).toBe("preview_first");
                expect(page, cell).toContain("warden uninstall --wait");
                expect(page, cell).toContain("data-copy");
                expect(page, cell).not.toContain(FORM);
                continue;
              }
              if (dName === "unread" || dName === "held") {
                expect(state.kind, cell).toBe("blocked_defend");
                expect(page, cell).not.toContain(FORM);
                continue;
              }
              if (sName !== "ready") {
                expect(state.kind, cell).toBe("blocked_scan");
                expect(page, cell).not.toContain(FORM);
                continue;
              }
              expect(state.kind, cell).toBe("signable");
              expect(page, cell).toContain(FORM);
            }
    expect(cells).toBe(324);
  });

  it("treats the receipt's last usable millisecond as fresh and the next as expired", () => {
    expect(uninstallPageState(base({ now_ms: preview.expires_ms })).kind).toBe("signable");
    expect(uninstallPageState(base({ now_ms: preview.expires_ms + 1 })).kind).toBe("preview_first");
  });

  it("renders identical HTML bytes whether given the shared fixture or a freshly built inventory across every state", () => {
    const fresh = inventory();
    const cases: Partial<UninstallView>[] = [
      { genesis: unread },
      { genesis: read("unfounded") },
      { decommissions: unread },
      { decommissions: read([decom("in_force")]) },
      { stackPreview: undefined },
      { ...DEFENDS.held },
      { inventory: read(null) },
      {},
    ];
    const kinds = new Set<string>();
    for (const c of cases) {
      const a = base(c);
      const b = base({ ...c, ...(c.inventory === undefined ? { inventory: read(fresh) } : {}) });
      kinds.add(uninstallPageState(a).kind);
      expect(uninstallSections(a)).toBe(uninstallSections(b));
    }
    expect(kinds.size).toBe(8);
  });
});

describe("before the first signature", () => {
  it("offers the copyable unsigned command with the install id and the pending close, never the signed flow", () => {
    const page = html({ genesis: read("unfounded") });
    expect(page).toContain(UNINSTALL_WORDS.pre_signature_title);
    expect(page).toContain('<code class="mono">warden uninstall</code>');
    expect(page).toContain("data-copy");
    expect(page).toContain(escHtml(UNINSTALL_WORDS.pre_signature_id("abcd2345")));
    expect(page).toContain(escHtml(UNINSTALL_WORDS.close_pending));
    expect(page).toContain(UNINSTALL_WORDS.pre_signature_after);
    expect(page).not.toContain("Sign the decommission");
    expect(page).not.toContain(FORM);
    expect(page).not.toContain("Reload the page");
  });

  it("shows a recorded close refusal instead of the pending line, and an unread close as unread", () => {
    const refused = html({
      genesis: read("unfounded"),
      bootstrapCloseRefusal: "Bootstrap closure is refused since 2026-10-22T09:00:00.000Z, cause X.",
    });
    expect(refused).toContain("Bootstrap closure is refused since 2026-10-22T09:00:00.000Z");
    expect(refused).not.toContain(escHtml(UNINSTALL_WORDS.close_pending));
    const notRead = html({ genesis: read("unfounded"), bootstrapClose: "unread" });
    expect(notRead).toContain(escHtml(UNINSTALL_WORDS.close_unread));
    expect(notRead).toContain("Setup window in Install › Parameters");
    expect(notRead).not.toContain("GateBootstrap");
    expect(notRead).not.toContain("close is verified");
  });

  it("puts the signer-quorum recovery decision before warden uninstall --wait in missing and expired preview states", () => {
    for (const page of [
      html({ stackPreview: undefined, approval: { count: 2, wait: 0 } }),
      html({ ...PREVIEWS.expired, approval: { count: 2, wait: 0 } }),
    ]) {
      const decisionAt = page.indexOf(escHtml(UNINSTALL_WORDS.preview_signers_check));
      const waitCmdAt = page.indexOf("warden uninstall --wait");
      expect(decisionAt).toBeGreaterThan(-1);
      expect(waitCmdAt).toBeGreaterThan(-1);
      expect(decisionAt).toBeLessThan(waitCmdAt);
      expect(page).toContain("2 approvers must sign. There is no lock after approval.");
    }
    for (const page of [html(), html({ stackPreview: undefined }), html({ ...PREVIEWS.expired })]) {
      const beforeFirst = page.indexOf("Before the first signature, run the release");
      const skipLost = page.indexOf(
        "If required approvers cannot sign (for example, every passkey is lost, or one of two enrolled approvers loses access when both must sign) and no signed decommission is in force, skip the uninstall command",
      );
      const directRecovery = page.indexOf(
        "Remove Warden directly as the AWS account administrator using your setup record (deleting the account stacks in reverse order); Warden records any unsigned removal as tampering.",
      );
      expect(beforeFirst).toBeGreaterThan(-1);
      expect(skipLost).toBeGreaterThan(beforeFirst);
      expect(directRecovery).toBeGreaterThan(skipLost);
      expect(page).not.toContain("the same command can still remove Warden");
      expect(page).not.toContain("An uninstall that does not wait still works");
    }
    const freshPage = html();
    const introAt = freshPage.indexOf(
      "If you cannot wait or required approvers cannot sign (for example, every passkey is lost or one of two enrolled approvers loses access), remove the account stacks directly as the AWS account administrator using your setup record",
    );
    const buttonAt = freshPage.indexOf("Continue to sign with your passkey");
    expect(introAt).toBeGreaterThan(-1);
    expect(introAt).toBeLessThan(buttonAt);
  });

  it("fails closed on an unread genesis read: neither path is offered", () => {
    const page = html({ genesis: unread });
    expect(page).toContain(escHtml(UNINSTALL_WORDS.founded_unread));
    expect(page).not.toContain(UNINSTALL_WORDS.pre_signature_title);
    expect(page).not.toContain(FORM);
  });
});

describe("preview first, with the receipt's expiry", () => {
  it("missing preview: one card, the copyable command, what it proves, no reload dead end", () => {
    const page = html({ stackPreview: undefined });
    expect(page).toContain(UNINSTALL_WORDS.preview_title);
    expect(page).toContain(escHtml(UNINSTALL_WORDS.preview_proves));
    expect(page).toContain(escHtml(UNINSTALL_WORDS.preview_missing));
    expect(page).toContain("warden uninstall --wait");
    expect(page).toContain("data-copy");
    expect(page).not.toContain("reload Install");
    expect(page).not.toContain(FORM);
  });

  it("fresh preview: exact UTC issuance, expiry and time left beside the sign button", () => {
    const page = html();
    const line = UNINSTALL_WORDS.receipt_line("2026-10-22T09:59:00Z", "2026-10-22T10:09:00Z", "9 minutes");
    expect(page).toContain(escHtml(line));
    const receiptAt = page.lastIndexOf(escHtml(line));
    const buttonAt = page.indexOf("Continue to sign with your passkey");
    expect(page.indexOf(FORM)).toBeGreaterThan(-1);
    expect(receiptAt).toBeGreaterThan(page.indexOf("Sign the decommission"));
    expect(receiptAt).toBeLessThan(buttonAt);
  });

  it("expired preview: says when it expired and gives the refresh command, signs nothing", () => {
    const page = html({ ...PREVIEWS.expired });
    expect(page).toContain(escHtml(UNINSTALL_WORDS.preview_expired("2026-10-22T09:50:00Z")));
    expect(page).toContain("warden uninstall --wait");
    expect(page).not.toContain(FORM);
    expect(page).not.toContain("Continue to sign with your passkey");
  });
});

describe("Defend's three states", () => {
  it("never enabled: unblocked and signable, said in so many words, never a reload loop", () => {
    const page = html({ ...DEFENDS.never });
    expect(page).toContain(escHtml(UNINSTALL_WORDS.defend_never));
    expect(page).toContain(FORM);
    expect(page).not.toContain("Reload Install");
    expect(page).not.toContain("defend_holds_unread");
  });

  it("unread: blocked with its code, never counted as nothing held", () => {
    const page = html({ ...DEFENDS.unread });
    expect(page).toContain("defend_holds_unread");
    expect(page).toContain(escHtml(UNINSTALL_WORDS.defend_unread_next));
    expect(page).not.toContain("Defend holds nothing");
    expect(page).not.toContain(FORM);
  });

  it("held: names the count and the undo step first", () => {
    const page = html({ ...DEFENDS.held });
    expect(page).toContain("Defend is holding 2 items.");
    expect(page).not.toContain(FORM);
  });
});

describe("the signed reference through scan refreshes", () => {
  it("a newer unread or partial scan leaves digest, stacks, window and command intact", () => {
    for (const scan of [SCANS.unread, SCANS.none]) {
      const page = html({ decommissions: read([decom("in_force")]), ...scan, stackPreview: undefined });
      expect(page).toContain(stackDigest.slice(0, 12));
      expect(page).toContain("wardensec-hub");
      expect(page).toContain("In force until 2026-10-23T10:00:00Z");
      expect(page).toContain('<code class="mono">warden uninstall</code>');
      expect(page).not.toContain(FORM);
    }
  });

  it("a differing newer preview is named as differing; the signed one still stands above the new form", () => {
    const other = {
      ...preview,
      targets: { ...preview.targets, "wardensec-base": null },
    };
    const page = html({ decommissions: read([decom("waiting")]), stackPreview: other });
    expect(page).toContain(escHtml(UNINSTALL_WORDS.preview_differs));
    expect(page).toContain(stackDigest.slice(0, 12));
    expect(page.indexOf(stackDigest.slice(0, 12))).toBeLessThan(page.indexOf(FORM));
  });

  it("a decommission for another release is shown as a reference that does not apply, with a way to sign a new one", () => {
    const page = html({
      decommissions: read([{ ...decom("in_force"), release_sha256: "c".repeat(64) }]),
    });
    expect(page).toContain("names another release");
    expect(page).toContain(stackDigest.slice(0, 12));
    expect(page).not.toContain("In force until");
  });
});

describe("the administrator way out is complete on the page", () => {
  it("every state carries the procedure and none of it ends at support", () => {
    for (const page of [html(), html({ genesis: read("unfounded") }), html({ genesis: unread })]) {
      expect(page).toContain(escHtml(UNINSTALL_WORDS.admin_removal_title));
      expect(page).toContain("wardensec-org");
      expect(page.toLowerCase()).not.toContain("ask support");
      expect(page.toLowerCase()).not.toContain("contact support");
    }
  });
});

describe("no console file emits the unsafe Defend advice", () => {
  it("zero occurrences of run-defend-on-again across src/console, found by walking the tree", () => {
    const root = fileURLToPath(new URL("../", import.meta.url));
    const files: string[] = [];
    const walk = (dir: string): void => {
      for (const entry of readdirSync(dir, { withFileTypes: true })) {
        const at = join(dir, entry.name);
        if (entry.isDirectory()) walk(at);
        else if (entry.name.endsWith(".ts") && !entry.name.endsWith(".test.ts")) files.push(at);
      }
    };
    walk(root);
    expect(files.length).toBeGreaterThan(50);
    const advice = new RegExp(["defend on", "again"].join("[^a-z]{0,3}"), "i");
    const hits = files.filter((f) => advice.test(readFileSync(f, "utf8")));
    expect(hits).toEqual([]);
  });
});

describe("the first-signature disclosure", () => {
  it("states both removal paths, both lock lengths, and what one signature costs, before the action", () => {
    const block = firstSignatureRemovalDisclosure({ state: "pending" });
    expect(block).toContain("Until you sign, the computer that ran setup can remove Warden at once.");
    expect(block).toContain("After you sign, removing Warden needs your signature and a wait of 1 hour.");
    expect(block).toContain("If a second approver signs too, there is no wait.");
    // A close that is only pending is not news. One that was refused or not read is.
    expect(block).not.toContain("Setup access ends");
    const fold = firstSignatureRemovalDisclosure({ state: "pending" }, true);
    expect(fold).toContain(`<summary>${escHtml(ONBOARDING_WORDS.removal_title)}</summary>`);
    expect(fold).not.toMatch(/<details[^>]* open/);
    expect(fold.indexOf(escHtml(ONBOARDING_WORDS.removal_line))).toBeLessThan(fold.indexOf("<details"));
    expect(firstSignatureRemovalDisclosure({ state: "pending", refusal: "refused" }, true)).toMatch(
      /<details[^>]* open/,
    );
    const form = firstSignatureForm("tok", DEFAULT_CHOICES, undefined, true, false, fold);
    expect(form.indexOf(escHtml(ONBOARDING_WORDS.removal_line))).toBeGreaterThan(-1);
    expect(form.indexOf("first-signature-removal")).toBeLessThan(form.indexOf(ONBOARDING_WORDS.setup_continue));
    const review = reviewBody([], DEFAULT_CHOICES, "tok", "", undefined, false, block);
    expect(review.indexOf("first-signature-removal")).toBeLessThan(review.indexOf(ONBOARDING_WORDS.sign));
    // The form draws no such text of its own: the page passes it in.
    expect(firstSignatureForm("tok", DEFAULT_CHOICES, undefined, true, true)).not.toContain("first-signature-removal");
  });

  it("an unread close is stated as unread and a refusal is shown escaped, never as verified", () => {
    expect(firstSignatureRemovalDisclosure({ state: "unread" })).toContain(
      escHtml(ONBOARDING_WORDS.removal_close_unread),
    );
    const refused = firstSignatureRemovalDisclosure({ state: "pending", refusal: "<b>refused</b>" });
    expect(refused).toContain("&lt;b&gt;refused&lt;/b&gt;");
    expect(refused).not.toContain("verified");
  });
});
