import { describe, expect, it } from "vitest";
import type { Now } from "../../authority/kernel/clock.js";
import { parseLicenseKeys } from "../../authority/kernel/license.js";
import type { LicenseStatus, LicenseSummary } from "../../authority/kernel/licstate.js";
import { escHtml } from "../../render/escape.js";
import { consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { LICENSE_SENTENCE, licenseBanner, licensePill, WATCHING_ONLY_SENTENCE } from "./license.js";

// the license on the console ("Where the state is shown"; section 10). The pill at the foot of the rail, the banner on
// every page while Warden is watching only, and /license: the decoded fields escaped and fenced in ‹…›, the key and
// the built-in key it matched, every check in order, the key horizon, the expiry and exactly what stops then, and what
// the state turns off.

const NOW_MS = Date.parse("2026-09-12T10:00:00Z");
const now: Now = { early: NOW_MS, late: NOW_MS };
const KID = "wd1-6540bc2b7d5f5437";
const KEYS = parseLicenseKeys([
  {
    kid: KID,
    alg: "Ed25519",
    public_key: "xp1OBLFr4fEpIYltv6fRJ6N-ucuUWBqPR8ZATJI-AHE",
    not_after: "2028-10-02T00:00:00Z",
  },
]);
const keys = KEYS.ok ? KEYS.keys : [];

const lic = (over: Partial<LicenseSummary> = {}): LicenseSummary => ({
  license_id: "00000000-0000-4000-8000-000000000001",
  kid: KID,
  plan: "defend-early",
  hub_account_id: null,
  issued_at: "2026-09-01T00:00:00Z",
  not_before: "2026-09-01T00:00:00Z",
  expires_at: "2027-10-02T00:00:00Z",
  ...over,
});
const valid: LicenseStatus = { state: "valid", position: 0, license: lic(), features: ["watch", "defend"] };

describe("the pill", () => {
  it("says the state in the design's words, and links to /license", () => {
    const text = (s: LicenseStatus | null) => licensePill(s === null ? null : { status: s, now });
    expect(text(valid)).toContain("Licensed until 2 Oct 2027");
    expect(text({ ...valid, state: "expiring", license: lic({ expires_at: "2026-09-24T00:00:00Z" }) })).toContain(
      "License expires in 12 days",
    );
    expect(text({ state: "unlicensed" })).toContain("Unlicensed: watching only");
    expect(text({ state: "invalid", reason: "bad_signature" })).toContain("License not valid: watching only");
    expect(text({ ...valid, state: "expired" })).toContain("License expired: watching only");
    expect(text(null)).toContain("License not read");
    for (const s of [valid, null]) expect(text(s)).toContain('href="/settings#licence"');
  });
});

describe("the banner", () => {
  it("shows for expired, unlicensed and invalid, and for nothing else", () => {
    expect(licenseBanner(null)).toBe("");
    expect(licenseBanner({ status: valid, now })).toBe("");
    expect(licenseBanner({ status: { ...valid, state: "expiring" }, now })).toBe("");
    for (const s of [
      { ...valid, state: "expired" },
      { state: "unlicensed" },
      { state: "invalid", reason: "expired" },
    ] as LicenseStatus[]) {
      const b = licenseBanner({ status: s, now });
      expect(b, s.state).toContain(WATCHING_ONLY_SENTENCE);
      expect(b).toContain('href="/settings#licence"');
    }
    expect(licenseBanner({ status: { ...valid, state: "expired" }, now })).toContain(
      "The license expired on 2 Oct 2027.",
    );
  });
});

describe("Settings › Licence, where /license moved", () => {
  async function page(status: LicenseStatus | null, k: readonly unknown[] | null = keys) {
    const h = await consoleHarness();
    h.deps.license = async () => (status === null ? null : { status, now, keys: k as typeof keys | null });
    // Settings opens as an index now, so this is read on its section page.
    const res = await h.get(VIEWER, "/settings?tab=licence");
    expect(res.status).toBe(200);
    return res.body;
  }

  it("carries the license copy and the plan's name from the fixed table", async () => {
    const body = await page(valid);
    expect(body).toContain(escHtml(LICENSE_SENTENCE));
    expect(body).toContain("<dd>Defend</dd>");
    const watch = await page({ ...valid, license: lic({ plan: "community" }), features: ["watch"] });
    expect(watch).toContain("<dd>Watch</dd>");
  });

  it("escapes every decoded field without fence characters, and never shows the licensee or the estate", async () => {
    const body = await page({ ...valid, license: lic({ plan: `<script>alert(1)</script>` }) });
    expect(body).toContain("00000000-0000-4000-8000-000000000001");
    expect(body).toContain(KID);
    expect(body).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(body).not.toContain("<script>alert(1)");
    const licStart = body.indexOf('id="licence"');
    const licBlock = body.slice(licStart, body.indexOf("</section>", licStart));
    expect(licBlock).not.toContain("‹");
    expect(body).toContain("Not bound to an account");
    const bound = await page({ ...valid, license: lic({ hub_account_id: "123456789012" }) });
    expect(bound).toContain("123456789012");
  });

  it("names the built-in key the license matched, and the key horizon", async () => {
    const body = await page(valid);
    expect(body).toContain("matches this release&#39;s key");
    expect(body).toContain("This release can verify licenses issued until 2 Oct 2028. Upgrade before then to renew.");
    const other = await page({ ...valid, license: lic({ kid: "wd1-0000000000000000" }) });
    expect(other).toContain("not in this release&#39;s key list");
    const unusable = await page({ state: "invalid", reason: "keys_unusable" }, null);
    expect(unusable).toContain("This release&#39;s license keys cannot be used");
  });

  it("lists every check in order: passed, then the one that failed, then not reached", async () => {
    const ok = await page(valid);
    const order = [
      "At most 16 KiB",
      "Signed by a key this release trusts",
      "Ed25519 signature verifies and WDL2 also verifies ML-DSA",
      "Not expired",
      "Names this install&#39;s account",
    ];
    const at = order.map((w) => ok.indexOf(w));
    expect(at.every((i) => i > 0)).toBe(true);
    expect([...at].sort((a, b) => a - b)).toEqual(at);
    expect(ok).not.toContain("failed");

    const bad = await page({ state: "invalid", reason: "bad_signature" });
    const row = (w: string) => bad.split("<li").find((r) => r.includes(w)) ?? "";
    expect(row("Signed by a key this release trusts")).toContain("passed");
    expect(row("Ed25519 signature verifies and WDL2 also verifies ML-DSA")).toContain("failed");
    expect(row("Not expired")).toContain("not reached");
  });

  it("says when it stops, exactly what stops, and that the watch never does", async () => {
    const body = await page(valid);
    expect(body).toContain("On 2 Oct 2027 changes and Defend stop. Warden keeps watching.");
    const watch = await page({ ...valid, license: lic({ plan: "watch" }), features: ["watch"] });
    expect(watch).toContain("On 2 Oct 2027 changes stop. Warden keeps watching.");
    const none = await page({ state: "unlicensed" });
    expect(none).toContain("This license allows neither signed settings changes nor new Defend actions.");
    expect(none).toContain(WATCHING_ONLY_SENTENCE);
  });

  it("says it could not read the license rather than guessing", async () => {
    const body = await page(null);
    expect(body).toContain("The console could not read the license");
    expect(body).not.toContain("Unlicensed");
  });
});
