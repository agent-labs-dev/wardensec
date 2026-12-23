import { describe, expect, it } from "vitest";
import { RUN_ID } from "../../model/__fixtures__/samples.js";
import { stateKeys } from "../../model/manifest.js";
import { healthVerdict } from "../../obs/__fixtures__/telemetry.js";
import { baselineFacts } from "../../posture/__fixtures__/posture.js";
import { assuranceOf } from "../../posture/assurance.js";
import { ASSURANCE_ROWS } from "../../rules/selfcodes/core.js";
import { consoleHarness, VIEWER } from "../__fixtures__/signing.js";
import { baselineLine } from "../authority/baseline-words.js";
import type { ConsoleHealthRead } from "../types.js";
import { plainViolations, screenText } from "../words/plain.js";
import { ASSURANCE_NOT_READ, assuranceBlock, assurancePageBody } from "./assurance.js";

// /assurance and the /health block "How this install is set up" (plain words, AM 14). The block sits outside the
// verdict: what it shows never changes the band, the tiles or "Needs a person".

const READ: ConsoleHealthRead = {
  full: healthVerdict("full"),
  integrity: healthVerdict("integrity"),
  reads: { ok: 900, wanted: 900, unwatched: 0 },
  defend_on: false,
};

async function get(path: string, facts: unknown | "absent" | "throws", health = true) {
  const h = await consoleHarness();
  if (health) h.deps.health = async () => READ;
  if (facts === "throws") h.deps.assurance = () => Promise.reject(new Error("fold gone"));
  else if (facts !== "absent") h.deps.assurance = async () => facts;
  return await h.get(VIEWER, path);
}

describe("the assurance route", () => {
  it("names a missing Pager subscriber beside signed notice destinations", () => {
    const rows = assuranceOf(baselineFacts());
    const block = assuranceBlock(rows, false, true);
    const row = block.match(/<li data-row="notice_channels">.*?<\/li>/s)?.[0];
    expect(row).toContain("Where notices go");
    expect(row).toContain("Pager has no subscriber");
  });

  it("serves every row to a viewer, each with its sentence and step up", async () => {
    const facts = baselineFacts({ flow_logs: { signed: "on", live: "on" } });
    const res = await get("/assurance", facts);
    expect(res.status).toBe(200);
    for (const id of ASSURANCE_ROWS) expect(res.body).toContain(`data-row="${id}"`);
    for (const r of assuranceOf(facts)) {
      expect(screenText(res.body)).toContain(screenText(r.attacker_needs));
      if (r.id === "keys") {
        expect(screenText(res.body)).toContain("Add a spare passkey on a separate device.");
        expect(screenText(res.body)).toContain("remove Warden and reinstall it");
        expect(screenText(res.body)).not.toContain("seven-day recovery");
      } else if (r.step_up !== null) expect(screenText(res.body)).toContain(screenText(r.step_up.text));
    }
    // The Keys step up opens the approvers' own passkeys on Settings, the ledger's keys this panel counts.
    expect(res.body).toContain('href="/settings#your-passkeys"');
  });

  it("uses the plain words for a solo founder, with approver and Watchdog defined where first used", async () => {
    // As the gate renders its pages: the rail's health headline is not read, so the page's own words are judged.
    const res = await get("/assurance", baselineFacts(), false);
    expect(plainViolations(screenText(res.body), { keepers: 1 })).toEqual([]);
  });

  it("escapes an approver's display name", async () => {
    const res = await get(
      "/assurance",
      baselineFacts({ keepers: [{ name: "Ana<b>x</b>", key_class: "synced", keys: 1 }] }),
    );
    expect(res.body).not.toContain("<b>x</b>");
    expect(res.body).toContain("Ana&lt;b&gt;x&lt;/b&gt;");
  });

  it("says not read when the facts are absent, malformed or the read throws, and never draws a row then", async () => {
    for (const f of ["absent", "throws", { extra: true }] as const) {
      const res = await get("/assurance", f);
      expect(res.status).toBe(200);
      expect(res.body).toContain(ASSURANCE_NOT_READ);
      expect(res.body).not.toContain('data-row="keys"');
    }
  });

  it("reads both published setup record shapes from storage and ignores an unknown field", async () => {
    const h = await consoleHarness();
    const { flow_logs: _flowLogs, ...alpha3 } = baselineFacts();
    const alpha4 = { ...alpha3, flow_logs: { signed: "on", live: "on" }, extra: true };
    // The deployed strict reader reports an unread record when it contains a field this version does not know.
    h.deps.assurance = () => Promise.resolve("unreadable");
    for (const facts of [alpha3, alpha4]) {
      await h.state.putBytes(
        stateKeys.posture(h.state.scope),
        Buffer.from(JSON.stringify({ v: 1, run_id: RUN_ID, at: h.clock.now.toISOString(), facts, future: true })),
        "application/json",
      );
      const page = await h.get(VIEWER, "/assurance");
      expect(page.body).toContain('data-row="keys"');
      expect(page.body).not.toContain(ASSURANCE_NOT_READ);
      expect(page.body.includes('data-row="flow_logs"')).toBe("flow_logs" in facts);
    }
  });

  it("names the rows that departed from what was signed first", () => {
    const body = assurancePageBody(assuranceOf(baselineFacts({ records: { locked: false } })));
    expect(body).toContain("1 row departed from what was signed");
    expect(body.indexOf('class="departed"')).toBeGreaterThan(-1);
    expect(assurancePageBody(assuranceOf(baselineFacts()))).toContain("Every row is as signed.");
  });

  it("ignores unknown query parameters with a neutral notice and Clear link", async () => {
    const res = await get("/assurance?x=1", baselineFacts());
    expect(res.status).toBe(200);
    expect(res.body).toContain('data-notice="info"');
    expect(res.body).toContain('href="/assurance"');
  });
});

describe("the Health block on Install, outside the verdict", () => {
  it("shows How this install is set up with each row, linking to /assurance", async () => {
    const res = await get("/install", baselineFacts());
    const at = res.body.indexOf('id="assurance"');
    expect(at).toBeGreaterThan(res.body.indexOf("verdict-band"));
    const block = res.body.slice(at);
    expect(block).toContain("How this install is set up");
    expect(block).toContain('href="/assurance"');
    expect(block).toContain(
      "Not part of the status above. Each row says whether it still holds as signed; the full list says what someone would need to get past each one and how to make it stronger.",
    );
  });

  it("leaves the verdict, the tiles and Needs a person exactly as they were, whatever the panel says", async () => {
    const upper = (b: string) => b.slice(b.indexOf("verdict-band"), b.indexOf('id="estate"'));
    const plain = await get("/install", "absent");
    for (const f of [
      baselineFacts(),
      baselineFacts({
        guard: { signed: "organisation", live: "none", member_account: true },
        records: { locked: false },
      }),
    ]) {
      expect(upper((await get("/install", f)).body)).toBe(upper(plain.body));
    }
  });

  it("keeps the member's policy row quiet", () => {
    const rows = assuranceOf(baselineFacts({ guard: { signed: "none", live: null, member_account: true } }));
    expect(rows.find((row) => row.id === "guard")).toMatchObject({ drift: false, since: null });
    expect(assuranceBlock(rows)).toContain("Read from the organization&#39;s management account.");
    expect(assuranceBlock(rows)).not.toContain("Organization policy</span>: not read");
  });

  it("labels containment as Watch only for an absent deployment and shows a verified disabled sensor", () => {
    const rows = assuranceOf(
      baselineFacts({
        containment: { signed: "reassertion", live: null },
        defend_code: null,
        flow_logs: { signed: "off", live: "off" },
      }),
    );
    const off = assuranceBlock(rows, false);
    expect(off).toContain("Keeping a containment in place</span>: Watch mode");
    expect(off).toContain("Network sensor</span>: Off as signed");
    expect(off).not.toContain("not read");
    for (const on of [true, null])
      expect(assuranceBlock(rows, on)).toContain("Keeping a containment in place</span>: not read");
    const drift = assuranceOf(baselineFacts({ flow_logs: { signed: "on", live: "off" } }));
    expect(assuranceBlock(drift, false)).toContain("Departed from what was signed");
  });

  it("says which rows departed, and not read when the panel was not read", () => {
    const drifted = assuranceBlock(assuranceOf(baselineFacts({ records: { locked: false } })));
    expect(drifted).toContain("Records kept");
    expect(drifted).toContain("Departed from what was signed");
    expect(assuranceBlock(null)).toContain(ASSURANCE_NOT_READ);
  });
});

// the panel names the first-week window while the fold says it is open.
describe("the first-week window on the assurance panel", () => {
  const b = { from_ms: Date.UTC(2026, 9, 5, 12), until_ms: Date.UTC(2026, 9, 12, 12), open: true, lock_s: 3600 };

  it("names the window and the wait while it is open, and nothing once it is closed or unproven", () => {
    const line = baselineLine(b);
    expect(line).toBe(
      "First week, until 12 Oct 2026, 12:00 UTC: a quiet signed by one approver that only quiets findings an earlier run already reported, none at CRITICAL, waits 1 hour instead of its full lock.",
    );
    expect(assurancePageBody(null, line)).toContain('<p class="baseline" data-row="first-week">First week, until');
    expect(baselineLine({ ...b, open: false })).toBeNull();
    expect(baselineLine(undefined)).toBeNull();
    expect(assurancePageBody(null)).not.toContain("First week");
  });
});

describe("rows no run read", () => {
  const unread = baselineFacts({ defend_code: null, defend_baseline_absent: true, audit_log: null });

  it("keeps a failed comparison or an old ambiguous record unread", () => {
    const rows = assuranceOf(baselineFacts({ defend_code: null }));
    expect(assurancePageBody(rows)).toContain("1 row not read: Who can change Defend&#39;s code.");
    expect(assuranceBlock(rows, true)).toMatch(/data-row="defend_code">.*?<\/span>: not read<\/li>/);
    expect(assuranceBlock(rows, true)).not.toContain("no recorded baseline");
  });

  it("names them on the page and never says every row is as signed", () => {
    const body = assurancePageBody(assuranceOf(unread));
    expect(body).not.toContain("Every row is as signed");
    expect(body).toContain("No row that was read departed from what was signed.");
    expect(body).toContain("1 row not read: Cluster audit log.");
    expect(body).toContain("Not read. Warden has not read this from the account");
    expect(body).toContain("No recorded baseline for Who can change Defend&#39;s code.");
    expect(body).toContain("This installation has no record of who could change Defend&#39;s code at setup");
  });

  it("leaves the Watchdog row out of the Health block unless it departed, and keeps it on the page (launch has no Watchdog)", () => {
    const rows = assuranceOf(baselineFacts());
    const block = assuranceBlock(rows);
    expect(block).not.toMatch(/<span class="row-name">Watchdog<\/span>/);
    expect(assurancePageBody(rows)).toContain("<h2>Watchdog</h2>");
    const drifted = assuranceBlock(rows.map((r) => (r.id === "witness" ? { ...r, drift: true } : r)));
    expect(drifted).toMatch(/<span class="row-name">Watchdog<\/span>/);
  });

  it("marks them not read in the Health block, beside the rows that are as signed", () => {
    const block = assuranceBlock(assuranceOf(unread));
    expect(block).toMatch(/data-row="cluster_audit_log"><span class="row-name">[^<]+<\/span>: not read<\/li>/);
    expect(block).toMatch(/data-row="defend_code"><span class="row-name">[^<]+<\/span>: no recorded baseline<\/li>/);
    expect(block).toMatch(/data-row="keys"><span class="row-name">[^<]+<\/span>: as signed<\/li>/);
  });

  it("says every row it checks is as signed when only the setting this release does not check is unread", () => {
    const block = assuranceBlock(assuranceOf(baselineFacts({ defend_code: null, defend_baseline_absent: true })));
    expect(block).toContain("Every row that could be checked is as signed.");
    expect(block).toContain("No recorded baseline for Who can change Defend&#39;s code.");
    expect(block).not.toContain("Every row is as signed.");
    expect(block).not.toContain("not read");
  });

  it("lists that setting only while Defend is on, or not known to be off", () => {
    const rows = assuranceOf(baselineFacts({ defend_code: null, defend_baseline_absent: true }));
    for (const on of [true, null]) expect(assuranceBlock(rows, on)).toContain('data-row="defend_code"');
    const off = assuranceBlock(rows, false);
    expect(off).not.toContain('data-row="defend_code"');
    expect(off).not.toContain("Not checked by this release");
  });
});

it("shows exceptions with a link to setup checks", () => {
  const original = assuranceOf(baselineFacts());
  const rows = original.map((row, i) => ({ ...row, drift: i === 0, ...(i === 1 ? { unread: true as const } : {}) }));
  const body = assuranceBlock(rows, null, false, true);
  expect(body).toContain('href="/assurance"');
  expect(body).toContain("Departed from what was signed");
  expect(body).toContain("not read");
  expect(body).not.toMatch(/: as signed<\/li>/);
  expect(
    body
      .replace(/<[^>]+>/g, " ")
      .trim()
      .split(/\s+/).length,
  ).toBeLessThan(40);
});
