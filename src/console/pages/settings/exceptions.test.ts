import { describe, expect, it } from "vitest";
import { HEADER_FIELDS } from "../../../authority/kernel/body.js";
import type { FoldState } from "../../../authority/kernel/fold.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import { finding } from "../../../model/__fixtures__/samples.js";
import type { Finding } from "../../../model/index.js";
import { escHtml } from "../../../render/html-escape.js";
import { everySection } from "../../__fixtures__/settings-pages.js";
import { ALICE, consoleHarness, VIEWER } from "../../__fixtures__/signing.js";
import { SignOutcomes } from "../../authority/decide.js";
import {
  type BoardBasis,
  draftAcceptClass,
  draftSuppress,
  type ExceptionDraftOutcome,
} from "../../authority/exceptions.js";
import { NEVER_QUIET_NAMES } from "../../words/settings.js";
import { dateWords } from "../../words/when.js";
import { bodiesOf, K1, Ledger, newKey, run } from "../__fixtures__/authority.js";
import { exceptionsSection, neverSilenced, quietedOn } from "./exceptions.js";

// (4.2 and 5.2 section 6): Settings, Exceptions. Suppressions and class passes in force, each with what it quiets,
// findings today, its ceiling, who signed it and when it ends, Renew 14 days ahead and End; Known good (the allowlist
// rows, the CDN, egress ranges and user pools) and the rules never silenced.

const DAY = 86_400_000;
const KEEPER = { kind: "keeper", intent: "intent-token" } as const;
const READ = { kind: "read" } as const;

const high = (over: Partial<Finding> = {}): Finding => ({
  ...finding(),
  severity: { floor: "high", ceiling: "critical", assigned: "high", reasons: [] },
  ...over,
});
const basis = (findings: readonly Finding[]): BoardBasis => ({
  run_id: "01J9Q3ZK2M7HX8ABCDEFGHJKMN",
  report_hash: "e".repeat(64),
  findings,
});

function land(L: Ledger, a: ReturnType<typeof newKey>, out: ExceptionDraftOutcome): void {
  if (!out.ok) throw new Error(`not drafted: ${out.refusal}`);
  const body = JSON.parse(out.exception.draft.text) as Record<string, Json>;
  const own = Object.fromEntries(
    Object.entries(body).filter(([k]) => !(HEADER_FIELDS as readonly string[]).includes(k)),
  );
  L.put(out.exception.draft.kind, K1, own, { key: a, created: Date.parse(body.created as string) });
}

/** A ledger with one suppression (20 days) and one class pass (90 days), past their locks. */
function withExceptions(): { L: Ledger; state: FoldState; f: Finding } {
  const L = new Ledger();
  const a = newKey(K1);
  L.genesis([a]);
  const f = high();
  const crit = finding();
  land(
    L,
    a,
    draftSuppress(
      run(L),
      { finding: f, ahash: "a".repeat(64), basis: basis([f]), days: 20, note: "Batch job", actor: K1 },
      new Date(L.t + 30_000),
    ),
  );
  land(
    L,
    a,
    draftAcceptClass(
      run(L),
      { finding: crit, basis: basis([crit]), days: 90, note: "Sandbox", actor: K1 },
      new Date(L.t + 30_000),
    ),
  );
  L.wait(13 * 3600_000);
  return { L, state: run(L), f };
}

describe("Settings, Exceptions", () => {
  it("lists each suppression and class pass with what it quiets, findings today, ceiling, signer and end", () => {
    const { L, state, f } = withExceptions();
    expect(state.exceptions.map((x) => x.kind)).toEqual(["suppress", "accept_class"]);
    const [sup, cls] = state.exceptions;
    const today = new Map([[`K-${sup?.seq}`, 1]]);
    const html = exceptionsSection(state, today, KEEPER, L.t);
    expect(html.indexOf("<h3>Suppressions</h3>")).toBeLessThan(html.indexOf("<h3>Class passes</h3>"));
    expect(html.indexOf("<h3>Class passes</h3>")).toBeLessThan(html.indexOf("<h3>Known good</h3>"));
    expect(html).toContain(`Rule V-004, finding ${f.finding_id}`);
    expect(html).toContain("1 in current findings");
    expect(html).toContain("At most 1 in any run");
    expect(html).toContain("Every finding of rule V-004 with these facts");
    expect(html).toContain("<code>keys_created</code> = <code>3</code>");
    // The class's count was not on the board: it says so rather than zero.
    expect(html.slice(html.indexOf(`id="x-${cls?.seq}"`))).toContain("Not measured");
    const signer = state.roster.keepers[0]?.display ?? "";
    expect(html).toContain(`Signed by ${signer} on `);
    expect(html).toContain(`Ends ${dateWords(sup?.expires_ms ?? 0)}`);
  });

  it("offers End to an approver always, Renew only within 14 days of the end, and nothing to a viewer", () => {
    const { L, state } = withExceptions();
    const sup = state.exceptions[0];
    if (sup === undefined) throw new Error("no suppression");
    const now = exceptionsSection(state, null, KEEPER, L.t);
    expect(now).toContain(`<input type="hidden" name="end" value="${sup.seq}">`);
    expect(now).toContain('action="/authority/revoke/draft"');
    expect(now).toContain('<input type="hidden" name="intent" value="intent-token">');
    expect(now).not.toContain('name="renew"');
    const soon = exceptionsSection(state, null, KEEPER, sup.expires_ms - 10 * DAY);
    expect(soon).toContain(`<input type="hidden" name="renew" value="${sup.seq}">`);
    expect(soon).toContain('action="/authority/suppress/draft"');
    expect(soon).toContain("ends in 10 days");
    // A suppression below CRITICAL renews for at most 30 days, a class for 90.
    expect(soon).toContain(`id="x-${sup.seq}-renew-days" name="days" min="1" max="30"`);
    const viewer = exceptionsSection(state, null, READ, sup.expires_ms - 10 * DAY);
    expect(viewer).not.toContain("<form");
    expect(viewer).toContain("Rule V-004");
    // Once it has ended it is not listed at all.
    expect(exceptionsSection(state, null, KEEPER, sup.expires_ms + 1)).not.toContain(`id="x-${sup.seq}"`);
  });

  // A policy file's suppression quiets findings on the board without a ledger record; the section lists it, so it never
  // says nothing is suppressed beside a Findings page that shows suppressed groups.
  it("lists the board's suppressions from the policy file beside the signed ones", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const until = "2027-01-31T00:00:00Z";
    const today = quietedOn([
      { suppression: { id: "S-0012", expires: until } },
      { suppression: { id: "S-0012", expires: until } },
      { suppression: { id: "S-0040", expires: until } },
      { suppression: { id: "K-3" } },
      {},
    ]);
    expect(today.get("K-3")).toBe(1);
    const html = exceptionsSection(run(L), today, KEEPER, L.t);
    expect(html).not.toContain("No finding is suppressed.");
    expect(html).toContain("Quieted by your policy file");
    // Two suppressions ending the same day are one line.
    expect(html).toContain("<li>Quiets 3 findings until 31 Jan 2027</li>");
    expect(html).not.toContain("S-0012");
    expect(html).toContain('href="/findings?state=suppressed"');
  });

  it("says when nothing is excepted, when the ledger cannot be read, and escapes what it shows", () => {
    const L = new Ledger();
    L.genesis([newKey(K1)]);
    const empty = exceptionsSection(run(L), null, KEEPER, L.t);
    expect(empty).toContain("No finding is suppressed.");
    expect(empty).toContain("No class of findings is accepted.");
    expect(exceptionsSection(null, null, KEEPER, L.t)).toContain("Cannot read the signed record: changes wait.");
    const { L: held, state } = withExceptions();
    const hostile: FoldState = {
      ...state,
      roster: {
        ...state.roster,
        keepers: state.roster.keepers.map((k) => ({ ...k, display: "<script>x</script>" })),
      },
    };
    // At the ledger's own time, while its exceptions are in force: the wall clock passes their expiry.
    const html = exceptionsSection(hostile, null, KEEPER, held.t);
    expect(html).not.toContain("<script>");
    expect(html).toContain("&lt;script&gt;");
  });

  it("lists the rules never silenced, and counts what each exception holds on a board", () => {
    const html = neverSilenced();
    // The list names each rule in words; the ids stay out of the screen text.
    for (const r of ["V-002", "V-016", "V-024", "V-025"]) {
      expect(html).toContain(escHtml(NEVER_QUIET_NAMES[r] as string));
      expect(html).not.toContain(`<code>${r}</code>`);
    }
    expect(html).toContain("These are never silenced");
    expect(
      quietedOn([{ suppression: { id: "K-3" } }, { suppression: { id: "K-3" } }, { suppression: { id: "D-1" } }, {}]),
    ).toEqual(new Map([["K-3", 2]]));
  });

  it("renders on /settings: the section's own lists, then Known good's rows, then never silenced", async () => {
    const { L } = withExceptions();
    const h = await consoleHarness();
    h.clock.now = new Date(L.t);
    h.deps.authority = {
      fold: () => Promise.resolve(run(L)),
      invoke: () => Promise.reject(new Error("unused")),
      keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
      outcomes: new SignOutcomes(),
      body: bodiesOf(L),
    };
    const account = "123456789012";
    h.deps.firstScanRead = (scanId) =>
      Promise.resolve({
        completedFull: true,
        scanId,
        watched: [account],
        installRoles: [],
        calls: ["CreateChangeSet", "ExecuteChangeSet"].map((eventName) => ({
          eventName,
          eventSource: "cloudformation.amazonaws.com",
          issuerArn: `arn:aws:iam::${account}:role/deploy`,
          account,
          scanId,
          eventId: eventName,
          failed: false,
        })),
        egress: [{ address: "198.51.100.7", via: "nat_gateway", account, resourceId: "nat-1", scanId }],
      });
    const res = await everySection(h, ALICE);
    expect(res.status).toBe(200);
    const section = res.body.slice(res.body.indexOf('id="exceptions"'), res.body.indexOf('id="licence"'));
    expect(section.match(/1 proposed entry/g)).toHaveLength(2);
    expect(section).toContain("198.51.100.7/32");
    expect(section).toContain("role/deploy");
    expect(section.match(/<section data-proposals=[\s\S]*?Review and sign/g)).toHaveLength(2);
    const at = [
      "<h3>Suppressions</h3>",
      "<h3>Class passes</h3>",
      "<h3>Known good</h3>",
      'id="s-allowlists-cdn_provider"',
      "These are never silenced",
    ].map((t) => section.indexOf(t));
    expect(at.every((i) => i >= 0)).toBe(true);
    expect([...at].sort((x, y) => x - y)).toEqual(at);
    for (const key of ["network-org_egress_cidrs", "cognito-pools"]) expect(section).toContain(`id="s-${key}"`);
    expect(section).toContain('action="/authority/revoke/draft"');
    const viewer = await everySection(h, VIEWER);
    const vs = viewer.body.slice(viewer.body.indexOf('id="exceptions"'), viewer.body.indexOf('id="licence"'));
    expect(vs).toContain("<h3>Suppressions</h3>");
    expect(vs).not.toContain("<form");
  });
});

describe("a class pass whose basis was cut at its list limit", () => {
  it("shows its limit as the findings it names, not the count it was signed with", () => {
    const { L, state } = withExceptions();
    const now = L.t;
    const cls = state.exceptions.find((x) => x.kind === "accept_class");
    if (cls === undefined) throw new Error("no class pass");
    const cut = { ...state, exceptions: [{ ...cls, ceiling: 120, quiets: cls.quiets.slice(0, 1) }] };
    const html = exceptionsSection(cut, null, READ, Math.min(now, cls.expires_ms - DAY));
    expect(html).toContain("At most 1 in any run: the findings it names. It matched 120 when signed");
    expect(html).not.toContain("At most 120 in any run");
    const whole = exceptionsSection({ ...state, exceptions: [cls] }, null, READ, Math.min(now, cls.expires_ms - DAY));
    expect(whole).toContain(`At most ${cls.ceiling} in any run`);
    expect(whole).not.toContain("the findings it names");
  });
});
