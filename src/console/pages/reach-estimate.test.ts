import { describe, expect, it } from "vitest";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { ALICE, consoleHarness } from "../__fixtures__/signing.js";
import { type BlastRadius, estate, type LiveSnapshot, say } from "../model/cases.js";

// What a case's actors can reach, on Now's card, the Cases list and the case page, when a full scan estimates it from
// an administrator's privilege tier: seventeen rows of three kinds that name nothing on their own.

type Row = BlastRadius["jewels"][number];
const AT = "2026-10-19T14:06:00.000Z";

const tierRow = (cls: Row["class"], n: number): Row => ({
  jewel: estate(`res-${n}`),
  class: cls,
  how: say`Estimated from an actor's privilege tier, not checked.`,
  certainty: "possible",
  since: AT,
  evidence: [],
});

/** Tonight's shape: 12 signing keys, 4 administrator identities, 1 audit log, all estimated. */
const tonight = (): Row[] => [
  ...Array.from({ length: 12 }, (_, i) => tierRow("signing_key", i + 1)),
  ...Array.from({ length: 4 }, (_, i) => tierRow("admin_principal", i + 20)),
  tierRow("audit_log", 30),
];

const CONFIRMED: Row = {
  jewel: estate("release-signing-key"),
  class: "signing_key",
  how: say`The role ${estate("deploy-runner")} can sign with ${estate("release-signing-key")}.`,
  certainty: "allowed",
  since: AT,
  evidence: [],
};

async function pages(rows: Row[]) {
  const sc = new DemoScenario("suspected", { wall: () => Date.parse("2026-10-19T14:07:00Z") });
  const s: LiveSnapshot = structuredClone(await sc.snapshot());
  const c = s.cases[0];
  if (c === undefined) throw new Error("no case");
  c.blast_radius = { ...c.blast_radius, basis: "tier_only", jewels: rows };
  const h = await consoleHarness();
  h.deps.live = { version: () => Promise.resolve("v-reach"), snapshot: () => Promise.resolve(s) };
  const now = (await h.get(ALICE, "/")).body;
  const card = now.slice(now.indexOf('class="case-card suspected"'), now.indexOf("Look at it</a>"));
  const list = (await h.get(ALICE, "/cases")).body;
  const page = (await h.get(ALICE, `/c/${c.case_id}`)).body;
  const reach = page.slice(page.indexOf('id="reach"'), page.indexOf('<details class="fold" id="more-reach"'));
  const tile = /<a class="stat" href="#reach">([\s\S]*?)<\/a>/.exec(page)?.[1] ?? "";
  return { card, list, reach, tile };
}

const lis = (html: string) => html.match(/<li[ >]/g)?.length ?? 0;
const ESTIMATE =
  "By the rights their policies grant, the actors in this case could reach 12 signing keys, 4 administrator identities and 1 audit log. This is an estimate, not a path Warden has confirmed.";

describe("reach that is only an estimate", () => {
  it("Now's card says it in one line with the count per kind, never as look-alike rows", async () => {
    const { card } = await pages(tonight());
    expect(card).toContain(ESTIMATE);
    expect(lis(card.slice(card.indexOf('class="reach"')))).toBe(1);
    expect(card).not.toContain("privilege tier, not checked");
    expect(card).not.toContain("more on the case page");
  });

  it("the case page draws one line per kind, each estimated at a clock time, and the tile says it is an estimate", async () => {
    const { reach, tile } = await pages(tonight());
    expect(lis(reach)).toBe(3);
    expect(reach).toContain("Could reach 12 signing keys");
    expect(reach).toContain("Could reach 4 administrator identities");
    expect(reach).toContain("Could reach 1 audit log");
    expect(reach.match(/Estimated at 14:06 UTC/g)).toHaveLength(3);
    expect(reach).not.toMatch(/\bchecked\b/);
    expect(reach).not.toContain("<details");
    expect(tile).toMatch(/<span class="n">17<span class="muted"> by estimate<\/span><\/span>/);
  });

  it("the Cases list gives the same counts", async () => {
    const { list } = await pages(tonight());
    expect(list).toContain("By estimate: 12 signing keys, 4 administrator identities and 1 audit log");
    expect(list).not.toContain("+16 more");
  });

  it("a kind whose rows carry names opens to those names", async () => {
    const rows = tonight().map((r) =>
      r.class === "admin_principal" ? { ...r, jewel: estate(`ops-admin-${r.jewel.estate}`) } : r,
    );
    const { reach } = await pages(rows);
    expect(reach).toMatch(
      /<details class="fold"><summary>Could reach 4 administrator identities<\/summary><ul>(<li>.*?ops-admin-res-2\d.*?<\/li>){4}<\/ul><\/details>/,
    );
    expect(reach.match(/<details/g)).toHaveLength(1);
  });

  it("a row whose sentence names its target is never folded, even when only possible", async () => {
    const named: Row = { ...tierRow("audit_log", 31), how: say`A try to stop ${estate("org-trail")} was refused.` };
    const { card, reach } = await pages([named]);
    expect(card).toContain("org-trail");
    expect(card).not.toContain("By the rights");
    expect(reach).toContain("A path exists (estimated at 14:06 UTC)");
  });
});

describe("a confirmed path beside the estimate", () => {
  it("keeps its own row even when its sentence names nothing", async () => {
    const path: Row = {
      ...tierRow("admin_principal", 40),
      how: say`A proven access path reaches it.`,
      certainty: "allowed",
    };
    const { card, tile } = await pages([path, ...tonight()]);
    expect(card).toContain("A proven access path reaches it.");
    expect(card).toContain("12 signing keys, 4 administrator identities and 1 audit log.");
    expect(tile).toMatch(/<span class="n">1<span class="muted"> \+ 17 by estimate<\/span><\/span>/);
  });

  it("leads, whole, on Now, Cases and the case page, and the counts say which is which", async () => {
    const rows = [CONFIRMED, ...tonight().slice(1)];
    const { card, list, reach, tile } = await pages(rows);
    const first = card.slice(card.indexOf('class="reach"'));
    expect(first.indexOf("deploy-runner")).toBeGreaterThan(-1);
    expect(first.indexOf("deploy-runner")).toBeLessThan(first.indexOf("By the rights"));
    expect(card).toContain("could reach 11 signing keys, 4 administrator identities and 1 audit log.");
    expect(list).toMatch(/deploy-runner.*\+16 by estimate/s);
    const r = reach.indexOf("deploy-runner");
    expect(r).toBeGreaterThan(-1);
    expect(r).toBeLessThan(reach.indexOf("Could reach 11 signing keys"));
    expect(reach).toContain("Can use; no use seen yet (checked at 14:06 UTC)");
    expect(tile).toMatch(/<span class="n">1<span class="muted"> \+ 16 by estimate<\/span><\/span>/);
  });
});
