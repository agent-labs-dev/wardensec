import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  bodyText,
  CREATED,
  facts,
  H,
  KEEPER_A,
  KEEPER_B,
  templateSha,
  warrantCases,
} from "../authority/__fixtures__/warrant.js";
import { describeWarrant } from "../authority/kernel/describe.js";
import { MANAGED_TEMPLATES } from "../authority/kernel/describe-templates.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { type FakeElement, openPage, type SignerTab, testAuthenticator } from "./__fixtures__/browser.js";
import { SIGNER_CSS, signerPage } from "./page.js";

// What a person signs is what the page shows: every value that decides what a record does is in front of the reader, not
// in a fold, and a link whose words disagree with its signed record is refused before any passkey is asked for.

const HOST = "sign.wardensec.example.com";
const sha = (t: string): string => createHash("sha256").update(t).digest("hex");
const CASES = warrantCases(sha);
const KEY = testAuthenticator("", HOST).credential.id;
const OTHER_KEY = "b3RoZXItcGFzc2tleS1pZA";
const SIGN = "Sign with your passkey";
const AT = Date.parse(CREATED);

const caseOf = (name: string) => {
  const c = CASES.find((x) => x.name === name);
  if (c === undefined) throw new Error(`no case ${name}`);
  return c;
};

async function open(fields: Record<string, unknown>, now = AT): Promise<SignerTab> {
  const html = signerPage({
    page: "warrant",
    nonce: "bm9uY2U=",
    consoleOrigin: "https://wardensec.example.com",
    instanceId: "acme-prod",
    signingHostname: HOST,
  });
  const link = { v: 2, credentials: [{ id: KEY, key_class: "device_bound" }], ...fields };
  const tab = openPage(html, { hash: Buffer.from(JSON.stringify(link)).toString("base64url"), hostname: HOST, now });
  await tab.until("the record or a refusal", () => tab.sections().length > 0 || tab.lede.className.includes("error"));
  return tab;
}

const refused = (tab: SignerTab): boolean =>
  tab.lede.className.includes("error") && tab.button(SIGN) === undefined && tab.document.submissions.length === 0;

// Everything drawn outside a fold, in reading order.
function shown(tab: SignerTab): { rows: [string, string][]; text: string } {
  const rows: [string, string][] = [];
  const said: string[] = [];
  const walk = (e: FakeElement): void => {
    e.children.forEach((c, i) => {
      if (c.tagName === "details") return;
      if (c.tagName === "dt") rows.push([c.textContent, e.children[i + 1]?.textContent ?? ""]);
      if (c.children.length === 0) said.push(c.textContent);
      walk(c);
    });
  };
  walk(tab.root);
  return { rows, text: said.join("\n") };
}
const byClass = (tab: SignerTab, tag: string, cls: string): FakeElement[] =>
  tab.root.all(tag).filter((e) => e.className.split(" ").includes(cls));
const openCase = (name: string): Promise<SignerTab> => {
  const c = caseOf(name);
  const statement = c.statement === undefined ? {} : { statement: c.statement, proofRecords: c.proofRecords };
  return open(
    { body: c.text, facts: c.facts, ...statement },
    Date.parse((JSON.parse(c.text) as { created: string }).created),
  );
};

const order = (own: Record<string, Json> = {}): string =>
  bodyText("defend.order", { ...(JSON.parse(caseOf("defend.order managed").text) as Record<string, Json>), ...own });

describe("a settings change", () => {
  it("shows the exact value it signs in the open, whole", async () => {
    const changes = CASES.filter((c) => c.kind === "policy.change");
    expect(changes.length).toBeGreaterThan(5);
    let exact = 0;
    for (const c of changes) {
      const tab = await openCase(c.name);
      const drawn = shown(tab).rows;
      const kernel = describeWarrant(c.text, c.facts);
      if (!kernel.ok) throw new Error(c.name);
      for (const r of kernel.warrant.rows.filter((x) => x.label === "Value (exact)")) {
        expect(drawn, c.name).toContainEqual([r.label, r.value]);
        exact++;
      }
    }
    expect(exact).toBeGreaterThan(5);
    expect(byClass(await openCase("policy.change"), "dd", "exact-value")).toHaveLength(1);
  });

  it("names the account and Region of a cluster in a cluster scope", () => {
    const arn = (account: string) => `arn:aws:eks:eu-central-1:${account}:cluster/prod`;
    const said = (account: string): string => {
      const text = bodyText("policy.change", {
        ...(JSON.parse(caseOf("policy.change").text) as Record<string, Json>),
        change: { key: "scope.clusters", op: "set", value: { mode: "only", clusters: [arn(account)] } },
      });
      const w = describeWarrant(text, facts("quiet", { lock_row: "quiet" }));
      return w.ok ? w.warrant.sentence : w.reason;
    };
    expect(said("111111111111")).toContain("prod (111111111111, eu-central-1)");
    expect(said("222222222222")).toContain("prod (222222222222, eu-central-1)");
  });
});

describe("the hashes that alone say what a record names", () => {
  it.each([
    ["ember.except", ["Principal (hash)"]],
    ["ember.drill", ["Drilling principal (hash)"]],
    ["defend.order managed", ["Template (hash)"]],
    ["witness.change", ["Release (hash)"]],
  ])("%s shows %j outside every fold", async (name, labels) => {
    const c = caseOf(name);
    const kernel = describeWarrant(c.text, c.facts);
    if (!kernel.ok) throw new Error(name);
    const { rows } = shown(await openCase(name));
    for (const label of labels) {
      const row = kernel.warrant.rows.find((r) => r.label === label);
      expect(row, label).toBeDefined();
      expect(rows).toContainEqual([label, row?.value]);
    }
  });

  it("draws a hash as two lines of 32 and leaves its text whole", async () => {
    const tab = await openCase("release.adopt");
    const pairs = byClass(tab, "span", "hash-pair");
    expect(pairs.length).toBeGreaterThan(1);
    for (const p of pairs) {
      expect(p.textContent).toMatch(/^[0-9a-f]{64}$/);
      expect(p.children.map((x) => x.textContent.length)).toEqual([32, 32]);
    }
  });
});

describe("the class the console sends", () => {
  const claim = "Worked out by your console, not signed";

  it("is refused when the signed link is another class's", async () => {
    const standing = caseOf("defend.order_end");
    expect(refused(await open({ body: standing.text, facts: facts("loud") }))).toBe(true);
    const invite = caseOf("policy.change");
    expect(refused(await open({ body: invite.text, facts: facts("restraint") }))).toBe(true);
  });

  it("is refused when it is weaker than the effects an install change signs", async () => {
    const c = caseOf("install.params");
    expect(refused(await open({ body: c.text, facts: facts("quiet", { lock_row: "quiet" }) }))).toBe(true);
    expect(refused(await openCase("install.params"))).toBe(false);
  });

  it("is refused on an approval of a record that signs another class", async () => {
    const c = caseOf("approve");
    expect(refused(await open({ body: c.text, facts: facts("root", { quorum: 2, lock_row: "root" }) }))).toBe(true);
    expect(refused(await openCase("approve"))).toBe(false);
  });

  it("sits under a label that says it is not signed, after what is", async () => {
    for (const c of CASES.filter((x) => x.kind !== "genesis")) {
      const tab = await openCase(c.name);
      const lines = tab.root
        .all("p")
        .map((p) => p.className.split(" ")[0] ?? "")
        .filter((x) => ["claim-label", "class-words", "line"].includes(x));
      const label = lines.indexOf("claim-label");
      expect(label, c.name).toBeGreaterThanOrEqual(0);
      expect(
        byClass(tab, "p", "claim-label").map((p) => p.textContent),
        c.name,
      ).toEqual([claim]);
      const w = describeWarrant(c.text, c.facts);
      if (!w.ok) throw new Error(c.name);
      expect(lines.indexOf("class-words") < label, c.name).toBe(w.warrant.class_signed);
      for (const cls of ["quorum", "lock", "licence", "key-class", "census"]) {
        for (const p of byClass(tab, "p", cls)) {
          const all = tab.root.all("p");
          expect(all.indexOf(p), `${c.name} ${cls}`).toBeGreaterThan(
            all.findIndex((x) => x.className === "claim-label"),
          );
        }
      }
    }
  });
});

describe("a managed order", () => {
  it("shows its template's own sentence and what it does", async () => {
    for (const t of MANAGED_TEMPLATES) {
      const body = order({ template: { id: t.id, version: t.version, sha256: t.sha256, release: "0.3.0-alpha.3" } });
      const { text } = shown(await open({ body, facts: caseOf("defend.order managed").facts }));
      expect(text).toContain(t.sentence);
      expect(text).toContain("What this order does on its own");
    }
  });

  it.each([
    ["a digest no template has", { id: "T3-escalation", version: 1, sha256: H("7") }],
    ["another template's digest", { id: "T3-escalation", version: 1, sha256: templateSha("T1-fresh-key") }],
    ["another version", { id: "T3-escalation", version: 2, sha256: templateSha("T3-escalation") }],
  ])("is refused with %s, and so is an approval of it", async (_name, t) => {
    const body = order({ template: { ...t, release: "0.3.0-alpha.3" } });
    expect(refused(await open({ body, facts: caseOf("defend.order managed").facts }))).toBe(true);
    const approve = bodyText("approve", { ref: { seq: 45, body_sha256: sha(body) }, ref_body_c14n: body });
    expect(
      refused(await open({ body: approve, facts: facts("defend", { quorum: 2, lock_row: "defend.order" }) })),
    ).toBe(true);
  });
});

describe("letting an order act", () => {
  const review = (text: string): string =>
    bodyText("defend.order_review", {
      ref: { seq: 39, body_sha256: sha(text) },
      report: { would_fire: 2, sha256: H("4") },
    });

  it("shows the order itself, read from the hash the record signs", async () => {
    const text = order();
    const tab = await open({ body: review(text), facts: facts("loud"), order: text });
    expect(refused(tab)).toBe(false);
    const drawn = shown(tab);
    expect(drawn.text).toContain("The order this lets act");
    expect(drawn.text).toContain(MANAGED_TEMPLATES.find((t) => t.id === "T3-escalation")?.sentence);
    const kernel = describeWarrant(text, caseOf("defend.order managed").facts);
    if (!kernel.ok) throw new Error("the order");
    for (const label of ["Accounts", "Regions"]) {
      const row = kernel.warrant.rows.find((r) => r.label === label);
      if (row !== undefined) expect(drawn.rows).toContainEqual([row.label, row.value]);
    }
    expect(byClass(tab, "p", "order-missing")).toHaveLength(0);
  });

  it("refuses another order, a record that is no order, and an order this page cannot read", async () => {
    const text = order();
    const f = facts("loud");
    expect(refused(await open({ body: review(text), facts: f, order: order({ note: "Another" }) }))).toBe(true);
    const suppress = caseOf("policy.change").text;
    expect(refused(await open({ body: review(suppress), facts: f, order: suppress }))).toBe(true);
    const unknown = order({ template: { id: "T3-escalation", version: 1, sha256: H("7"), release: "0.3.0-alpha.3" } });
    expect(refused(await open({ body: review(unknown), facts: f, order: unknown }))).toBe(true);
    const c = caseOf("policy.change");
    expect(refused(await open({ body: c.text, facts: c.facts, order: text }))).toBe(true);
  });

  it("shows an order being ended even when this page cannot say what it does", async () => {
    const text = order({ template: { id: "T3-escalation", version: 1, sha256: H("7"), release: "0.3.0-alpha.3" } });
    const end = bodyText("defend.order_end", { ref: { seq: 39, body_sha256: sha(text) } }, true);
    const tab = await open({ body: end, facts: facts("standdown"), order: text });
    expect(refused(tab)).toBe(false);
    expect(byClass(tab, "p", "template-unknown")).toHaveLength(1);
  });

  it("warns in the open when the console sent no order", async () => {
    const tab = await open({ body: review(order()), facts: facts("loud") });
    expect(byClass(tab, "p", "order-missing").map((p) => p.className)).toEqual(["flash warn order-missing"]);
    const ref = { seq: 39, body_sha256: sha(order()) };
    const end = await open({ body: bodyText("defend.order_end", { ref }, true), facts: facts("standdown") });
    expect(byClass(end, "p", "order-missing").map((p) => p.textContent)).toEqual([
      "Your console did not send the order itself, so this page cannot show what stops. Before you sign, open record 39 in the console’s Ledger and compare its record hash with the one below.",
    ]);
  });

  it("shows the order that an end stops, and refuses a changed one", async () => {
    const text = order();
    const end = bodyText("defend.order_end", { ref: { seq: 39, body_sha256: sha(text) } }, true);
    const tab = await open({ body: end, facts: facts("standdown"), order: text });
    expect(refused(tab)).toBe(false);
    expect(shown(tab).text).toContain("The order this ends");
    expect(byClass(tab, "p", "order-missing")).toHaveLength(0);
    const changed = await open({ body: end, facts: facts("standdown"), order: order({ note: "Another" }) });
    expect(refused(changed)).toBe(true);
  });

  it("never says it only makes Warden louder", async () => {
    const text = order();
    const tab = await open({ body: review(text), facts: facts("loud"), order: text });
    expect(tab.root.textContent).not.toContain("louder");
    expect(byClass(tab, "p", "class-words").map((p) => p.textContent)).toEqual([
      "This lets a signed order act without asking.",
    ]);
  });
});

describe("a cancel that would not count", () => {
  const cancel = (ref: string): string =>
    bodyText("veto", { ref: { seq: 45, body_sha256: sha(ref) }, ref_body_c14n: ref, reason: "No" }, true);
  const remove = (keeper_id: string): string => bodyText("keeper.remove", { keeper_id, reason: "compromised" });
  const revoke = bodyText("credential.revoke", { credential_id: KEY, spki_sha256: H("3"), reason: "Lost phone" }, true);

  it("is refused from the approver a removal removes, and taken from any other", async () => {
    const own = await open({ body: cancel(remove(KEEPER_A)), facts: facts("standdown") });
    expect(refused(own)).toBe(true);
    expect(own.root.textContent).toContain("Ask another approver");
    expect(refused(await open({ body: cancel(remove(KEEPER_B)), facts: facts("standdown") }))).toBe(false);
  });

  it("never offers the passkey a record revokes", async () => {
    expect(refused(await open({ body: cancel(revoke), facts: facts("standdown") }))).toBe(true);
    const both = await open({
      body: cancel(revoke),
      facts: facts("standdown"),
      credentials: [
        { id: KEY, key_class: "device_bound" },
        { id: OTHER_KEY, key_class: "device_bound" },
      ],
    });
    expect(refused(both)).toBe(false);
  });
});

describe("a record dated ahead of this device's clock", () => {
  it("is refused past a minute, before any passkey is asked for", async () => {
    const c = caseOf("policy.change");
    const link = { body: c.text, facts: c.facts };
    const late = await open(link, AT - 61_000);
    expect(refused(late)).toBe(true);
    expect(late.root.textContent).toContain("dated in the future");
    expect(refused(await open(link, AT - 60_000))).toBe(false);
  });
});

describe("the page's own marks", () => {
  it("pins nothing over the record", () => {
    const bars = SIGNER_CSS.match(/[^{}]*\.sign-bar[^{}]*\{[^}]*\}/g) ?? [];
    expect(bars.length).toBeGreaterThan(3);
    expect(bars.filter((r) => /position:\s*(?:sticky|fixed|absolute)/.test(r))).toEqual([]);
    expect(SIGNER_CSS).toMatch(/ol\.check-words,ol\.seal-chips\{[^}]*grid-template-columns:repeat\(3,/);
  });

  it("frames a refusal in one card", async () => {
    const c = caseOf("policy.change");
    const tab = await open({ body: c.text, facts: facts("restraint") });
    expect(byClass(tab, "section", "refusal-card")).toHaveLength(1);
  });

  it("has no model choice on the first signature", async () => {
    const tab = await openCase("genesis");
    expect(tab.root.textContent).not.toContain("MODEL_CHOICE");
    expect(tab.root.all("section").some((s) => s.className.includes("model-choice"))).toBe(false);
  });
});
