import { readdirSync, readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { SETTING_WORDS, WARRANT_DATA } from "../src/authority/kernel/describe.js";
import { POLICY_KEYS } from "../src/authority/kernel/policykeys.js";
import { DemoScenario, SCENARIO_NAMES, type ScenarioName } from "../src/console/__fixtures__/scenarios.js";
import { ALICE, consoleHarness, HIGH, NOKEY, VIEWER } from "../src/console/__fixtures__/signing.js";
import { model as vulnModel } from "../src/console/__fixtures__/vulns.js";
import { SignOutcomes } from "../src/console/authority/decide.js";
import { RAIL, TABS } from "../src/console/html.js";

import { CONFIDENCE_WORDS } from "../src/console/model/cases.js";
import { K1, Ledger, newKey, run } from "../src/console/pages/__fixtures__/authority.js";
import { ONBOARDING_REVIEW_FORM } from "../src/console/pages/onboarding.js";
import {
  ATTACK_LICENCES,
  attackLicence,
  attackViolations,
  CLAIM_WORDS,
  claimViolations,
  plainViolations,
  REMNANT_EXEMPT,
  remnantViolations,
  screenText,
  v10Text,
  witnessViolations,
} from "../src/console/words/plain.js";
import { DEFEND_WORDS, SETTING_HEADLINES } from "../src/console/words/settings.js";
import { SENTENCES } from "../src/intel/sentences.js";

// (14): the gate. Every console page a solo founder sees, rendered for an install with one keeper before and after
// genesis, uses the screen words of src/console/words/plain.ts: no design word but "keeper" and "Witness", and each of
// those defined where it is first used. The ledger records, the CLI and the designs keep the design words; only screens
// are held here.

// the Keepers page is Settings › People now (/keepers redirects there). /release is Install › Version now (it
// redirects); /install is held in its place.
const SOLO_PAGES = ["/needs", "/pending", "/ledger", "/settings", "/genesis", "/recover", "/install"] as const;

function authorityFor(L: Ledger) {
  return {
    fold: () => Promise.resolve(run(L)),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: () => K1,
    outcomes: new SignOutcomes(),
    // The founder's browser path, so the genesis form is on the page too.
    emailHmac: () => "a".repeat(64),
    genesis: {
      founderEmail: ALICE,
      hubAccountId: "111122223333",
      authorityBucket: "wardensec-authority-111122223333-prod-1-g01",
      generation: 1,
      release: {
        version: "1.0.0",
        release_sha256: "a".repeat(64),
        kernel_sha256: "b".repeat(64),
        seq: 1,
        fold_rules: [],
      },
      params: [],
      acceptedGaps: [],
    },
  };
}

async function pagesFor(L: Ledger, who = VIEWER): Promise<{ path: string; status: number; text: string }[]> {
  const h = await consoleHarness();
  h.clock.now = new Date(L.t);
  h.deps.authority = authorityFor(L);
  const out = [];
  for (const path of SOLO_PAGES) {
    const res = await h.get(who, path);
    out.push({ path, status: res.status, text: screenText(res.body) });
  }
  return out;
}

describe("plain words on every page a solo founder sees", () => {
  it("before genesis, for the founder and for anyone else", async () => {
    const founder = await pagesFor(new Ledger(), ALICE);
    expect(founder.find((p) => p.path === "/genesis")?.text).toContain("Copy line 2 and paste it here.");
    expect(founder.find((p) => p.path === "/settings")?.text).toContain("One step is left: make yourself the approver");
    const h = await consoleHarness();
    h.deps.authority = authorityFor(new Ledger());
    const review = await h.post(ALICE, "/genesis/review", { display: "AB" }, ONBOARDING_REVIEW_FORM);
    expect(screenText(review.body)).toContain("all thirteen");
    expect(plainViolations(screenText(review.body), { keepers: 1 }), "/genesis/review").toEqual([]);
    // Setup saves its words in a file and never shows them, and these pages say which file: that defines them there.
    const wrong = (text: string) => plainViolations(text, { keepers: 1 }).filter((v) => v.word !== "setup words");
    for (const p of [...founder, ...(await pagesFor(new Ledger()))]) {
      expect(wrong(p.text), `${p.path} (${p.status})`).toEqual([]);
    }
  });

  it("after genesis, with one keeper and a spare", async () => {
    const L = new Ledger();
    L.genesis([newKey(K1), newKey(K1, true)]);
    for (const p of await pagesFor(L)) {
      expect(p.status, p.path).toBe(200);
      expect(plainViolations(p.text, { keepers: 1 }), p.path).toEqual([]);
    }
  });
});

// 11 (the Thursday cut): Settings and Setup, the two pages a visitor clicks to change something,
// never tell a customer to edit git, a values file or a ConfigMap, to run setup again or to run a command to change a
// setting, and carry no builder word. widens this to every page.
// Setup is Install › Placement and console now (/setup redirects).
const CUT_PAGES = ["/settings", "/install"] as const;

type Harness = Awaited<ReturnType<typeof consoleHarness>>;

async function cutPages(
  who: string,
  opts: {
    provider?: "alb-cognito";
    paths?: readonly string[];
    shape?: (h: Harness) => void;
  } = {},
): Promise<{ path: string; status: number; text: string }[]> {
  const L = new Ledger();
  L.genesis([newKey(K1)]);
  const h = await consoleHarness(undefined, opts.provider === undefined ? {} : { provider: opts.provider });
  h.clock.now = new Date(L.t);
  h.deps.authority = {
    fold: () => Promise.resolve(run(L)),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
  };
  opts.shape?.(h);
  const out = [];
  for (const path of opts.paths ?? CUT_PAGES) {
    const res = await h.get(who, path);
    out.push({ path, status: res.status, text: screenText(res.body) });
  }
  return out;
}

describe("Settings and Setup say where a setting changes, never a file or a command", () => {
  it("for a keeper, whose Settings carry every Change form, and for a viewer", async () => {
    for (const who of [ALICE, VIEWER]) {
      for (const p of await cutPages(who)) {
        expect(p.status, `${who} ${p.path}`).toBe(200);
        expect(remnantViolations(p.text), `${who} ${p.path}`).toEqual([]);
        expect(plainViolations(p.text, { keepers: 1 }), `${who} ${p.path}`).toEqual([]);
        expect(claimViolations(p.text), `${who} ${p.path}`).toEqual([]);
      }
    }
  });

  // One fixture state shows each row in its passing branch only. Setup is rendered under each sign-in
  // provider and with each row it can be driven to fail, and every literal its rows are made of is held too, so a
  // branch no fixture reaches cannot carry a remnant either.
  it("holds Setup under each sign-in provider and in each row's failing branch", async () => {
    const denied = Object.assign(new Error("denied"), { name: "AccessDenied", $metadata: { httpStatusCode: 403 } });
    const states: { who: string; provider?: "alb-cognito"; shape?: (h: Harness) => void }[] = [
      { who: ALICE, provider: "alb-cognito" },
      { who: ALICE, provider: "alb-cognito" },
      { who: VIEWER, provider: "alb-cognito" },
      { who: NOKEY },
      {
        who: ALICE,
        shape: (h) => {
          h.deps.store.dashboard = () => Promise.reject(denied);
        },
      },
      {
        who: ALICE,
        shape: (h) => {
          h.deps.store.dashboard = () => Promise.reject(new Error("down"));
        },
      },
      {
        who: ALICE,
        shape: (h) => {
          h.deps.store.dashboard = () => Promise.resolve(null as never);
        },
      },
      {
        who: ALICE,
        shape: (h) => {
          h.deps.store.operators = () => Promise.reject(new Error("down"));
        },
      },
      {
        who: ALICE,
        shape: (h) => {
          delete h.deps.kube;
        },
      },
    ];
    let pages = 0;
    for (const st of states) {
      for (const p of await cutPages(st.who, { paths: ["/install"], ...st })) {
        const at = `${st.who} ${st.provider ?? "default"} ${p.path} ${p.status}`;
        expect(remnantViolations(p.text), at).toEqual([]);
        if (p.status === 200) pages += 1;
      }
    }
    expect(pages).toBeGreaterThanOrEqual(states.length - 1);
    for (const file of ["../src/console/setup.ts", "../src/console/words/install.ts"]) {
      const src = readFileSync(new URL(file, import.meta.url), "utf8");
      for (const m of src.matchAll(/`((?:[^`\\]|\\.)*)`|"((?:[^"\\]|\\.)*)"/g)) {
        const text = (m[1] ?? m[2] ?? "").replace(/\$\{[^}]*\}/g, " ");
        expect(remnantViolations(text), `${file}: ${text}`).toEqual([]);
      }
    }
  });

  it("catches each kind of remnant", () => {
    for (const bad of [
      "Edit operators.yaml and open a pull request.",
      "Set it in the values file and redeploy.",
      "Update the wardensec-policy ConfigMap with kubectl.",
      "Re-run the setup to change it.",
      "Run warden suppress --renew.",
      "Decision D-01J9Q7ZZZZ was recorded.",
    ]) {
      expect(remnantViolations(bad).length, bad).toBeGreaterThan(0);
    }
    expect(remnantViolations("Change it in Settings, under Watching, and sign it with your passkey.")).toEqual([]);
  });

  it("gives every policy row a headline in plain words", () => {
    for (const key of POLICY_KEYS) expect(SETTING_HEADLINES[key], key).toBeTruthy();
  });
});

// The pages a keeper reads around a signature say only what this release does. The Witness comes after launch, so no
// screen of this release says a keeper is mailed; the review and Recorded pages are gated with the rest
// (src/console/pages/review.test.ts walks them through the real draft, notary and decide path).
describe("the signing pages claim nothing this release does not do", () => {
  it("catches each kind of claim", () => {
    for (const bad of [
      "Waits 12 hours and mails every keeper.",
      "Warden's Witness will mail every keeper what was signed.",
      "Every keeper was mailed.",
    ]) {
      expect(claimViolations(bad).length, bad).toBeGreaterThan(0);
    }
    expect(claimViolations("Waits 12 hours, then takes effect. Alerts › E-mail sends to the address you set.")).toEqual(
      [],
    );
    expect(CLAIM_WORDS.length).toBeGreaterThan(0);
  });

  it("holds every sentence of the Settings, review and Setup words", () => {
    for (const file of [
      "../src/console/words/settings.ts",
      "../src/console/words/review.ts",
      "../src/console/words/install.ts",
      "../src/console/setup.ts",
      "../src/console/pages/review.ts",
    ]) {
      const src = readFileSync(new URL(file, import.meta.url), "utf8");
      for (const m of src.matchAll(/`((?:[^`\\]|\\.)*)`|"((?:[^"\\]|\\.)*)"/g)) {
        const text = (m[1] ?? m[2] ?? "").replace(/\$\{[^}]*\}/g, " ");
        expect(claimViolations(text), `${file}: ${text}`).toEqual([]);
      }
    }
  });
});

// The launch release has no Witness, so no page or mail of this release names it, and none can say it mails, reads
// back or checks anything. Text written for after launch carries `data-release="v1.1"` and is all the gate skips.
const V10_PAGES = [
  ...SOLO_PAGES,
  ...CUT_PAGES,
  "/",
  "/assurance",
  "/defend",
  "/cases",
  "/findings",
  "/passkeys",
  "/runs",
  "/coverage",
] as const;

// The string literals of a source file, comments left out: what a mail can say.
function literals(file: string): string[] {
  const src = readFileSync(new URL(file, import.meta.url), "utf8")
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/(^|[^:"'`\\])\/\/[^\n]*/g, "$1");
  return [...src.matchAll(/`((?:[^`\\]|\\.)*)`|"((?:[^"\\]|\\.)*)"/g)].map((m) => m[1] ?? m[2] ?? "");
}

describe("no v1.0 page or mail names the Witness", () => {
  it("catches the Witness, and skips only text marked for v1.1", () => {
    expect(witnessViolations("Warden's Witness mails every keeper.").length).toBe(1);
    expect(
      witnessViolations(v10Text('<p>The Witness checks it.</p><p data-release="v1.1">The Witness, in v1.1.</p>'))
        .length,
    ).toBe(1);
    expect(
      witnessViolations(v10Text('<p>Every keeper reads the ledger.</p><span data-release="v1.1">Witness</span>')),
    ).toEqual([]);
  });

  it("holds every page a keeper or a viewer sees, before and after the first signature", async () => {
    const L = new Ledger();
    const states: [string, Ledger][] = [["before genesis", L]];
    const after = new Ledger();
    after.genesis([newKey(K1), newKey(K1, true)]);
    states.push(["after genesis", after]);
    let pages = 0;
    for (const [name, ledger] of states) {
      for (const who of [ALICE, VIEWER]) {
        const h = await consoleHarness();
        h.clock.now = new Date(ledger.t);
        h.deps.authority = {
          fold: () => Promise.resolve(run(ledger)),
          invoke: () => Promise.reject(new Error("unused")),
          keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
          outcomes: new SignOutcomes(),
        };
        for (const path of V10_PAGES) {
          const res = await h.get(who, path);
          if (res.status !== 200) continue;
          pages += 1;
          expect(witnessViolations(v10Text(res.body)), `${name} ${who} ${path}`).toEqual([]);
        }
      }
    }
    expect(pages).toBeGreaterThanOrEqual(V10_PAGES.length * 3);
  });

  it("holds the signer's words, the Defend words and every mail's text", () => {
    expect(witnessViolations(JSON.stringify(WARRANT_DATA.lines))).toEqual([]);
    expect(witnessViolations(JSON.stringify(SETTING_WORDS))).toEqual([]);
    expect(
      witnessViolations(
        Object.values(DEFEND_WORDS)
          .filter((x) => typeof x === "string")
          .join(" "),
      ),
    ).toEqual([]);
    const mail = readdirSync(new URL("../src/notify/", import.meta.url)).filter(
      (f) => f.endsWith(".ts") && !f.endsWith(".test.ts"),
    );
    expect(mail.length).toBeGreaterThan(5);
    for (const f of mail) {
      for (const text of literals(`../src/notify/${f}`)) expect(witnessViolations(text), `${f}: ${text}`).toEqual([]);
    }
  });
});

// Every page on the rail, not only the pages a solo founder signs on, is held to
// the plain words and carries no remnant, for a keeper and for a viewer.
// Every INV 2 remnant is gone from every page a keeper or a viewer sees, before and after the
// first signature, the finding page's coding-agent brief included; its one named sentence is the gate's only exemption.
describe("no page carries a predecessor remnant", () => {
  const PAGES = [...new Set([...V10_PAGES, ...RAIL.map((r) => r.href), `/f/${HIGH.finding_id}`, "/recover"])];

  it("holds every page for a keeper and a viewer, before and after the first signature", async () => {
    const after = new Ledger();
    after.genesis([newKey(K1), newKey(K1, true)]);
    let pages = 0;
    for (const [name, ledger] of [
      ["before genesis", new Ledger()],
      ["after genesis", after],
    ] as const) {
      for (const who of [ALICE, VIEWER]) {
        const h = await consoleHarness();
        h.clock.now = new Date(ledger.t);
        h.deps.authority = {
          fold: () => Promise.resolve(run(ledger)),
          invoke: () => Promise.reject(new Error("unused")),
          keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
          outcomes: new SignOutcomes(),
        };
        for (const path of PAGES) {
          const res = await h.get(who, path);
          if (res.status !== 200) continue;
          pages += 1;
          expect(remnantViolations(screenText(res.body)), `${name} ${who} ${path}`).toEqual([]);
        }
      }
    }
    expect(pages).toBeGreaterThanOrEqual(PAGES.length * 3);
  });

  it("holds every sentence of the signing page and the onboarding words", () => {
    // The signing page is one script inside a template, so its sentences are its quoted strings; the onboarding words
    // are a words file. A string with no space is an identifier or a field name, not a sentence.
    const quoted = /'((?:[^'\\\n]|\\.)*)'|"((?:[^"\\\n]|\\.)*)"/g;
    for (const file of ["../src/signer/page.ts", "../src/console/words/onboarding.ts"]) {
      const src = readFileSync(new URL(file, import.meta.url), "utf8");
      for (const m of src.matchAll(quoted)) {
        const text = m[1] ?? m[2] ?? "";
        if (!/\s/.test(text)) continue;
        expect(remnantViolations(text), `${file}: ${text}`).toEqual([]);
      }
    }
  });

  it("exempts the coding-agent brief's one sentence by name, and nothing else", () => {
    expect(REMNANT_EXEMPT.coding_agent_brief).toContain("a pull request to your infrastructure repository");
    expect(remnantViolations(`Copy this. ${REMNANT_EXEMPT.coding_agent_brief} Then wait.`)).toEqual([]);
    expect(remnantViolations("It proposes a pull request to Warden.").map((v) => v.word)).toEqual(["pull request"]);
    expect(remnantViolations(`${REMNANT_EXEMPT.coding_agent_brief} Then open a pull request.`)).toHaveLength(1);
  });
});

// the Vulnerabilities page with data in it speaks plain words too, for a keeper and a viewer.
describe("the Vulnerabilities page speaks plain words with data in it", () => {
  it("holds a populated page", async () => {
    for (const who of [ALICE, VIEWER]) {
      const [p] = await cutPages(who, {
        paths: ["/vulnerabilities"],
        shape: (h) => {
          h.deps.vulns = () => Promise.resolve(vulnModel());
        },
      });
      expect(p?.status, who).toBe(200);
      expect(p?.text, who).toContain("Software list read for 182 of 240 running images, functions and machines");
      expect(remnantViolations(p?.text ?? ""), who).toEqual([]);
      expect(plainViolations(p?.text ?? "", { keepers: 1 }), who).toEqual([]);
      expect(claimViolations(p?.text ?? ""), who).toEqual([]);
    }
  });
});

describe("every rail page speaks plain words", () => {
  it("has no Proof row or page, and holds each rail page for a keeper and a viewer, after the first signature", async () => {
    // Proof is out of the product: nothing on the rail or at its old address.
    expect(RAIL.map((r) => r.label)).not.toContain("Proof");
    // Every place in the rail and every tab under it.
    const paths = [
      ...new Set([...RAIL.map((r) => r.href), ...Object.values(TABS).flatMap((t) => t.map(([, href]) => href))]),
    ];
    expect(paths).not.toContain("/proof");
    expect(paths).toContain("/findings");
    for (const who of [ALICE, VIEWER]) {
      for (const p of await cutPages(who, { paths })) {
        // Passkeys is an approver's own tab: a viewer is refused it, in plain words.
        expect(p.status, `${who} ${p.path}`).toBe(who === VIEWER && p.path === "/passkeys" ? 403 : 200);
        expect(remnantViolations(p.text), `${who} ${p.path}`).toEqual([]);
        expect(plainViolations(p.text, { keepers: 1 }), `${who} ${p.path}`).toEqual([]);
        expect(claimViolations(p.text), `${who} ${p.path}`).toEqual([]);
      }
    }
  });
});

// (6. Part A / A3.3): the attack words. attack, breach, compromised and intruder appear on a page only beside an
// active_attack case, a Blinded state, or an ember or tamper finding: inside an element that carries
// `data-attack="<licence>"`, set from that code value. Every page and live fragment is held in every demo state and
// with no live source, so a quiet, suspected or contained case can never be worded as an attack.
describe("the attack words only beside an attack, a Blinded state, or an ember or tamper finding", () => {
  it("catches every form outside a licence and allows it inside one, nested tags balanced", () => {
    for (const bad of [
      "<p>Attack in progress</p>",
      "<p>No attack in progress.</p>",
      "<p>An intruder borrows unused readers.</p>",
      "<p>The key was compromised.</p>",
      "<p>A data breach.</p>",
      "<li>2 attack paths</li>",
      "<p>Created by the attacker.</p>",
      '<div data-attack="watching"><p>attackers</p></div>',
      '<div data-attack="active_attack"><div><p>held</p></div></div><p>attacked after</p>',
      '<div data-attack="active_attack"><p>never closed attack</p>',
    ]) {
      expect(attackViolations(bad).length, bad).toBeGreaterThan(0);
    }
    for (const l of ATTACK_LICENCES) {
      const ok = `<section${attackLicence(l)}><div><div>Attack in progress: the attacker's key</div></div></section><p>Watching.</p>`;
      expect(attackViolations(ok), l).toEqual([]);
    }
    expect(attackLicence("watching" as never)).toBe("");
  });

  it("holds the case sentences and the confidence lines, which are shown beside any case", () => {
    for (const [id, def] of Object.entries(SENTENCES)) {
      if (!id.startsWith("severity.") && !id.startsWith("headline.")) continue;
      expect(attackViolations(def.text), id).toEqual([]);
    }
    for (const line of Object.values(CONFIDENCE_WORDS)) expect(attackViolations(line)).toEqual([]);
  });

  const START = Date.parse("2026-10-19T14:00:00Z");
  // /health and /footprint are sections of /install, which V10_PAGES holds.
  const HELD = [...V10_PAGES, "/posture", "/harden", "/agents", "/cases/parts"] as const;

  async function heldPages(name: ScenarioName | null, seconds: number): Promise<{ path: string; body: string }[]> {
    const h = await consoleHarness();
    if (name !== null) {
      let wall = START;
      const sc = new DemoScenario(name, { wall: () => wall });
      wall = sc.clock.start + seconds * 1000;
      h.deps.live = sc;
    }
    const out: { path: string; body: string }[] = [];
    for (const path of HELD) {
      const res = await h.get(ALICE, path);
      if (res.status === 200) out.push({ path, body: res.body });
    }
    const cases = (out.find((p) => p.path === "/cases")?.body ?? "").matchAll(/href="(\/c\/[A-Za-z0-9_/-]+)"/g);
    for (const id of new Set([...cases].map((m) => m[1] as string))) {
      for (const path of [id, `${id}/parts`]) {
        const res = await h.get(ALICE, path);
        if (res.status === 200) out.push({ path, body: res.body });
      }
    }
    return out;
  }

  it("holds every page and fragment, with no live source and in every demo state over its course", async () => {
    let held = 0;
    for (const name of [null, ...SCENARIO_NAMES]) {
      for (const seconds of name === null ? [0] : [30, 600, 3000]) {
        for (const p of await heldPages(name, seconds)) {
          held += 1;
          expect(attackViolations(p.body), `${name ?? "no live source"} at ${seconds}s ${p.path}`).toEqual([]);
        }
      }
    }
    expect(held).toBeGreaterThanOrEqual(HELD.length * 7);
  }, 120_000);
});
