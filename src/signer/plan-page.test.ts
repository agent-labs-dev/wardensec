import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { canon } from "../authority/kernel/canon.js";
import { seal as kernelSeal } from "../authority/kernel/seal.js";
import type { Json } from "../authority/kernel/strictjson.js";
import { notUndoneWords, planBlocks, testRunPreviewLine } from "../console/plan/words.js";
import { COINED_WORDS } from "../console/words/plain.js";
import { DECISION_WORDS } from "../console/words/sign-path.js";
import { planWords } from "../defend/plan-words.js";
import { planChallenge, planHash } from "../verifier/plan/challenge.js";
import { parsePlan, type ResponsePlan } from "../verifier/plan/records.js";
import {
  actor,
  caseOf,
  inventory,
  keyTarget,
  NO_CONSUMERS,
  PLAIN_USER,
  roleTarget,
  userTarget,
} from "../verifier/testing/case-input.js";
import { build } from "../verifier/testing/response-plan.js";
import { bytesOf, credentialsOfDevices, type SignerTab } from "./__fixtures__/browser.js";
import {
  CONSOLE,
  FACTS,
  HOST,
  INTENT,
  intentIssued,
  keeper,
  linesOf,
  open,
  refused,
  settled,
} from "./__fixtures__/plan-page.js";
import { signerPage } from "./page.js";

// (DEF 3.7's two renderers rule): the signer renders a response plan in its own port of planWords and its own port of
// the plan reader, refuses any plan whose words are not exactly those words, computes plan_hash = SHA-256("WDR1" 0x00 ‖
// canonical(plan)) itself, and returns the plan id and that hash, never the body.

interface Vector {
  name: string;
  record: string;
  text: string;
  expect: { ok: boolean; hash?: string; seal?: string[] };
}
const DIR = join(import.meta.dirname, "..", "verifier", "plan", "__vectors__", "plans");
const VECTORS: Vector[] = readdirSync(DIR)
  .filter((f) => f.endsWith(".json"))
  .sort()
  .map((f) => JSON.parse(readFileSync(join(DIR, f), "utf8")) as Vector);
const VALID = VECTORS.filter((v) => v.record === "plan" && v.expect.ok);
const REFUSED = VECTORS.filter((v) => v.record === "plan" && !v.expect.ok);
const WORDS_DIFFER = VECTORS.filter((v) => v.record === "plan_words_mismatch");

const GATE_INPUT = "sign-gate-input";
// What a person does at the gate: type into the field the signer draws under the six words.
function typeAt(tab: SignerTab, text: string): void {
  const input = tab.document.getElementById(GATE_INPUT);
  if (input === null) throw new Error("the page draws no field for the check words");
  input.value = text;
  input.dispatch("input");
}
// The first two words of a vector's plan seal, typed as the console shows them.
const firstTwo = (v: Vector): string => (v.expect.seal ?? []).slice(0, 2).join(" ");

// Plans the builder makes, beside the recorded vectors: a keeper-ticked linked actor (always held), an origin key and
// what it created, so the renderers are compared over the builder's own output too.
const users = { [String(userTarget("ci").unique_id)]: PLAIN_USER };
const roles = (...names: string[]) =>
  Object.fromEntries(names.map((n) => [String(roleTarget(n).unique_id), NO_CONSUMERS]));
const KEY = actor(
  "key",
  "access_key",
  { kind: "iam.access_key", target: keyTarget("ci", "k1") },
  { role_in_case: "origin" },
);
const CHILD = actor(
  "child",
  "principal",
  { kind: "iam.role", target: roleTarget("evil") },
  { role_in_case: "child", facts: { created_by: "a/key", created_at: "2026-10-20T10:05:00Z" } },
);
const LINKED = actor(
  "near",
  "principal",
  { kind: "iam.role", target: roleTarget("near") },
  { entry: "linked", keeper_added: true },
);
const BUILT: { name: string; plan: ResponsePlan }[] = [
  {
    name: "built: origin key and its child",
    plan: build(caseOf([KEY, CHILD]), { inventory: inventory({ users, roles: roles("evil") }) }),
  },
  {
    name: "built: a keeper-ticked linked actor",
    plan: build(caseOf([KEY, LINKED]), { inventory: inventory({ users, roles: roles("near") }) }),
  },
  { name: "built: a dry run", plan: build(caseOf([KEY]), { inventory: inventory({ users }), drill: true }) },
];
const ALL = [
  ...VALID.map((v) => {
    const r = parsePlan(v.text);
    if (!r.ok) throw new Error(v.name);
    return { name: v.name, plan: r.value };
  }),
  ...BUILT,
];

describe("the signer renders a response plan in planWords(), its own port", () => {
  it.each(ALL.map((c) => [c.name, c.plan] as const))("%s: both renderers give the same lines", async (_n, plan) => {
    const text = canon(plan as unknown as Json);
    const tab = open(text);
    await settled(tab);
    expect(refused(tab), tab.lede.textContent).toBe(false);
    expect(linesOf(tab)).toEqual(planWords(plan).map(testRunPreviewLine));
    expect(planWords(plan)).toEqual([...plan.preview]);
    if (plan.drill) expect(linesOf(tab)).toContain("Test run: nothing will be changed.");
  });

  it("shows every step, both waiting steps, a linked step, the follow clause and the approver tasks of the swarm vector", async () => {
    const v = VALID[0] as Vector;
    const tab = open(v.text);
    await settled(tab);
    const lines = linesOf(tab);
    expect(lines).toContain("Now, when you sign:");
    expect(lines.some((l) => l.startsWith("Held until a second approver signs"))).toBe(true);
    expect(lines.some((l) => l.startsWith("Follow until"))).toBe(true);
    expect(lines).toContain("You do these yourself:");
    for (let n = 1; n <= 5; n++)
      expect(
        lines.some((l) => l.startsWith(`${n}. `)),
        String(n),
      ).toBe(true);
    // What it costs stands first, and the general warning that said the same on every plan is gone.
    expect(tab.root.all("section")[0]?.all("section")[0]?.className).toBe("decision-card");
    expect(tab.root.textContent).not.toContain("independent way back");
    const linked = tab.root.all("p").filter((p) => p.className.split(" ").includes("linked"));
    expect(linked.map((p) => p.textContent)).toContain("(4) Linked by behaviour, not by lineage: confirm.");
    expect(tab.root.textContent).toContain("You add actors linked by behavior, not by lineage");
    // The install's seal is on the page from the start; the plan's own, from the hash the page computed, comes with the
    // six words once the first two are typed.
    const sealWords = () =>
      tab.root
        .all("p")
        .filter((p) => p.className === "seal-words")
        .map((p) => p.textContent);
    expect(sealWords()).toContain(kernelSeal(FACTS.install_sha256)?.words.join(" "));
    expect(sealWords()).not.toContain(v.expect.seal?.join(" "));
    typeAt(tab, firstTwo(v));
    // The plan's own six words are in the bar, once; the fold draws its sigil beside the install's words.
    expect(sealWords()).not.toContain(v.expect.seal?.join(" "));
    expect(
      tab.root
        .all("ol")
        .filter((o) => o.className === "check-words")
        .map((o) => o.all("li").map((li) => li.textContent)),
    ).toEqual([v.expect.seal]);
    expect(tab.root.all("p").map((p) => p.textContent)).toContain("Visual check for this plan");
    expect(sealWords()).toContain(kernelSeal(FACTS.install_sha256)?.words.join(" "));
  });

  it("refuses every plan the verifier's reader refuses", async () => {
    expect(REFUSED.length).toBeGreaterThan(20);
    for (const v of REFUSED) {
      const tab = open(v.text);
      await settled(tab);
      expect(refused(tab), v.name).toBe(true);
      expect(tab.button("Sign with your passkey"), v.name).toBeUndefined();
    }
  });

  it("refuses a plan whose preview, undo preview or approver task words differ from the words it computes", async () => {
    expect(WORDS_DIFFER.length).toBeGreaterThanOrEqual(5);
    for (const v of WORDS_DIFFER) {
      const tab = open(v.text);
      await settled(tab);
      expect(tab.lede.textContent, v.name).toContain("the plan's words differ from the words Warden computes for it");
      expect(linesOf(tab), v.name).toEqual([]);
    }
  });

  it("signs SHA-256 of WDR1, a zero byte and the plan it rendered, and returns the plan id and that hash only", async () => {
    const v = VALID[0] as Vector;
    const plan = JSON.parse(v.text) as { plan_id: string };
    const tab = open(v.text, {}, credentialsOfDevices([keeper]));
    await settled(tab);
    typeAt(tab, firstTwo(v));
    tab.button("Sign with your passkey")?.click();
    await tab.until("the post", () => tab.document.submissions.length > 0);
    const opts = tab.gets[0] as { publicKey: { challenge: unknown; userVerification: string } };
    expect(planHash(v.text)).toBe(v.expect.hash);
    expect(bytesOf(opts.publicKey.challenge).toString("base64url")).toBe(planChallenge(planHash(v.text)));
    expect(opts.publicKey.userVerification).toBe("required");
    const post = tab.document.submissions[0];
    expect(post?.action).toBe(`${CONSOLE}/defend/plans/${plan.plan_id}/sign`);
    expect(post?.fields.intent).toBe(INTENT);
    const record = JSON.parse(post?.fields.record ?? "") as Record<string, unknown>;
    expect(Object.keys(record).sort()).toEqual(["plan_hash", "plan_id", "sigs", "v"]);
    expect(record.plan_hash).toBe(v.expect.hash);
    expect(record.plan_id).toBe(plan.plan_id);
    const sigs = record.sigs as { kind: string; client_data_json: string }[];
    expect(sigs.map((s) => s.kind)).toEqual(["webauthn"]);
    const client = JSON.parse(Buffer.from(sigs[0]?.client_data_json ?? "", "base64url").toString("utf8")) as {
      challenge: string;
    };
    expect(client.challenge).toBe(planChallenge(planHash(v.text)));
    expect(post?.fields.record).not.toContain("Response plan for case");
  });

  it("refuses a return to any console page but this plan's own sign path", async () => {
    const v = VALID[0] as Vector;
    for (const ret of ["/defend/decide", "/defend/plans/01JAAAAAAAAAAAAAAAAAAAAAAA/sign", "/plans/x/decide"]) {
      const tab = open(v.text, { return: ret });
      await settled(tab);
      expect(tab.lede.textContent, ret).toContain("the link names a console page for another kind of record");
    }
  });
});

// planBlocks(), the reading layer beside the exact words: the signer's port (PLAN_WORDS_JS, which the demo's warrant page
// runs too) gives the same blocks as the console's, and both name no actor by its id.
describe("the signer draws the plan as blocks, beside the exact words it signs", () => {
  // The blocks as the page drew them: each step's verb, target and muted lines, the counts, follow and tasks.
  const drawn = async (plan: ResponsePlan) => {
    const tab = open(canon(plan as unknown as Json));
    await settled(tab);
    const sec = tab.root.all("section").find((x) => x.className === "plan-blocks");
    const steps = (sec?.all("li") ?? [])
      .filter((li) => li.parent?.className === "sign-steps")
      .map((li) => {
        const ps = li.all("p");
        return {
          n: Number(li.all("span").find((x) => x.className === "n")?.textContent),
          verb: li.all("b")[0]?.textContent,
          target: ps.find((p) => p.className === "step-target")?.textContent,
          cost: ps.filter((p) => /^(impact|use )/.test(p.className)).map((p) => [p.className, p.textContent]),
          lines: ps.filter((p) => p.className.startsWith("note")).map((p) => p.textContent),
        };
      });
    const counts = tab.root.all("p").find((p) => p.className === "line counts")?.textContent;
    const card = tab.root.all("section").find((x) => x.className === "decision-card");
    const decision = card && {
      found: card.children.filter((x) => x.className === "flash error admin found").map((x) => x.textContent),
      rows: card.all("dt").map((dt, i) => {
        const dd = card.all("dd")[i];
        const stops = dd?.all("li") ?? [];
        const rest = (dd?.all("p") ?? []).filter((x) => x.parent === dd);
        return [dt.textContent, ...stops.map((x) => x.textContent), ...rest.map((x) => x.textContent)];
      }),
    };
    const follow = sec?.all("p").find((p) => p.className === "line follow")?.textContent ?? null;
    const tasks = (sec?.all("li") ?? [])
      .filter((li) => li.parent?.className !== "sign-steps")
      .map((li) => li.textContent);
    return { decision, counts, steps, follow, tasks };
  };
  const expected = (plan: ResponsePlan) => {
    const b = planBlocks(plan);
    const d = b.decision;
    const ends = [d.ends, ...(d.not_self_undone.length === 0 ? [] : [notUndoneWords(d.not_self_undone)])];
    return {
      // A drill changes nothing: no card, and the one line that counts its steps.
      decision: plan.drill
        ? undefined
        : {
            found: d.admin.state === "found" ? [d.admin.text] : [],
            rows: [
              [DECISION_WORDS.when, d.when],
              [
                DECISION_WORDS.stops,
                ...d.stops.map((x) => `${x.target}${x.impact}${x.use.text}`),
                ...(d.more === 0 ? [] : [DECISION_WORDS.more(d.more)]),
              ],
              ...(d.admin.state === "found" ? [] : [[DECISION_WORDS.admin, d.admin.text]]),
              [DECISION_WORDS.ends, ends.filter((x) => x !== "").join(" ")],
            ],
          },
      counts: plan.drill ? b.counts : undefined,
      steps: b.steps.map((s) => ({
        n: s.n,
        verb: s.verb,
        target: s.target,
        cost: [
          ["impact", s.impact],
          [`use ${s.use.tone}`, s.use.text],
        ],
        lines: [
          s.self_undo ? DECISION_WORDS.undoes_after(s.box) : DECISION_WORDS.stays,
          ...s.notes,
          s.does,
          `Undo: ${s.undo}`,
        ],
      })),
      follow: b.follow === null ? null : `${b.follow}${b.follow_from === null ? "" : ` ${b.follow_from}`}`,
      tasks: [...b.tasks],
    };
  };

  it.each(ALL.map((c) => [c.name, c.plan] as const))("%s: the page's blocks are the console's", async (_n, plan) => {
    const got = await drawn(plan);
    expect(got).toEqual(expected(plan));
    expect(JSON.stringify(got)).not.toMatch(/\ba\/[A-Za-z0-9_-]+/);
  });

  // A name that is easy to mistake for another's is a caution with both names in full, one above the other.
  it("draws a look-alike principal as a caution with both full names stacked", async () => {
    const withLook = ALL.filter((c) => c.plan.steps.some((s) => "look_alike_of" in s.facts));
    expect(withLook.length).toBeGreaterThan(0);
    for (const { name, plan } of withLook) {
      const tab = open(canon(plan as unknown as Json));
      await settled(tab);
      const boxes = tab.root.all("div").filter((d) => d.className === "look-alike");
      const steps = [
        ...plan.steps.filter((s) => s.tranche === "now"),
        ...plan.steps.filter((s) => s.tranche === "held"),
      ];
      const pairs = steps.flatMap((s) =>
        "look_alike_of" in s.facts && "arn" in s.target ? [[String(s.target.arn), String(s.facts.look_alike_of)]] : [],
      );
      expect(boxes, name).toHaveLength(pairs.length);
      for (const [i, pair] of pairs.entries()) {
        const text = (cls: string) =>
          (boxes[i]?.all("p") ?? []).filter((p) => p.className === cls).map((p) => p.textContent);
        expect(text("look-name"), name).toEqual(pair.map((arn) => arn.split("/").at(-1)));
        expect(text("look-arn"), name).toEqual(pair);
        expect(boxes[i]?.getAttribute("role")).toBe("note");
      }
    }
  });

  // The words a person reads on the page are the swapped ones: a step title, what it does, its undo, every note.
  it.each(ALL.map((c) => [c.name, c.plan] as const))(
    "%s: no step title or line carries a coined word",
    async (_n, plan) => {
      const got = await drawn(plan);
      const read = [
        got.counts ?? "",
        got.follow ?? "",
        ...got.tasks,
        ...(got.decision?.found ?? []),
        ...(got.decision?.rows.flat() ?? []),
        ...got.steps.flatMap((x) => x.cost.map((c) => String(c[1]))),
        ...got.steps.flatMap((x) => [x.verb ?? "", ...x.lines]),
      ];
      for (const line of read) {
        const prose = line.replace(
          /arn:aws:iam::[0-9]{12}:policy\/wardensec\/Wardensec-Defend-Fence-[a-z2-7]{8}\b/g,
          "",
        );
        expect(
          COINED_WORDS.filter((w) => w.pattern.test(prose)).map((w) => w.design),
          line,
        ).toEqual([]);
        expect(line).not.toMatch(/\b(?:the|this|an?|another|each|any|live) acts?\b/i);
      }
      const fenced = plan.steps.filter((x) => /\.fence$/.test(x.act)).length;
      expect(got.steps.filter((x) => /^Cut off (user|role) sessions$/.test(x.verb ?? "")).length).toBe(fenced);
    },
  );

  // With the console's names for the plan's accounts, the blocks name each account as the plan page does, with one
  // difference: the signer draws the whole 12-digit id beside a name, not the plan page's "1234…9012". The words signed
  // (the exact record) keep the id.
  const accountsOf = (plan: ResponsePlan): string[] => [
    ...new Set(
      plan.steps.map((st) => {
        const t = st.target as { cloud?: string; account?: unknown; cluster_arn?: unknown };
        return t.cloud === "k8s" ? (String(t.cluster_arn).split(":")[4] ?? "") : String(t.account);
      }),
    ),
  ];
  const targetsOf = (tab: SignerTab): string[] =>
    (
      tab.root
        .all("section")
        .find((x) => x.className === "plan-blocks")
        ?.all("p") ?? []
    )
      .filter((p) => p.className === "step-target")
      .map((p) => p.textContent);
  it.each(ALL.map((c) => [c.name, c.plan] as const))(
    "%s: named accounts read as the plan page reads them, with the whole id",
    async (_n, plan) => {
      const aliases = Object.fromEntries(accountsOf(plan).map((id, i) => [id, `acct-${i}`]));
      const tab = open(canon(plan as unknown as Json), { aliases });
      await settled(tab);
      expect(refused(tab)).toBe(false);
      const b = planBlocks(plan, (id) => aliases[id]);
      const widen = (text: string): string =>
        Object.entries(aliases).reduce(
          (t, [id, name]) => t.split(`${name} (${id.slice(0, 4)}…${id.slice(-4)})`).join(`${name} (${id})`),
          text,
        );
      const targets = targetsOf(tab);
      expect(targets).toEqual(b.steps.map((st) => widen(st.target)));
      for (const [id, name] of Object.entries(aliases)) {
        expect(targets.join(" ")).toContain(`${name} (${id})`);
        expect(targets.join(" ")).not.toContain(`${id.slice(0, 4)}…${id.slice(-4)}`);
      }
      expect(linesOf(tab)).toEqual(planWords(plan).map(testRunPreviewLine));
    },
  );

  it("says names are the console's and not signed, once, listing each name with its whole id; no names, no line", async () => {
    const plan = (ALL[0] as { plan: ResponsePlan }).plan;
    const ids = accountsOf(plan);
    const line = (tab: SignerTab) => tab.root.all("p").find((p) => p.className === "line aliases")?.textContent;
    const aliases = Object.fromEntries(ids.map((id, i) => [id, `acct-${i}`]));
    const tab = open(canon(plan as unknown as Json), { aliases });
    await settled(tab);
    expect(line(tab)).toBe(
      `Names from your console, not signed: ${ids.map((id, i) => `acct-${i} (${id})`).join(", ")}. The 12-digit ids are what you sign.`,
    );
    // a name for an account the plan does not touch is not drawn at all
    const stray = open(canon(plan as unknown as Json), { aliases: { "999999999999": "elsewhere" } });
    await settled(stray);
    expect(line(stray)).toBeUndefined();
    expect(stray.root.textContent).not.toContain("elsewhere");
    const bare = open(canon(plan as unknown as Json));
    await settled(bare);
    expect(line(bare)).toBeUndefined();
    expect(targetsOf(bare).join(" ")).toContain(ids[0] ?? "?");
  });

  it("shows a hostile name beside the real id: production labeled 'sandbox' still reads as its own number", async () => {
    const plan = (ALL[0] as { plan: ResponsePlan }).plan;
    const [id] = accountsOf(plan);
    const tab = open(canon(plan as unknown as Json), { aliases: { [String(id)]: "sandbox" } });
    await settled(tab);
    expect(targetsOf(tab).join(" ")).toContain(`sandbox (${id})`);
    expect(tab.root.all("p").find((p) => p.className === "line aliases")?.textContent).toContain(`sandbox (${id})`);
  });

  it("refuses names out of shape: not an account id, not plain text, or too many", async () => {
    const plan = (ALL[0] as { plan: ResponsePlan }).plan;
    for (const aliases of [{ "12345": "prod" }, { "123456789012": "<b>prod</b>" }, { "123456789012": "" }, "prod"]) {
      const tab = open(canon(plan as unknown as Json), { aliases });
      await settled(tab);
      expect(refused(tab), JSON.stringify(aliases)).toBe(true);
    }
    const many = Object.fromEntries(Array.from({ length: 11 }, (_, i) => [String(100000000000 + i), `a${i}`]));
    const tab = open(canon(plan as unknown as Json), { aliases: many });
    await settled(tab);
    expect(refused(tab)).toBe(true);
  });

  it("puts one heading's worth of blocks on the page, the exact record behind one disclosure, and the six words in the bar once the first two are typed", async () => {
    const v = VALID[0] as Vector;
    const tab = open(v.text);
    await settled(tab);
    const blocks = tab.root.all("section").find((x) => x.className === "plan-blocks");
    expect(blocks?.getAttribute("data-tour")).toBe("plan");
    expect(blocks?.all("li").filter((li) => li.parent?.className === "sign-steps")).toHaveLength(
      (JSON.parse(v.text) as { steps: unknown[] }).steps.length,
    );
    expect(blocks?.textContent).not.toMatch(/\ba\/[A-Za-z0-9_-]+/);
    // The words signed, line for line, sit inside "Show the exact record".
    const exact = tab.root.all("details").find((d) => d.className === "exact-record");
    expect(exact?.all("summary")[0]?.textContent).toBe("Show the exact record");
    expect(exact?.all("p").filter((p) => p.className.split(" ").includes("plan-line"))).toHaveLength(
      planWords(parsePlan(v.text).ok ? (parsePlan(v.text) as { value: ResponsePlan }).value : (undefined as never))
        .length,
    );
    // The sticky bar: the one button, which says any passkey (L5), and the typed gate before it. The six check words
    // come into the bar as chips once the first two are typed.
    const bar = tab.root.all("div").find((d) => d.className === "sign-bar");
    expect(bar?.getAttribute("data-tour")).toBe("words");
    expect(bar?.all("li")).toHaveLength(0);
    typeAt(tab, firstTwo(v));
    expect(bar?.all("li").map((li) => li.textContent)).toEqual(v.expect.seal);
    expect(bar?.all("button").map((b) => b.textContent)).toEqual(["Sign with your passkey"]);
  });
});

// The trust seam: the link from the console can be swapped for another genuine plan, and this page cannot ask anyone. The
// plan's id and six words sit where the person looks, and the button waits for the first two typed (case and spacing
// aside), compared with this page's own plan's.
describe("the check-word gate: the sign button waits for the first two words typed", () => {
  const v = VALID[0] as Vector;
  const words = v.expect.seal ?? [];
  const opened = async (get?: (x: unknown) => Promise<unknown>): Promise<SignerTab> => {
    const tab = open(v.text, {}, get);
    await settled(tab);
    expect(refused(tab), tab.lede.textContent).toBe(false);
    return tab;
  };
  const sign = (tab: SignerTab) => tab.button("Sign with your passkey") as NonNullable<ReturnType<SignerTab["button"]>>;
  const error = (tab: SignerTab) => tab.document.getElementById("sign-gate-error");

  it("asks for the first two words in one sentence and shows neither the plan id nor any word before they match", async () => {
    const tab = await opened();
    const bar = tab.root.all("div").find((d) => d.className === "sign-bar");
    expect(bar?.all("p").find((p) => p.className === "plan-id")).toBeUndefined();
    expect(bar?.all("li")).toHaveLength(0);
    expect(bar?.all("label").map((l) => l.textContent)).toEqual(["Type the first two words shown on your console."]);
    expect(sign(tab).disabled).toBe(true);
    expect(error(tab)?.hidden).toBe(true);
  });

  it("puts none of the plan's words anywhere in the page's text before the first two match: nothing to copy from this screen", async () => {
    // a person who never looked at the console must have nothing on this page to type from
    const tab = await opened();
    const all = (): string => tab.document.body.textContent;
    for (const w of words) expect(all(), w).not.toContain(w);
    expect(all()).not.toContain(words.join(" "));
    // the plan id the bar will show is not drawn (the exact record's own hash row is the signed record, not the bar)
    expect(tab.root.all("p").filter((p) => p.className === "plan-id")).toHaveLength(0);
    expect(
      tab.root
        .all("p")
        .filter((p) => p.className === "seal-words")
        .map((p) => p.textContent),
    ).not.toContain(words.join(" "));
    // wrong, partial and one-word entries bring nothing out either
    for (const typed of [
      "",
      words[0] ?? "",
      `${words[0]} ${(words[1] ?? "").slice(0, 2)}`,
      `${words[1]} ${words[0]}`,
      "zzz",
    ]) {
      typeAt(tab, typed);
      expect(all(), typed).not.toContain(words.join(" "));
      expect(
        tab.root.all("li").filter((li) => words.includes(li.textContent)),
        typed,
      ).toHaveLength(0);
      expect(
        tab.root.all("p").filter((p) => p.className === "plan-id"),
        typed,
      ).toHaveLength(0);
    }
  });

  it("shows the plan id and all six words once the first two typed match, and takes them away when they stop matching", async () => {
    const tab = await opened();
    const bar = tab.root.all("div").find((d) => d.className === "sign-bar");
    typeAt(tab, firstTwo(v));
    // the id is `p-` and the first 12 hex of the hash this page computed, as the console draws it: planLabel(hash)
    expect(bar?.all("p").find((p) => p.className === "plan-id")?.textContent).toBe(
      `Planp-${v.expect.hash?.slice(0, 12)}`,
    );
    expect(bar?.all("li").map((li) => li.textContent)).toEqual(words);
    expect(sign(tab).disabled).toBe(false);
    typeAt(tab, `${firstTwo(v)}x`);
    expect(bar?.all("li")).toHaveLength(0);
    expect(bar?.all("p").find((p) => p.className === "plan-id")).toBeUndefined();
    expect(tab.document.body.textContent).not.toContain(words.join(" "));
    expect(sign(tab).disabled).toBe(true);
  });

  it("is a labeled field the keyboard and a screen reader reach before the button, with its error announced", async () => {
    const tab = await opened();
    const bar = tab.root.all("div").find((d) => d.className === "sign-bar");
    const input = tab.document.getElementById(GATE_INPUT);
    expect(bar?.all("label")[0]?.getAttribute("for")).toBe(GATE_INPUT);
    expect(input?.tagName).toBe("input");
    expect(input?.type).toBe("text");
    expect(input?.getAttribute("autocomplete")).toBe("off");
    expect(input?.getAttribute("aria-describedby")).toBe("sign-gate-error");
    expect(error(tab)?.getAttribute("role")).toBe("alert");
    // document order: the words, then the field, then the button the field turns on
    const order = (bar?.children ?? []).map((c) => c.className.split(" ")[0]);
    expect(order).toEqual(["sign-bar-words", "sign-gate", "primary"]);
  });

  it("keeps the button off for nothing, one word, a partial word and the wrong words, and says so only when it is certain", async () => {
    const tab = await opened();
    const input = tab.document.getElementById(GATE_INPUT);
    for (const [typed, wrong] of [
      ["", false],
      [words[0] ?? "", false],
      [`${words[0]} ${(words[1] ?? "").slice(0, 2)}`, false],
      [`${words[0]} `, false],
      [`${words[0]} ${words[1]}x`, true],
      [`${words[1]} ${words[0]}`, true],
      [`${words[2]} ${words[3]}`, true],
      ["zzz", true],
    ] as const) {
      typeAt(tab, typed);
      expect(sign(tab).disabled, typed).toBe(true);
      expect(error(tab)?.hidden, typed).toBe(!wrong);
      expect(input?.getAttribute("aria-invalid"), typed).toBe(wrong ? "true" : "false");
    }
    expect(error(tab)?.textContent).toBe("These are not this plan's words. Go back to your console.");
    // a click on the disabled button does nothing, and the passkey is never asked
    sign(tab).click();
    expect(tab.gets).toHaveLength(0);
  });

  it("turns on for the two words in any case and spacing, and off again when they stop matching", async () => {
    const tab = await opened();
    for (const typed of [
      `${words[0]} ${words[1]}`,
      `  ${(words[0] ?? "").toUpperCase()}   ${(words[1] ?? "").toUpperCase()} \t`,
      `${words[0]}\u00a0${words[1]}`,
    ]) {
      typeAt(tab, typed);
      expect(sign(tab).disabled, JSON.stringify(typed)).toBe(false);
      expect(error(tab)?.hidden).toBe(true);
    }
    typeAt(tab, `${words[0]} ${words[1]} ${words[2]}`);
    expect(sign(tab).disabled).toBe(true);
    expect(error(tab)?.hidden).toBe(false);
  });

  it("compares with this page's own plan's words, not with anything the link says", async () => {
    // another genuine plan: its first two words differ from the first plan's, so the first plan's words do not open it
    const other = VALID.find((x) => firstTwo(x) !== firstTwo(v)) as Vector;
    const tab = open(other.text);
    await settled(tab);
    typeAt(tab, firstTwo(v));
    expect(sign(tab).disabled).toBe(true);
    expect(error(tab)?.hidden).toBe(false);
    typeAt(tab, firstTwo(other));
    expect(sign(tab).disabled).toBe(false);
  });

  it("signs from the keyboard: Enter in the field presses the button once the words match, and only then", async () => {
    const tab = await opened(credentialsOfDevices([keeper]));
    const input = tab.document.getElementById(GATE_INPUT);
    typeAt(tab, "wrong words");
    input?.dispatch("keydown", "Enter");
    expect(tab.gets).toHaveLength(0);
    typeAt(tab, firstTwo(v));
    input?.dispatch("keydown", "Enter");
    await tab.until("the post", () => tab.document.submissions.length > 0);
    expect(tab.gets).toHaveLength(1);
  });

  it("asks for one signature at a time: a key let go in the field does not turn Sign back on", async () => {
    let refuse = (_e: Error): void => undefined;
    const tab = await opened(() => new Promise((_resolve, reject) => (refuse = reject)));
    const input = tab.document.getElementById(GATE_INPUT);
    typeAt(tab, firstTwo(v));
    input?.dispatch("keydown", "Enter");
    input?.dispatch("keyup", "Enter");
    expect(sign(tab).disabled).toBe(true);
    await tab.until("the prompt", () => tab.gets.length > 0);
    // Past the button's own state too: a click that still reaches the page asks for nothing.
    sign(tab).click();
    sign(tab).dispatch("click");
    input?.dispatch("keydown", "Enter");
    await new Promise((resolve) => setTimeout(resolve, 20));
    expect(tab.gets).toHaveLength(1);
    refuse(Object.assign(new Error("canceled"), { name: "NotAllowedError" }));
    await tab.until("the canceled prompt", () =>
      tab.root
        .all("p")
        .some((p) => p !== tab.lede && p.textContent.startsWith("Nothing was signed. The passkey prompt")),
    );
    expect(refused(tab)).toBe(false);
    expect(sign(tab).disabled).toBe(false);
  });

  it("refuses a plan dated ahead of what the verifier takes, and opens one at that limit", async () => {
    const created = Date.parse((JSON.parse(v.text) as { created: string }).created);
    const at = async (now: number) => {
      const tab = open(v.text, {}, undefined, { now });
      await settled(tab);
      return tab;
    };
    expect(refused(await at(created - 5 * 60_000))).toBe(false);
    const ahead = await at(created - 5 * 60_000 - 1000);
    expect(ahead.lede.textContent).toContain("the record is dated in the future. Nothing was signed.");
    expect(ahead.button("Sign with your passkey")).toBeUndefined();
  });

  it("asks for no passkey once the plan's own deadline has passed, whatever the console's token says", async () => {
    const now = Date.parse((JSON.parse(v.text) as { expires_at: string }).expires_at);
    const tab = open(v.text, { intent: intentIssued(now) }, credentialsOfDevices([keeper]), { now });
    await settled(tab);
    typeAt(tab, firstTwo(v));
    expect(sign(tab).disabled).toBe(true);
    sign(tab).dispatch("click");
    expect(tab.lede.textContent).toContain("The time to sign this ended. Nothing was signed.");
    expect(tab.gets).toHaveLength(0);
    expect(tab.document.submissions).toEqual([]);
  });

  it("turns off the typed gate and its button when the plan ends while the page is open", async () => {
    const end = Date.parse((JSON.parse(v.text) as { expires_at: string }).expires_at);
    const tab = open(v.text, { intent: intentIssued(end) }, credentialsOfDevices([keeper]), { now: end - 1 });
    await settled(tab);
    typeAt(tab, firstTwo(v));
    expect(sign(tab).disabled).toBe(false);
    tab.pass(1);
    expect(sign(tab).disabled).toBe(true);
    expect(tab.root.all("input").every((i) => i.disabled)).toBe(true);
    expect(tab.lede.textContent).toContain("The time to sign this ended. Nothing was signed.");
  });

  it("makes no request of its own: the page script reaches nothing but the one form post", () => {
    const html = signerPage({
      page: "warrant",
      nonce: "bm9uY2U=",
      consoleOrigin: CONSOLE,
      instanceId: "prod",
      signingHostname: HOST,
    });
    expect(html).not.toMatch(/\bfetch\(|XMLHttpRequest|sendBeacon|WebSocket|EventSource|\.src\s*=/);
  });
});

// Defence in depth beside the passkey's own relying party: the plan is for the instance this signer serves, and the
// install check words are the signer's own when its deployment carries the install's hash.
describe("the signer's own deploy config decides the instance and the install check words", () => {
  const v = VALID[0] as Vector;
  const INSTALL = "c".repeat(64);
  // the install's seal is the first seals section on the page; the plan's own sits in the exact record
  const installWords = (tab: SignerTab): string[] =>
    (
      tab.root
        .all("section")
        .find((x) => x.className === "seals")
        ?.all("p") ?? []
    )
      .filter((p) => p.className === "seal-words")
      .map((p) => p.textContent);

  it("refuses a plan for another instance than the one it serves, and says so", async () => {
    const tab = open(v.text, {}, undefined, { instanceId: "another" });
    await settled(tab);
    expect(refused(tab)).toBe(true);
    expect(tab.lede.textContent).toBe("This plan belongs to a different Warden installation.");
    expect(tab.root.textContent).toContain("the plan belongs to another instance than the one this signer serves");
    expect(tab.root.all("a").map((a) => [a.textContent, a.getAttribute("href")])).toEqual([
      ["Back to the console", "https://wardensec.example.com/"],
    ]);
    expect(tab.button("Sign with your passkey")).toBeUndefined();
    expect(tab.document.getElementById("sign-gate-input")).toBeNull();
  });

  it("serves its own instance's plan", async () => {
    const tab = open(v.text);
    await settled(tab);
    expect(refused(tab), tab.lede.textContent).toBe(false);
  });

  it("draws the install check words from its own config, not from the link", async () => {
    const tab = open(v.text, { facts: { ...FACTS, install_sha256: INSTALL } }, undefined, { installSha256: INSTALL });
    await settled(tab);
    expect(refused(tab), tab.lede.textContent).toBe(false);
    expect(installWords(tab)).toEqual([kernelSeal(INSTALL)?.words.join(" ")]);
  });

  it("refuses a link whose install check words are another install's, whatever it says they are", async () => {
    const tab = open(v.text, {}, undefined, { installSha256: INSTALL });
    await settled(tab);
    expect(refused(tab)).toBe(true);
    expect(tab.lede.textContent).toBe("This plan belongs to a different Warden installation.");
    expect(tab.root.textContent).toContain("the link names another install than the one this signer was set up for");
    expect(tab.button("Sign with your passkey")).toBeUndefined();
    expect(installWords(tab)).toEqual([]);
  });

  it("falls back to the link's install words only when its deployment carries none", async () => {
    const tab = open(v.text);
    await settled(tab);
    expect(installWords(tab)).toEqual([kernelSeal(FACTS.install_sha256)?.words.join(" ")]);
  });
});
