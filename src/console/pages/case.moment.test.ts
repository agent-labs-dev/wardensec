import { describe, expect, it } from "vitest";
import { DemoScenario } from "../__fixtures__/scenarios.js";
import { CONSOLE_CSS } from "../css.js";
import { CASE_CSS } from "../css-case.js";
import { type Case, type LiveSnapshot, sentenceText } from "../model/cases.js";
import { caseParts } from "./case.js";

// The case page at the moments that matter: while the signed plan runs, the moment it is contained, and the evidence
// under it (the reach, the proof, the tables on a phone).

const SIGN_AT = 60;

async function snapAt(seconds: number, signAt: number | null): Promise<{ s: LiveSnapshot; c: Case }> {
  let wall = Date.parse("2026-10-19T14:00:00Z");
  const sc = new DemoScenario("attack", { wall: () => wall });
  const at = (x: number) => {
    wall = sc.clock.start + x * 1000;
  };
  at(signAt ?? seconds);
  if (signAt !== null) {
    const snap = await sc.snapshot();
    const plan = snap.plans[0];
    if (plan === undefined) throw new Error("no plan");
    const r = await sc.executePlan(plan.plan_id, {
      plan_id: plan.plan_id,
      plan_sha256: plan.plan_sha256,
      signed_at: snap.at,
      keeper: "Alice",
      assertion: {
        credential_id: "Y3JlZGVudGlhbC1hbGljZQ",
        authenticator_data: "A".repeat(64),
        client_data_json: "A".repeat(64),
        signature: "A".repeat(64),
      },
    });
    expect(r.ok).toBe(true);
    at(seconds);
  }
  const s = structuredClone(await sc.snapshot());
  const c = s.cases[0];
  if (c === undefined) throw new Error("no case");
  return { s, c };
}

const plain = (html: string) =>
  html
    .replace(/<[^>]*>/g, " ")
    .replace(/&#39;/g, "'")
    .replace(/&amp;/g, "&")
    .replace(/\s+/g, " ");

const between = (html: string, from: string, to: string): string => {
  const i = html.indexOf(from);
  const j = html.indexOf(to, i + from.length);
  return i < 0 || j < 0 ? "" : html.slice(i, j);
};

const barOf = (html: string) => between(html, 'data-part="bar"', 'data-part="clock"');

describe("the banner while the signed plan runs", () => {
  it("counts the steps CloudTrail has confirmed, out of the plan's steps", async () => {
    const { s, c } = await snapAt(SIGN_AT + 3, SIGN_AT);
    expect(c.status).not.toBe("contained");
    const plan = s.plans.find((p) => p.plan_id === c.response.contain_plan_id);
    const steps = plan?.execution.steps ?? [];
    const confirmed = steps.filter((x) => x.status === "done" && x.evidence.length > 0).length;
    expect(steps.length).toBeGreaterThan(0);
    const bar = plain(barOf(caseParts(s, c)));
    expect(bar).toContain(`${confirmed} of ${steps.length} confirmed by CloudTrail`);
  });

  it("draws no counter before anyone signs", async () => {
    const { s, c } = await snapAt(SIGN_AT, null);
    expect(plain(barOf(caseParts(s, c)))).not.toContain("confirmed by CloudTrail");
  });
});

describe("the contained moment", () => {
  it("says how long after the signature, what the attacker got since, and what is left, with no Critical", async () => {
    const { s, c } = await snapAt(SIGN_AT + 40, SIGN_AT);
    expect(c.status).toBe("contained");
    const html = caseParts(s, c);
    const bar = barOf(html);
    expect(bar).toContain("case-contained");
    const words = plain(bar);
    expect(words).toMatch(/Contained \d+ s after your signature\./);
    expect(words).toContain("0 of the attacker's calls have succeeded since.");
    // What is left is the case's Needs-you list, the number Now and the nav badge show, never fewer than still exposed.
    const n = s.needs_you.filter((x) => x.case_id === c.case_id).length;
    expect(n).toBeGreaterThanOrEqual(c.still_exposed.length);
    expect(words).toContain(`Contained, ${n} ${n === 1 ? "thing" : "things"} left for you`);
    expect(plain(html)).not.toContain("Critical");
    expect(html).not.toContain("sev-critical");
  });

  it("draws the case clock under the banner as four steps: first call, case, signed, contained", async () => {
    const { s, c } = await snapAt(SIGN_AT + 40, SIGN_AT);
    const html = caseParts(s, c);
    expect(html.indexOf('data-part="clock"')).toBeGreaterThan(html.indexOf('data-part="bar"'));
    const clock = between(html, 'data-part="clock"', 'data-part="contain"');
    const stops = [...clock.matchAll(/<li class="clock-step[^"]*"[^>]*>([\s\S]*?)<\/li>/g)].map((m) =>
      plain(m[1] ?? "").trim(),
    );
    expect(stops).toHaveLength(4);
    expect(stops[0]).toMatch(/^First call/);
    expect(stops[1]).toMatch(/^Case opened/);
    expect(stops[2]).toMatch(/^You signed/);
    expect(stops[3]).toMatch(/^Contained/);
    for (const st of stops) expect(st).toMatch(/\d\d:\d\d:\d\d/);
  });

  it("never says Still growing on a contained case", async () => {
    const { s, c } = await snapAt(SIGN_AT + 40, SIGN_AT);
    const grown: Case = { ...c, swarm: c.swarm === null ? null : { ...c.swarm, still_growing: true } };
    expect(plain(caseParts(s, grown))).not.toMatch(/Still growing/i);
  });

  it("keeps the severity on a case under attack", async () => {
    const { s, c } = await snapAt(SIGN_AT, null);
    expect(c.status).toBe("active_attack");
    expect(barOf(caseParts(s, c))).toContain("sev-critical");
  });
});

describe("the case counts and background", () => {
  it("names the attacker's things and the plan's steps, with what the extra step is", async () => {
    const { s, c } = await snapAt(SIGN_AT, null);
    const html = plain(between(caseParts(s, c), 'data-part="details"', 'data-part="actors"'));
    expect(html).toContain("7 to contain · 8 steps");
    expect(html).toContain("1 step is extra: attach Warden's deny policy to the leaked user.");
  });

  it("counts things to contain, not attacker things, on a case that is not an active attack", async () => {
    const { s, c } = await snapAt(SIGN_AT, null);
    const quiet: Case = { ...c, status: "suspected" };
    const html = plain(between(caseParts(s, quiet), 'data-part="details"', 'data-part="actors"'));
    expect(html).toContain("7 to contain · 8 steps");
    expect(html).toContain("1 step is extra: attach Warden's deny policy to the leaked user.");
    expect(html).not.toContain("attacker");
  });

  it("says when a thing is newer than the plan, and when the follow clause caught it", async () => {
    const early = await snapAt(SIGN_AT + 7, SIGN_AT);
    const line = (x: { s: LiveSnapshot; c: Case }) =>
      plain(between(caseParts(x.s, x.c), 'data-part="details"', 'data-part="actors"'));
    expect(line(early)).toContain("8 to contain · 8 steps");
    expect(line(early)).toContain(
      "1 step is extra: attach Warden's deny policy to the leaked user. 1 appeared after the plan was drafted.",
    );
    const done = await snapAt(SIGN_AT + 40, SIGN_AT);
    expect(line(done)).toContain("8 to contain · 8 steps");
    expect(line(done)).toContain(
      "1 step is extra: attach Warden's deny policy to the leaked user. 1 more caught by the follow clause after you signed.",
    );
    expect(line(done)).not.toContain("appeared after the plan");
  });
});

describe("the reach, honest about reads", () => {
  it("says reads are not visible when S3 data events are off, and never 'no read seen' beside 'could not tell'", async () => {
    const { s, c } = await snapAt(SIGN_AT, null);
    const off: Case = { ...c, object_reads_checked: false };
    const offWords = plain(caseParts(s, off));
    const canRead = off.blast_radius.jewels.some((j) => j.certainty === "allowed" && j.class === "data");
    expect(canRead).toBe(true);
    expect(offWords).toContain("Can read; Warden did not check object reads");
    expect(offWords).not.toContain("no read seen");
    const on: Case = { ...c, object_reads_checked: true };
    const onWords = plain(caseParts(s, on));
    expect(onWords).toContain("Can read; no read seen yet");
    expect(onWords).not.toMatch(/could not tell/i);
  });
});

describe("the proof", () => {
  it("leads with the facts and the second opinion in plain words, and keeps model ids and turns in Technical details", async () => {
    const { s, c } = await snapAt(SIGN_AT, null);
    const worked = between(caseParts(s, c), 'id="worked"', "</section>");
    const first = /<p class="worked-lead">([\s\S]*?)<\/p>/.exec(worked)?.[1] ?? "";
    const lead = plain(first);
    const facts = c.confidence.basis.statements_confirmed;
    expect(lead).toContain(`${facts} facts, each tied to an AWS record.`);
    expect(lead).toContain(
      "A second model from a different maker tried to disprove the explanation and found nothing.",
    );
    expect(lead).toContain(`${c.agent.dropped.unproven} unproven claims were dropped.`);
    for (const m of c.agent.models) expect(lead).not.toContain(m.replace(/^[a-z_]+:\s*/, ""));
    expect(lead).not.toMatch(/turns/i);
    expect(caseParts(s, c)).toContain('<details class="fold" id="case-reasoning">');
    const tech = worked.slice(worked.indexOf('id="more-worked"'));
    expect(tech).toContain("Technical details");
    expect(tech).toContain("Agent turns");
    expect(tech).toContain("anthropic.claude-opus");
    expect(worked.indexOf("anthropic.claude-opus")).toBeGreaterThan(worked.indexOf('id="more-worked"'));
  });
});

describe("the tables on a phone", () => {
  it("labels every cell on the server, so the tables stack as cards on a phone without the client", async () => {
    const { s, c } = await snapAt(SIGN_AT, null);
    const html = caseParts(s, c);
    const tables = [...html.matchAll(/<table class="(actors|evidence)[^"]*">([\s\S]*?)<\/table>/g)];
    expect(tables.length).toBeGreaterThan(1);
    for (const t of tables) {
      const cells = [...(t[2] ?? "").matchAll(/<td\b([^>]*)>/g)];
      expect(cells.length).toBeGreaterThan(0);
      for (const cell of cells) expect(cell[1]).toMatch(/data-label="[^"]+"/);
    }
    expect(CASE_CSS).toMatch(
      /@media \(max-width:599px\)\{[^@]*main table\.actors tr,main table\.evidence tr\{[^}]*border:/,
    );
    expect(CONSOLE_CSS).toMatch(/main table:not\(\.keep-grid\) td\[data-label\]::before\{content:attr\(data-label\)/);
  });
});

describe("what is still exposed", () => {
  /** Whether the contain plan's step that turns an access key off is done at this moment. */
  const keyOff = (s: LiveSnapshot, c: Case): boolean => {
    const plan = s.plans.find((p) => p.plan_id === c.response.contain_plan_id);
    if (plan === undefined) return false;
    return plan.plan.steps.some(
      (st) =>
        st.act === "aws.iam.access_key.deactivate" &&
        plan.execution.steps.some((x) => x.n === st.n && x.status === "done"),
    );
  };

  it("never says a key was turned off while the step that turns it off has not run", async () => {
    for (const [at, signAt] of [
      [SIGN_AT, null],
      [SIGN_AT + 1, SIGN_AT],
      [SIGN_AT + 40, SIGN_AT],
    ] as const) {
      const { s, c } = await snapAt(at, signAt);
      const lines = c.still_exposed.map((x) => sentenceText(x.what));
      const key = lines.find((l) => l.includes("Access key ending"));
      expect(key, `t=${at}`).toBeDefined();
      if (keyOff(s, c)) expect(key, `t=${at}`).toContain("until it was turned off");
      else {
        expect(key, `t=${at}`).toContain("still works");
        for (const l of lines) expect(l, `t=${at}`).not.toMatch(/\b(was|were) (turned off|contained|stopped)\b/);
      }
    }
    // Both tenses are reached: unsigned reads present, contained reads past.
    const before = await snapAt(SIGN_AT, null);
    expect(keyOff(before.s, before.c)).toBe(false);
    const after = await snapAt(SIGN_AT + 40, SIGN_AT);
    expect(keyOff(after.s, after.c)).toBe(true);
  });
});
