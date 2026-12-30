import { describe, expect, it } from "vitest";
import { fold } from "../../../authority/kernel/fold.js";
import { AGENT_MODEL_ALLOW } from "../../../authority/kernel/policykeys/intel.js";
import { POLICY_DEFAULTS } from "../../../authority/kernel/policykeys.js";
import type { Json } from "../../../authority/kernel/strictjson.js";
import { type CheckAnswer, REASON_WORDS } from "../../../checks/catalogue.js";
import { NO_MODEL_GRANTED_WORDS } from "../../../model/agents-result.js";
import { escHtml } from "../../../render/html-escape.js";
import { keeperId, Ledger, newKey } from "../../../testing/authority-ledger.js";
import { everySection } from "../../__fixtures__/settings-pages.js";
import { ALICE, consoleHarness, VIEWER } from "../../__fixtures__/signing.js";
import { SignOutcomes } from "../../authority/decide.js";
import { parseCheckAnswer } from "../../checks.js";
import type { AgentLine } from "../../model/cases.js";
import { AGENTS_STATUS_WORDS } from "../../model/live-state.js";
import { AGENTS_WORDS } from "../../words/settings.js";
import { agentSettingsHtml } from "../agents.js";
import {
  AGENTS_CHECK_ACTION,
  AGENTS_CHECK_FORM,
  type AgentsLive,
  agentsSection,
  centsWords,
  roleCall,
  roleModel,
} from "./agents.js";

// (4.6 and 5.2 item 2): Settings › Agents and the Agents page's read-only settings.

const K1 = keeperId(1);
const policy = (over: Record<string, Json> = {}): Readonly<Record<string, Json>> => ({ ...POLICY_DEFAULTS, ...over });

const answer = (over: Partial<CheckAnswer> = {}): CheckAnswer => ({
  check: "bedrock_access",
  status: "needed",
  source: "aws",
  at: "2026-10-22T08:00:00.000Z",
  items: [
    { subject: "lead", status: "done", reason: "model_ok", detail: "anthropic.claude-opus-4-5-20251101-v1:0" },
    {
      subject: "triage",
      status: "needed",
      reason: "model_no_access",
      detail: "anthropic.claude-haiku-4-5-20251001-v1:0",
    },
    { subject: "hunt", status: "unknown", reason: "model_throttled" },
  ],
  probes: { used: 2, limit_reached: false },
  ...over,
});

const base = { checkIntent: "tok", check: null, checkable: true, region: null } as const;

// The latest run's agents line, as the live record carries it.
const line = (state: AgentLine["state"], why: string, over: Partial<AgentLine> = {}): AgentsLive => ({
  kind: "line",
  line: { state, why, models: [], today_usd: 0, ceiling_day_usd: 5, ...over },
});
const ON = line("on", "The agents ran after this run was recorded.");
const NONE_GRANTED = line("rules_only", "Agents off: no model granted.", { off: "no_model_granted" });

describe("Settings › Agents", () => {
  it("says on, or off with the rules-only line", () => {
    const on = agentsSection({ ...base, policy: policy(), live: ON });
    expect(on).toContain(AGENTS_STATUS_WORDS.on.head);
    expect(on).not.toContain(escHtml(AGENTS_STATUS_WORDS.off.line));
    const off = agentsSection({ ...base, policy: policy({ "llm.enabled": false }) });
    expect(off).toContain(AGENTS_STATUS_WORDS.off.head);
    expect(off).toContain(escHtml(AGENTS_STATUS_WORDS.off.line));
  });

  // On is the policy allowing the agents AND the hub granting them a model, as the latest run's agents step found; the
  // same words Now, Agents and the run page use when it grants none, then how a model is granted.
  it("says off with the reason and how to grant a model when the hub grants none, and never on while that is unknown", () => {
    const none = agentsSection({ ...base, policy: policy(), live: NONE_GRANTED });
    expect(none).not.toContain(AGENTS_STATUS_WORDS.on.head);
    expect(none).toContain(NO_MODEL_GRANTED_WORDS.head);
    expect(none).toContain(escHtml(NO_MODEL_GRANTED_WORDS.why));
    expect(none).toContain(escHtml(NO_MODEL_GRANTED_WORDS.how));
    const unknown = agentsSection({ ...base, policy: policy(), live: { kind: "none" } });
    expect(unknown).not.toContain(AGENTS_STATUS_WORDS.on.head);
    expect(unknown).toContain(AGENTS_STATUS_WORDS.not_run_yet.head);
    // The newest scan's own agents record answers when no record of cases was published.
    expect(
      agentsSection({ ...base, policy: policy(), live: { kind: "none", codes: ["AGENT_NO_MODEL_GRANTED"] } }),
    ).toContain(NO_MODEL_GRANTED_WORDS.head);
    // Off by policy stays off, whatever the hub grants.
    expect(agentsSection({ ...base, policy: policy({ "llm.enabled": false }), live: NONE_GRANTED })).toContain(
      AGENTS_STATUS_WORDS.off.head,
    );
  });

  // Every state a run reports other than on is said with the run's own sentence, never "Agents are on" with the on
  // line; a record the console could not read is said as unread, not as one no run has written.
  it("says each state the latest run reported, in the run's own sentence, and an unread record as unread", () => {
    const cases: [AgentsLive, string, string][] = [
      [
        line(
          "tripped",
          "The agents are stopped: a run's agents acted on planted content, or the trip could not be read.",
        ),
        AGENTS_STATUS_WORDS.tripped.head,
        "The agents are stopped: a run",
      ],
      [
        line("budget_reached", "Today's agent ceiling is reached; code still decides every case."),
        AGENTS_STATUS_WORDS.budget_reached.head,
        "ceiling is reached",
      ],
      [
        line(
          "refuter_unavailable",
          "The second model could not check the agents this run; unchecked words are not shown.",
        ),
        AGENTS_STATUS_WORDS.refuter_unavailable.head,
        "The second model could not check",
      ],
      [
        line("rules_only", "No model is signed for the agents on this install, so code alone decides every case."),
        AGENTS_STATUS_WORDS.rules_only.head,
        "No model is signed for the agents",
      ],
      [
        line(
          "rules_only",
          "The hub's grant of the agents' models is not settled yet; code decides every case meanwhile.",
        ),
        AGENTS_STATUS_WORDS.rules_only.head,
        "is not settled yet",
      ],
      [{ kind: "unread" }, AGENTS_STATUS_WORDS.unknown.head, "could not read the latest scan"],
    ];
    for (const [live, head, said] of cases) {
      const html = agentsSection({ ...base, policy: policy(), live });
      expect(html).toContain(`<h3>${escHtml(head)}</h3>`);
      expect(html).toContain(escHtml(said));
      expect(html).not.toContain(escHtml(AGENTS_STATUS_WORDS.on.line));
      expect(html).not.toContain("No run has said yet");
    }
    expect(agentsSection({ ...base, policy: policy(), live: ON })).toContain(
      `<h3>${escHtml(AGENTS_STATUS_WORDS.on.head)}</h3>`,
    );
  });

  // An unsigned role calls its preferred model's route for the hub's region, as the gate grants and the run takes: the
  // row names that route, or off where the region has none, never a bare id the region cannot call.
  it("names the route an unsigned role calls from the hub's region, or off where there is none", () => {
    const frankfurt = agentsSection({ ...base, region: "eu-central-1", policy: policy() });
    expect(frankfurt).toContain("<code>eu.anthropic.claude-opus-5-5</code>");
    expect(roleCall(policy(), "lead", "eu-central-1")).toBe("eu.anthropic.claude-opus-5-5");
    // London serves the preferred Opus in-region on demand, so the role calls its bare id there.
    expect(roleCall(policy(), "lead", "eu-west-2")).toBe("anthropic.claude-opus-5-5");
    expect(roleCall(policy(), "lead", "sa-east-1")).toBe("off");
    expect(
      roleCall(
        policy({ "agents.models": { lead: "us.anthropic.claude-opus-4-5-20251101-v1:0" } }),
        "lead",
        "eu-west-2",
      ),
    ).toBe("us.anthropic.claude-opus-4-5-20251101-v1:0");
    expect(agentSettingsHtml(policy(), false, "eu-central-1")).toContain("eu.anthropic.claude-opus-5-5");
  });

  it("names each role's model, signed or the release's preferred, and every model the release allows it", () => {
    const html = agentsSection({
      ...base,
      policy: policy({ "agents.models": { hunt: AGENT_MODEL_ALLOW.hunt[1] as string, refuter: "off" } }),
    });
    expect(roleModel(policy(), "lead")).toBe(AGENT_MODEL_ALLOW.lead[0]);
    expect(roleModel(policy({ "agents.models": { hunt: "x.y" } }), "hunt")).toBe("x.y");
    for (const role of ["Lead", "Triage", "Hunt", "Second opinion"]) expect(html).toContain(`<td>${role}</td>`);
    for (const ids of Object.values(AGENT_MODEL_ALLOW)) for (const id of ids) expect(html).toContain(id);
    expect(html).toContain(`<td>${AGENTS_WORDS.role_off}</td>`);
    expect(html).toContain(AGENTS_WORDS.not_checked);
  });

  it("shows the Bedrock check per role: reachable, needs access with why, or not known", () => {
    const html = agentsSection({ ...base, policy: policy(), check: answer() });
    expect(html).toContain(AGENTS_WORDS.reachable);
    expect(html).toContain(AGENTS_WORDS.needs_access);
    expect(html).toContain(escHtml(REASON_WORDS.model_no_access));
    expect(html).toContain(escHtml(REASON_WORDS.model_throttled));
    expect(html).toContain(`${AGENTS_WORDS.probes}: 2.`);
    expect(html).toContain('datetime="2026-10-22T08:00:00.000Z"');
  });

  it("says a check that ran too soon or gave no answer, and never draws an answer's text as markup", () => {
    expect(agentsSection({ ...base, policy: policy(), check: answer({ status: "limited", items: [] }) })).toContain(
      AGENTS_WORDS.limited,
    );
    expect(agentsSection({ ...base, policy: policy(), checkFailed: true })).toContain(AGENTS_WORDS.no_answer);
    const hostile = answer({ items: [{ subject: "lead", status: "done", reason: "model_ok", detail: "<b>x</b>" }] });
    expect(agentsSection({ ...base, policy: policy(), check: hostile })).toContain("&lt;b&gt;x&lt;/b&gt;");
  });

  it("offers the check to an approver only, and says when this console cannot run it", () => {
    const keeper = agentsSection({ ...base, policy: policy() });
    expect(keeper).toContain(`action="${AGENTS_CHECK_ACTION}"`);
    expect(keeper).toContain('name="intent" value="tok"');
    expect(agentsSection({ ...base, checkIntent: null, policy: policy() })).not.toContain(AGENTS_CHECK_ACTION);
    const none = agentsSection({ ...base, checkable: false, policy: policy() });
    expect(none).toContain(AGENTS_WORDS.cannot_check);
    expect(none).not.toContain(AGENTS_CHECK_ACTION);
  });

  it("prices the budget: the day's dollars, and what they come to in a month at most", () => {
    expect(centsWords(1500)).toBe("$15");
    expect(centsWords(250)).toBe("$2.50");
    const html = agentsSection({
      ...base,
      policy: policy({
        "agents.budget.day_usd": 1500,
        "agents.budget.chat_day_usd": 300,
        "agents.budget.attack_reserve_usd": 3000,
      }),
    });
    // One ceiling, then the parts it is made of; the reserve is on top of the other two, and nothing goes past the total.
    expect(html).toContain(
      escHtml(
        AGENTS_WORDS.ceiling(
          `$48 ${AGENTS_WORDS.a_day}`,
          "$1,488",
          `$15 ${AGENTS_WORDS.a_day}`,
          `$3 ${AGENTS_WORDS.a_day}`,
          `$30 ${AGENTS_WORDS.a_day}`,
        ),
      ),
    );
  });
});

describe("the Agents page's settings, read only", () => {
  it("shows every agents setting with a Change link to its Settings row for an approver, and none for a viewer", () => {
    const p = policy({ "agents.proposals": ["suppress", "lead"], "agent.standing_rules": ["Never touch payments."] });
    const keeper = agentSettingsHtml(p, true);
    for (const key of [
      "llm-enabled",
      "agents-models",
      "agents-budget-day_usd",
      "agents-proposals",
      "agent-standing_rules",
    ]) {
      expect(keeper).toContain(`href="/settings#s-${key}"`);
    }
    expect(keeper).toContain("suppressions, hunt leads");
    expect(keeper).not.toContain("<form");
    const viewer = agentSettingsHtml(p, false);
    expect(viewer).not.toContain("/settings#");
    expect(agentSettingsHtml(policy({ "llm.enabled": false }), false)).toContain(escHtml(AGENTS_WORDS.allowed_no));
  });
});

describe("the check's answer is read through a closed shape", () => {
  it("keeps an answer the catalog allows", () => {
    expect(parseCheckAnswer(answer(), "bedrock_access")).toEqual(answer());
    expect(parseCheckAnswer({ ...answer(), at: undefined, source: undefined }, "bedrock_access")?.at).toBeNull();
  });

  it.each([
    ["another check", { ...answer(), check: "dns_delegation" }],
    ["an unknown status", { ...answer(), status: "fine" }],
    ["an unknown reason", { ...answer(), items: [{ subject: "lead", status: "done", reason: "because" }] }],
    ["a subject with markup", { ...answer(), items: [{ subject: "<lead>", status: "done", reason: "model_ok" }] }],
    ["an extra field", { ...answer(), extra: 1 }],
    [
      "too many items",
      {
        ...answer(),
        items: Array.from({ length: 201 }, () => ({ subject: "lead", status: "done", reason: "model_ok" })),
      },
    ],
    ["a time that is not one", { ...answer(), at: "yesterday" }],
  ])("refuses %s", (_, v) => {
    expect(parseCheckAnswer(v, "bedrock_access")).toBeNull();
  });
});

async function harness(calls: string[], reply: CheckAnswer | null | "throw") {
  const L = new Ledger();
  L.genesis([newKey(K1)]);
  const h = await consoleHarness();
  h.clock.now = new Date(L.t);
  h.deps.authority = {
    fold: () => Promise.resolve(fold(L.input(), L.now())),
    invoke: () => Promise.reject(new Error("unused")),
    keeperOf: (identity) => (identity.email === ALICE ? K1 : null),
    outcomes: new SignOutcomes(),
  };
  h.deps.checks = (check) => {
    calls.push(check);
    return reply === "throw" ? Promise.reject(new Error("down")) : Promise.resolve(reply);
  };
  return h;
}

describe("the routes", () => {
  it("draws the Agents section on Settings, and runs the Bedrock check once on an approver's ask", async () => {
    const calls: string[] = [];
    const h = await harness(calls, answer());
    const page = await everySection(h, ALICE);
    expect(page.status).toBe(200);
    expect(page.body).toContain('id="s-agents"');
    expect(page.body).toContain(AGENTS_WORDS.not_checked);
    expect(calls).toEqual([]);
    const res = await h.post(ALICE, AGENTS_CHECK_ACTION, {}, AGENTS_CHECK_FORM);
    expect(res.status).toBe(200);
    expect(calls).toEqual(["bedrock_access"]);
    expect(res.body).toContain(AGENTS_WORDS.needs_access);
  });

  it("says a check that failed, and lets no viewer run one", async () => {
    const calls: string[] = [];
    const h = await harness(calls, "throw");
    const res = await h.post(ALICE, AGENTS_CHECK_ACTION, {}, AGENTS_CHECK_FORM);
    expect(res.body).toContain(AGENTS_WORDS.no_answer);
    const viewer = await h.post(VIEWER, AGENTS_CHECK_ACTION, {}, AGENTS_CHECK_FORM);
    expect(viewer.status).not.toBe(200);
    expect(calls).toEqual(["bedrock_access"]);
  });

  it("shows the agents' settings on the Agents page with Change links for an approver", async () => {
    const h = await harness([], null);
    const page = await h.get(ALICE, "/agents");
    expect(page.status).toBe(200);
    expect(page.body).toContain('id="agent-settings"');
    expect(page.body).toContain('href="/settings#s-agents-models"');
    const viewer = await h.get(VIEWER, "/agents");
    expect(viewer.body).toContain('id="agent-settings"');
    expect(viewer.body).not.toContain('href="/settings#s-agents-models"');
  });
});
