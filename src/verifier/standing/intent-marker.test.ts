import { describe, expect, it } from "vitest";
import { NOTE_TEMPLATES, offersContain } from "../../defend/contain.js";
import { INTENT_ID_RULE } from "../../model/intent-id.js";
import { intentIdFacts } from "../../normalise/intent-id.js";
import { V052 } from "../../rules/index.js";
import { delivered } from "./__fixtures__/night.js";
import {
  ADMIN_DOCUMENT,
  attachUserPolicy,
  baselines,
  createAccessKey,
  createRole,
  createUser,
  helpdesk,
  historyEvidence,
  INVENTORY,
  loginProfile,
  mallory,
  ORG_TRAIL,
  PIPELINE_ROLE,
  pipeline,
  putRolePolicy,
  role,
  trailCall,
} from "./__fixtures__/templates.js";
import { BINDERS, bindingAllowed, DEACTIVATE, ROLE_QUARANTINE, ruleKey, USER_QUARANTINE } from "./derive.js";
import { TEMPLATE_REGISTRY } from "./templates.js";
import { judgeTrigger, type TriggerVerdict } from "./trigger.js";

// A numbered intent marker is a naming habit: a clue for a person, never a reason for Defend to act. No order may name
// the rule, no plan is offered from its finding, and every shipped standing template judges a marked call exactly as
// it judges the same call under an ordinary name.

type Raw = Record<string, unknown>;

const HISTORY = baselines(["helpdesk"]);
const PLAIN_NAME = "newhire";
const MARKED_NAME = "pentest-i37";
const PLAIN_SESSION = "ops-session";
const MARKED_SESSION = "artex-i37257";

const callers = (): Raw[] => [mallory(), helpdesk(), pipeline(), role("ops")];

function calls(caller: Raw): Raw[] {
  return [
    createUser(caller, PLAIN_NAME),
    createRole(caller, PLAIN_NAME),
    createAccessKey(caller, PLAIN_NAME),
    attachUserPolicy(caller, PLAIN_NAME, "AdministratorAccess"),
    putRolePolicy(caller, PLAIN_NAME, ADMIN_DOCUMENT),
    loginProfile(caller, "CreateLoginProfile", PLAIN_NAME),
    trailCall(caller, "cloudtrail", "StopLogging", { name: ORG_TRAIL }),
  ];
}

/** The same call with every place the scanner reads carrying an anchored marker. */
function marked(raw: Raw): Raw {
  const out = JSON.parse(
    JSON.stringify(raw).replaceAll(PLAIN_NAME, MARKED_NAME).replaceAll(PLAIN_SESSION, MARKED_SESSION),
  ) as Raw;
  const params = out.requestParameters;
  if (typeof params === "object" && params !== null) {
    Object.assign(params, { description: "probe-i38", tags: [{ key: "run", value: "canary-i39" }] });
  }
  return out;
}

const judged = (v: TriggerVerdict) =>
  v.outcome === "no_match"
    ? { outcome: v.outcome, why: v.why }
    : { outcome: v.outcome, by: v.by, hold: v.hold, unusual: v.creator?.unusual ?? null };

function judge(raw: Raw, t: (typeof TEMPLATE_REGISTRY)[number]) {
  if (!t.ok) throw new Error(`template ${t.file} unread`);
  return judged(
    judgeTrigger(t.template, delivered(raw), {
      inventory: INVENTORY,
      exclude: [PIPELINE_ROLE],
      history: historyEvidence(raw, HISTORY),
      burst: null,
    }),
  );
}

describe("an intent marker never makes Defend act", () => {
  it("no standing order may name the marker rule, whatever binder or action", () => {
    const rule = ruleKey(INTENT_ID_RULE, V052.title);
    for (const binder of BINDERS) {
      for (const action of [DEACTIVATE, USER_QUARANTINE, ROLE_QUARANTINE]) {
        expect(bindingAllowed(rule, binder, action)).toBe(false);
      }
    }
    expect(V052.band).toEqual(["low", "low"]);
  });

  it("its finding offers no containment plan", () => {
    expect(offersContain(INTENT_ID_RULE, V052.title, "eks")).toBe(false);
    expect(Object.hasOwn(NOTE_TEMPLATES, INTENT_ID_RULE)).toBe(false);
  });

  it("every shipped standing template judges a marked call as it judges the plain one", () => {
    expect(TEMPLATE_REGISTRY.length).toBeGreaterThan(0);
    const outcomes = new Set<string>();
    for (const caller of callers()) {
      for (const plain of calls(caller)) {
        const twin = marked(plain);
        expect(intentIdFacts(plain)).toEqual({});
        expect(intentIdFacts(twin)).toHaveProperty("intent_id_name");
        for (const t of TEMPLATE_REGISTRY) {
          const verdict = judge(plain, t);
          outcomes.add(verdict.outcome);
          expect(judge(twin, t), `${t.file} ${String(plain.eventName)}`).toEqual(verdict);
        }
      }
    }
    expect(intentIdFacts(marked(createUser(role("ops"), PLAIN_NAME)))).toHaveProperty("intent_id_session", 37257);
    // The twins reach every outcome, so the equality is not only silence.
    expect([...outcomes].sort()).toEqual(["hold", "match", "no_match"]);
  });
});
