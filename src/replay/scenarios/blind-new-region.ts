import { ACCOUNT, baseInput, REGION, REGION2 } from "../../rules/__fixtures__/estate.js";
import { orgRecords } from "../../rules/__fixtures__/V-009.js";
import { type KnownPlacesView, scopeGapSignals, unwatchedPlaces } from "../../rules/coverage/unwatched.js";
import type { RuleCtxInput } from "../../rules/ctx.js";
import type { ReplayScenario } from "../scenario.js";

// blind-new-region (.5 and its test table).

export const OPTED_IN_REGION = "me-central-1";

function view(enabled: readonly string[]): KnownPlacesView {
  return {
    scoped_accounts: [ACCOUNT],
    org_accounts: null,
    regions: [
      {
        account: ACCOUNT,
        status: "OK",
        covered: [REGION],
        not_covered: enabled.filter((r) => r !== REGION),
      },
    ],
    cluster_lists: [{ account: ACCOUNT, region: REGION, status: "OK" }],
    clusters: [],
  };
}

// The run before the intruder: one region read, one enabled region outside the scope.
export const BEFORE_VIEW: KnownPlacesView = view([REGION, REGION2]);
// The run after: the opted-in region is enabled too.
export const AFTER_VIEW: KnownPlacesView = view([REGION, REGION2, OPTED_IN_REGION]);

export const BLIND_NEW_REGION: ReplayScenario = {
  id: "blind-new-region",
  name: "An intruder opts the account into a region the scope does not read",
  steps: [
    {
      id: "region-opted-in-outside-scope",
      attck: ["T1535"],
      what: "A region the signed scope does not cover is enabled in a watched account, to run where nothing reads",
      expect: { rule: "V-025", title: "A known place is newly outside the watch" },
    },
  ],
  input(): RuleCtxInput {
    const previous = unwatchedPlaces(BEFORE_VIEW, null);
    const current = unwatchedPlaces(AFTER_VIEW, previous);
    return baseInput({
      evidence: orgRecords(),
      self: { signals: scopeGapSignals(current, previous, ACCOUNT), learning_families: [] },
    });
  },
};
