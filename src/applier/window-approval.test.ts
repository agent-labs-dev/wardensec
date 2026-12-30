import { beforeEach, expect, it, vi } from "vitest";
import { type FoldState, fold } from "../authority/kernel/fold.js";
import { signedScopeBody } from "../install/approval-scopes.js";
import { WindowJournalHold } from "../install/deploy-window.js";
import { serialRunId } from "../install/serial-window-authority.js";
import { DAY, iso, keeperId, Ledger, newKey } from "../testing/authority-ledger.js";
import { windowApproval } from "./window-approval.js";

vi.mock("../install/approval-scopes.js", () => ({ signedScopeBody: vi.fn() }));

const ACTIVATION = "a".repeat(64);
const MISSING = "c".repeat(64);

function ledger() {
  const L = new Ledger();
  const key = newKey(keeperId(1));
  L.genesis([key]);
  const person = { keeper_id: keeperId(2), email_hmac: "b".repeat(64), display: "CD" };
  const signed = L.put("keeper.invite", key.keeper, { person, expires: iso(L.t + 6 * DAY) }, { key });
  const input = L.input();
  const state = fold(input, L.now());
  const plan = signed.body_sha256;
  const within = (over: object): FoldState => ({
    ...state,
    decisions: state.decisions.map((d) => (d.body_sha256 === plan ? { ...d, ...over } : d)),
  });
  const check = (id: string, bound: string, folded = state, sealed = bound !== id) =>
    windowApproval(id, () => Promise.resolve({ input, folded: () => folded }))({
      run: serialRunId(bound),
      plan: bound,
      sealed,
    });
  return { plan, within, check };
}

beforeEach(() => {
  vi.mocked(signedScopeBody).mockReset();
});

it("holds a sealed window whose preparation is not a decision in the verified ledger", async () => {
  const { check } = ledger();
  vi.mocked(signedScopeBody).mockReturnValue({ defend_deployment: { preparation_sha256: MISSING } });
  await expect(check(ACTIVATION, MISSING)).rejects.toBeInstanceOf(WindowJournalHold);
});

it("lets an activation finish its preparation's close until that preparation expires", async () => {
  const { plan, within, check } = ledger();
  vi.mocked(signedScopeBody).mockReturnValue({ defend_deployment: { preparation_sha256: plan } });
  await expect(check(ACTIVATION, plan, within({ defend_preparation_expires_ms: 10 }))).resolves.toEqual({
    id: plan,
    expires: 10,
  });
});

it("gives a decision its own deployment window, and no expiry when it carries none", async () => {
  const { plan, within, check } = ledger();
  await expect(check(plan, plan)).resolves.toEqual({ id: plan, expires: Number.MAX_SAFE_INTEGER });
  const both = { defend_preparation_expires_ms: 10, defend_activation_expires_ms: 20 };
  await expect(check(plan, plan, within(both))).resolves.toEqual({ id: plan, expires: 20 });
});

it("admits the verified plan of a rollback, which is never a decision", async () => {
  const { check } = ledger();
  await expect(check(MISSING, MISSING)).resolves.toEqual({ id: MISSING, expires: Number.MAX_SAFE_INTEGER });
});
