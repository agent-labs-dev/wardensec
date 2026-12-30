import type { AuthorityKind } from "../../authority/kernel/body.js";
import { defendConfig } from "../../authority/kernel/defend-on.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { type Json, parseStrict } from "../../authority/kernel/strictjson.js";
import { SWEEP_TIMEOUT_S } from "../../verifier/heartbeat.js";
import { defendNow, pauseOutlastsOff } from "../pages/settings/defend.js";
import { settledHolds } from "../routes/defend.js";
import type { RequestContext } from "../types.js";
import { DEFEND_OFF_WORDS } from "../words/defend-off.js";

// Turning Defend off takes away the role that undoes what Defend holds. A hold left behind would then stay on the
// customer's own resource with nothing able to release it, so the console refuses the change while anything is held:
// at the draft, and again when the signature comes back, because Defend may have acted in between.

/** A pause this old has outlived every sweep that began before it: such a sweep could still finish an action. */
const PAUSE_SETTLES_MS = SWEEP_TIMEOUT_S * 1000;

/** Where a refusal sends the reader back to: the section that holds Pause, Undo all and Turn off. */
export const DEFEND_SETTINGS = { href: "/settings#s-defend", label: "Back to Settings › Defend" };

const WAITING: ReadonlySet<string> = new Set(["pending", "locked"]);

interface DefendOffRefusal {
  readonly status: 409 | 503;
  readonly words: string;
}

const refuse = (words: string, status: 409 | 503 = 409): DefendOffRefusal => ({ status, words });

/** Why Defend may not be turned off now, or null. `held` counts what it holds; null when that could not be read. */
function offRefusal(state: FoldState, held: number | null, nowMs: number): DefendOffRefusal | null {
  if (held === null) return refuse(DEFEND_OFF_WORDS.unread, 503);
  if (held > 0) return refuse(DEFEND_OFF_WORDS.held(held));
  if (!defendNow(state, nowMs).paused) return refuse(DEFEND_OFF_WORDS.not_paused);
  const settled = state.standdowns.filter((s) => s.kind !== "defend.pause" || s.lm <= nowMs - PAUSE_SETTLES_MS);
  if (!defendNow({ ...state, standdowns: settled }, nowMs).paused) return refuse(DEFEND_OFF_WORDS.settling);
  if (!pauseOutlastsOff(state, nowMs)) return refuse(DEFEND_OFF_WORDS.lapsing);
  if (state.decisions.some((d) => d.kind === "defend.resume" && WAITING.has(d.status)))
    return refuse(DEFEND_OFF_WORDS.resuming);
  return null;
}

/** The kind of decision a body names in `ref_body_c14n`; the kernel holds that text to the hash the body signs. */
function targetKind(body: unknown): string | null {
  const text = (body as { readonly ref_body_c14n?: unknown } | null)?.ref_body_c14n;
  const target = typeof text === "string" ? parseStrict(text) : null;
  const kind = target?.ok === true ? (target.value as { readonly kind?: Json } | null)?.kind : null;
  return typeof kind === "string" ? kind : null;
}

/**
 * Whether this decision may be drafted or recorded, as far as turning Defend off goes; null when it may, or when it has
 * nothing to do with it. A second approver's approval is what puts a two-approver change into effect, so it is held to
 * the same test. While a change turning Defend off waits out its lock, nothing may end the pause under it.
 */
export async function defendOffGuard(
  ctx: RequestContext,
  fold: () => Promise<FoldState>,
  kind: AuthorityKind,
  body: unknown,
): Promise<DefendOffRefusal | null> {
  const target = kind === "approve" || kind === "withdraw" || kind === "countermand" ? targetKind(body) : null;
  const effective = kind === "approve" ? target : kind;
  const turnsOff = effective === "defend.disable";
  const endsPause = effective === "defend.resume" || (kind !== "approve" && target === "defend.pause");
  if (!turnsOff && !endsPause) return null;
  let state: FoldState;
  try {
    state = await fold();
  } catch {
    return refuse(DEFEND_OFF_WORDS.unread, 503);
  }
  if (endsPause) {
    const locked = state.decisions.some((d) => d.kind === "defend.disable" && d.status === "locked");
    return locked ? refuse(DEFEND_OFF_WORDS.turning_off) : null;
  }
  // Defend that is not on has nothing to turn off, and the draft says so itself.
  if (defendConfig(state) === null) return null;
  return offRefusal(state, (await settledHolds(ctx))?.length ?? null, ctx.now.getTime());
}
