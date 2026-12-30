import type { AuthorityKind } from "../../authority/kernel/body.js";
import type { FoldState } from "../../authority/kernel/fold.js";
import { parseStrict } from "../../authority/kernel/strictjson.js";
import type { NamedRelease } from "../../gate/release-return.js";
import {
  adoptionHold,
  type ConsoleStack,
  consoleStackNow,
  goesBack,
  namedRelease,
  type ReturnBlock,
  returnOffer,
  returnWaits,
  type StockedRead,
  stockedNow,
} from "../stocked-releases.js";
import type { AuthorityConsoleDeps, RequestContext } from "../types.js";
import { LEDGER_WORDS } from "../words/ledger.js";
import { adoptionHoldWords, VERSION_WORDS } from "../words/version.js";

type Fields = { readonly [field: string]: unknown } | null;

/** The adoption a decision puts in force: its own body, or the one a second approver's approval names. */
function adoptionOf(kind: AuthorityKind, body: unknown): Fields {
  if (kind === "release.adopt") return body as Fields;
  const text = kind === "approve" ? (body as Fields)?.ref_body_c14n : undefined;
  const parsed = typeof text === "string" ? parseStrict(text) : null;
  const target = parsed?.ok === true ? (parsed.value as Fields) : null;
  return target?.kind === "release.adopt" ? target : null;
}

/** The reasons that say a read failed, and not that the return is refused. */
const UNREAD: ReadonlySet<ReturnBlock> = new Set(["unread", "console_unread"]);

export interface ReturnRefusal {
  readonly status: 409 | 503;
  readonly words: string;
}

/** Why `release` may not be adopted as a return, from one read of the bucket; null when it goes forward or is offered. */
export function returnRefusal(
  state: FoldState,
  read: StockedRead | null,
  stack: ConsoleStack,
  release: NamedRelease,
  now_ms: number,
): ReturnRefusal | null {
  const back = goesBack(state, read, release);
  if (back === false) return null;
  if (back === "unread" || read === null) return { status: 503, words: VERSION_WORDS.return_blocked.unread };
  const hold = adoptionHold(read, release.release_sha256, now_ms);
  if (hold !== null) return { status: 409, words: adoptionHoldWords(hold, read) };
  const offer = returnOffer(state, read, stack);
  if (offer?.release.release_sha256 !== release.release_sha256)
    return { status: 409, words: VERSION_WORDS.return_not_offered };
  if (offer.blocked === null) return null;
  return { status: UNREAD.has(offer.blocked) ? 503 : 409, words: VERSION_WORDS.return_blocked[offer.blocked] };
}

/**
 * Why this decision may not be drafted or recorded while an install returns to an older release, or null. It is asked
 * at the draft and again when the signature comes back: a setting that only narrows keeps its place when a return lands
 * first, and what allowed the return may have changed in between: the console stack, the releases, the ledger.
 */
export async function returnGuard(
  ctx: RequestContext,
  authority: AuthorityConsoleDeps,
  fold: () => Promise<FoldState>,
  kind: AuthorityKind,
  body: unknown,
): Promise<ReturnRefusal | null> {
  const adoption = adoptionOf(kind, body);
  if (kind !== "install.params" && adoption === null) return null;
  const state = await fold().catch(() => null);
  if (state === null) return { status: 503, words: LEDGER_WORDS.draft_unavailable };
  if (kind === "install.params") {
    const waits = await returnWaits(authority, state);
    if (waits === "unread") return { status: 503, words: VERSION_WORDS.return_waiting_unread };
    return waits ? { status: 409, words: VERSION_WORDS.return_waiting } : null;
  }
  const release = adoption === null ? null : namedRelease(adoption);
  if (release === null) return null;
  const now = ctx.now.getTime();
  const [read, stack] = await Promise.all([stockedNow(authority, state), consoleStackNow(ctx.deps, now)]);
  return returnRefusal(state, read, stack, release, now);
}
