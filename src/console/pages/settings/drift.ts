import { escHtml } from "../../../render/html-escape.js";
import { DRIFT_PARAM_WORDS, DRIFT_WORDS } from "../../words/settings-day-one.js";
import { dateTimeWords } from "../../words/when.js";

// Settings' first line for an install setting changed outside Warden. The reconcile reads the stack, not the caller,
// so the line says where the caller is recorded.

const known = (p: string): p is keyof typeof DRIFT_PARAM_WORDS => Object.hasOwn(DRIFT_PARAM_WORDS, p);

/** A setting's name in words, or its stack and parameter when the word list has none. */
export function driftParamWords(p: string): string {
  return known(p) ? DRIFT_PARAM_WORDS[p] : `${DRIFT_WORDS.other} ${p}`;
}

function joinWords(items: readonly string[]): string {
  if (items.length <= 1) return items[0] ?? "";
  return `${items.slice(0, -1).join(", ")} and ${items[items.length - 1]}`;
}

/** What the banner reads: the run that found the change, every setting it found, and those it did not set back. */
export interface DriftInput {
  readonly at_ms: number;
  readonly params: readonly string[];
  /** Those no executed plan of their stack set back; absent, none is known to be set back. */
  readonly held?: readonly string[];
}

/** One sentence; the head counts settings, not merged words. */
function sentence(params: readonly string[], one: string, many: string): string {
  const settings = [...new Set(params)];
  const head = settings.length === 1 ? one : many;
  return `${head} ${joinWords([...new Set(settings.map(driftParamWords))])}.`;
}

/** The banner, or "" when nothing was found. */
export function driftBannerHtml(drift: DriftInput | null): string {
  if (drift === null || drift.params.length === 0) return "";
  const notBack = new Set(drift.held ?? drift.params);
  const back = drift.params.filter((p) => !notBack.has(p));
  const standing = drift.params.filter((p) => notBack.has(p));
  const lines = [
    ...(back.length === 0 ? [] : [sentence(back, DRIFT_WORDS.one, DRIFT_WORDS.many)]),
    ...(standing.length === 0
      ? []
      : [sentence(standing, DRIFT_WORDS.held_one, DRIFT_WORDS.held_many), DRIFT_WORDS.held_until]),
    `${standing.length === 0 ? DRIFT_WORDS.when : DRIFT_WORDS.found} ${dateTimeWords(drift.at_ms)}.`,
    DRIFT_WORDS.who,
  ];
  return `<p class="banner warn" role="status" data-settings-drift>${escHtml(lines.join(" "))}</p>`;
}
