import type { FoldState } from "../../authority/kernel/fold.js";
import { type PackFacts, type PackRef, packDelta, packDeltaClass, readPack } from "../../authority/kernel/packdelta.js";
import { errorInfo } from "../../obs/errors.js";
import { type LineStanding, type PackLine, type RulePack, readRulePack } from "../../release/rulepack.js";
import { escHtml } from "../../render/dashboard.js";
import { RULES } from "../../rules/index.js";
import { authorityDraftForm } from "../authority/draft-form.js";
import type { ConsoleDeps } from "../types.js";
import { OPTIONAL_SET_WORDS, ruleScreenTitle, UPDATE_WORDS } from "../words/rules.js";
import { WAIT_WORDS } from "../words/settings.js";
import { isoDateWords } from "../words/when.js";

// Rules › Updates.

/** One pack the signed index lists, with the bytes the gate stocked for it, as the console's reader found them. */
export interface PackOffer {
  readonly line: PackLine;
  readonly standing: LineStanding;
  /** The stocked bytes, or null when this install does not hold them. */
  readonly bytes: Uint8Array | null;
  /** When the publication delay ends, epoch ms; null when it has. */
  readonly adoptable_at_ms: number | null;
  /** New rules' matches over stored history; null when no back-test has run. A rule with null matches was not run. */
  readonly backtest: readonly { readonly id: string; readonly matches: number | null }[] | null;
}

export interface PackUpdatesRead {
  /** The release this console runs: a pack needing a newer one is not adoptable. */
  readonly release: string;
  readonly adopted: PackRef | null;
  readonly adopted_bytes: Uint8Array | null;
  readonly offers: readonly PackOffer[];
}

export type UpdatesState = PackUpdatesRead | "unread" | "none";

export async function readUpdates(deps: Pick<ConsoleDeps, "rulePackUpdates" | "log">): Promise<UpdatesState> {
  if (deps.rulePackUpdates === undefined) return "none";
  try {
    return (await deps.rulePackUpdates()) ?? "none";
  } catch (e) {
    deps.log.warn("console.read.failed", { read: "rule_pack_updates", error: errorInfo(e) });
    return "unread";
  }
}

export interface OptionalRuleSetOffer {
  readonly key: string;
  readonly name: string;
  readonly reads: string;
  readonly rules: readonly string[];
  readonly undoWait: string;
}

export interface UpdatesView {
  readonly keeper: boolean;
  /** The intent for the authority draft form; null for a viewer. */
  readonly intent: string | null;
  readonly now_ms: number;
  readonly optionalSets?: readonly OptionalRuleSetOffer[] | null;
}

export function unadoptedOptionalSets(
  fold: FoldState | null,
  undoWait: string = WAIT_WORDS.wait_unknown,
): OptionalRuleSetOffer[] | null {
  if (fold === null || fold.degraded !== null) return null;
  const v = fold.policy["rules.packs"];
  const adopted = new Set(Array.isArray(v) && v.length > 0 ? (v as string[]) : ["core"]);
  const byPack = new Map<string, string[]>();
  for (const r of RULES) {
    if (r.pack === "core" || adopted.has(r.pack)) continue;
    const list = byPack.get(r.pack) ?? [];
    list.push(r.id);
    byPack.set(r.pack, list);
  }
  return [...byPack.entries()]
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([key, rules]) => {
      const meta = OPTIONAL_SET_WORDS[key] ?? { name: key, reads: "its AWS service configuration" };
      return { key, name: meta.name, reads: meta.reads, rules: rules.sort(), undoWait };
    });
}

const li = (items: readonly string[]): string =>
  items.length === 0 ? "" : `<ul>${items.map((i) => `<li>${i}</li>`).join("")}</ul>`;
const code = (id: string): string => `<code>${escHtml(id)}</code>`;

function changelogHtml(pack: RulePack): string {
  if (pack.changes.length === 0) return "";
  const word = { added: UPDATE_WORDS.added, changed: UPDATE_WORDS.changed, retired: UPDATE_WORDS.retired } as const;
  const items = pack.changes.map((c) => {
    const tech = c.techniques.length === 0 ? "" : ` ${c.techniques.map(code).join(" ")}`;
    return `<strong>${escHtml(word[c.change])}</strong> ${code(c.id)}: ${escHtml(c.words)} ${escHtml(UPDATE_WORDS.why)}: ${escHtml(c.why)}${tech}`;
  });
  return `<h4>${escHtml(UPDATE_WORDS.changes)}</h4>${li(items)}`;
}

function backtestHtml(o: PackOffer, added: readonly string[]): string {
  if (added.length === 0) return "";
  const lines =
    o.backtest === null
      ? []
      : added.flatMap((id) => {
          const r = o.backtest?.find((b) => b.id === id);
          return r === undefined || r.matches === null ? [] : [escHtml(UPDATE_WORDS.backtest_rule(id, r.matches))];
        });
  const body = lines.length === 0 ? `<p>${escHtml(UPDATE_WORDS.backtest_none)}</p>` : li(lines);
  return `<h4>${escHtml(UPDATE_WORDS.backtest)}</h4>${body}`;
}

function draftAdoptForm(intent: string, fieldsHtml: string, id: string, buttonLabel: string, primary = true): string {
  return authorityDraftForm(
    "policy.change",
    `<input type="hidden" name="intent" value="${escHtml(intent)}">${fieldsHtml}<label for="${id}-note">${escHtml(UPDATE_WORDS.adopt_why)}</label><input type="text" id="${id}-note" name="note" maxlength="200" placeholder="Why add these checks?" required><div class="button-row"><button type="submit" class="${primary ? "primary" : "control"}">${escHtml(buttonLabel)}</button></div>`,
    "policy-form",
  );
}

function adoptForm(o: PackOffer, view: UpdatesView): string {
  if (!view.keeper || view.intent === null) return `<p class="hint">${escHtml(UPDATE_WORDS.viewer)}</p>`;
  const id = `ru-${o.line.serial}`;
  return draftAdoptForm(
    view.intent,
    `<input type="hidden" name="key" value="rules.vendor_pack"><input type="hidden" name="op" value="set"><input type="hidden" name="v.serial" value="${o.line.serial}"><input type="hidden" name="v.sha256" value="${escHtml(o.line.sha256)}">`,
    id,
    UPDATE_WORDS.adopt(o.line.serial),
  );
}

function optionalSetsHtml(view: UpdatesView): string {
  if (view.optionalSets === null) {
    return `<section id="optional-sets"><h2>${escHtml(UPDATE_WORDS.optional_heading)}</h2><p class="warn" data-optional-sets-unread>${escHtml(UPDATE_WORDS.optional_unread)}</p></section>`;
  }
  const sets = view.optionalSets ?? [];
  if (sets.length === 0) return "";
  const cards = sets
    .map((s) => {
      const form =
        !view.keeper || view.intent === null
          ? `<p class="hint">${escHtml(UPDATE_WORDS.viewer)}</p>`
          : draftAdoptForm(
              view.intent,
              `<input type="hidden" name="key" value="rules.packs"><input type="hidden" name="op" value="add"><input type="hidden" name="v" value="${escHtml(JSON.stringify(s.key))}">`,
              `opt-${s.key}`,
              UPDATE_WORDS.adopt_optional(s.name),
              false,
            );
      const ids = li(
        s.rules.map((id) => {
          const rule = RULES.find((r) => r.id === id);
          return rule ? `${code(id)} ${escHtml(ruleScreenTitle(rule.title))}` : code(id);
        }),
      );
      return `<section class="card" data-optional-set="${escHtml(s.key)}"><h3>${escHtml(s.name)}</h3><p>${escHtml(WAIT_WORDS.pack_review(s.rules.length, s.reads, s.undoWait))}</p>${ids}${form}</section>`;
    })
    .join("");
  return `<section id="optional-sets"><h2>${escHtml(UPDATE_WORDS.optional_heading)}</h2><p class="hint">${escHtml(UPDATE_WORDS.optional_lede)}</p>${cards}</section>`;
}

function offerHtml(o: PackOffer, read: PackUpdatesRead, current: PackFacts | null, view: UpdatesView): string {
  const head = `<h3>${escHtml(UPDATE_WORDS.pack_title(o.line.serial, isoDateWords(o.line.issued)))}</h3>`;
  if (o.standing === "withdrawn")
    return `<section>${head}<p class="warn">${escHtml(UPDATE_WORDS.withdrawn)}</p></section>`;
  if (o.standing === "revoked") return `<section>${head}<p class="warn">${escHtml(UPDATE_WORDS.revoked)}</p></section>`;
  if (o.bytes === null) return `<section>${head}<p>${escHtml(UPDATE_WORDS.not_stocked)}</p></section>`;
  const read1 = readRulePack(o.bytes, o.line, read.release);
  if (!read1.ok) return `<section>${head}<p class="warn">${escHtml(UPDATE_WORDS.unreadable[read1.code])}</p></section>`;
  const facts = readPack({ serial: o.line.serial, sha256: o.line.sha256 }, o.bytes);
  if (facts === null)
    return `<section>${head}<p class="warn">${escHtml(UPDATE_WORDS.unreadable.RULEPACK_FORMAT)}</p></section>`;
  const pack = read1.pack;
  if (current === null) {
    return `<section>${head}<p>${escHtml(UPDATE_WORDS.need_current)}</p>${changelogHtml(pack)}</section>`;
  }
  const d = packDelta(current, facts);
  const klass = packDeltaClass(d);
  const lines = [
    `<p>${escHtml(UPDATE_WORDS.summary(d.added.length, d.changed.length, d.retired.length))}</p>`,
    d.raised.length > 0 ? `<p>${escHtml(UPDATE_WORDS.raised(d.raised.length))}</p>` : "",
    d.lowered.length > 0 ? `<p>${escHtml(UPDATE_WORDS.lowered(d.lowered.length))}</p>` : "",
    `<p>${escHtml(klass === "loud" ? UPDATE_WORDS.loud : UPDATE_WORDS.quiet)}</p>`,
    d.added.length > 0 ? `<p>${escHtml(UPDATE_WORDS.shadow)}</p>` : "",
  ].join("");
  const waits =
    o.adoptable_at_ms !== null && o.adoptable_at_ms > view.now_ms
      ? `<p>${escHtml(UPDATE_WORDS.waits(isoDateWords(new Date(o.adoptable_at_ms).toISOString())))}</p>`
      : adoptForm(o, view);
  return `<section>${head}${lines}${changelogHtml(pack)}${backtestHtml(o, d.added)}${waits}</section>`;
}

export function renderUpdates(state: UpdatesState, view: UpdatesView): { title: string; body: string } {
  const head = `<p><a href="/rules">${escHtml(UPDATE_WORDS.back)}</a></p><h1>${escHtml(UPDATE_WORDS.title)}</h1><p class="lede">${escHtml(UPDATE_WORDS.lede)}</p>`;
  const optional = optionalSetsHtml(view);
  const wrap = (inner: string) => ({ title: UPDATE_WORDS.title, body: `${head}${optional}${inner}` });
  if (state === "unread") return wrap(`<p class="warn">${escHtml(UPDATE_WORDS.unread)}</p>`);
  if (state === "none") return wrap(`<p>${escHtml(UPDATE_WORDS.none_wired)}</p>`);
  const adopted = state.adopted;
  const current = adopted === null ? readPackNone() : readPack(adopted, state.adopted_bytes);
  const standing = adopted === null ? UPDATE_WORDS.adopted_none : UPDATE_WORDS.adopted_now(adopted.serial);
  const newer = state.offers
    .filter((o) => adopted === null || o.line.serial > adopted.serial)
    .sort((a, b) => b.line.serial - a.line.serial);
  const list =
    newer.length === 0
      ? `<p>${escHtml(UPDATE_WORDS.none_newer)}</p>`
      : newer.map((o) => offerHtml(o, state, current, view)).join("");
  return wrap(`<p>${escHtml(standing)} ${escHtml(UPDATE_WORDS.arrives)}</p>${list}`);
}

function readPackNone(): PackFacts {
  return { serial: 0, rules: new Map() };
}
