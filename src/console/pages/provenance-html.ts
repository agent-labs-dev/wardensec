import { escHtml } from "../../render/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import type { PostureStory } from "../model/cases.js";
import { type Basis, basisOf, isPassThrough, providerName } from "../model/provenance.js";
import { scanCountsOf } from "../model/scan-counts.js";
import { BASIS_WORDS, PROVENANCE_WORDS } from "../words/provenance.js";

type BoardFinding = DashboardInput["findings"][number];

/** Warden's own rows: what Home's critical problems and top risks are counted from. */
export const ownFinding = (f: BoardFinding): boolean => !isPassThrough(f);

/** A ranked fix every one of whose findings is a provider alert on this board: Home counts it apart. */
export function providerStory(story: Pick<PostureStory, "finding_ids">, board: DashboardInput | null): boolean {
  if (board === null || story.finding_ids.length === 0) return false;
  const rows = new Map(board.findings.map((f) => [f.fid, f]));
  return story.finding_ids.every((id) => {
    const row = rows.get(id);
    return row !== undefined && isPassThrough(row);
  });
}

/** Home's ranked stories: graded above info, and not wholly the provider's alerts, which are counted apart. */
export function wardenStories<T extends Pick<PostureStory, "finding_ids" | "severity">>(
  stories: readonly T[],
  board: DashboardInput | null,
): T[] {
  return stories.filter((st) => st.severity.word !== "info" && !providerStory(st, board));
}

/** The line under a headline that counts the provider's alerts apart; empty when there are none. */
export function providerApartHtml(board: DashboardInput | null): string {
  if (board === null) return "";
  const c = scanCountsOf(board);
  const words = PROVENANCE_WORDS.provider_alerts(c.provider, c.providerBy.critical, providerName(board.findings));
  return words === "" ? "" : `<p class="muted" data-provider-alerts="${c.provider}">${escHtml(words)}</p>`;
}

/** The How-sure tag on a row and a finding's header: one label, its reason in the title. */
export function basisTag(f: BoardFinding): string {
  const basis: Basis = basisOf(f);
  const w = BASIS_WORDS[basis];
  return `<span class="pill" data-basis="${basis}" title="${escHtml(w.why)}">${escHtml(w.label)}</span>`;
}

/** The How-sure line under a finding's title: its label and its one reason, in words. */
export function basisLine(f: BoardFinding): string {
  const basis = basisOf(f);
  const w = BASIS_WORDS[basis];
  return `<p class="muted" data-basis="${basis}">${escHtml(`${PROVENANCE_WORDS.how_sure}: ${w.label}. ${w.why}`)}</p>`;
}
