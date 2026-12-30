import { sectionHref } from "../pages/settings/lines.js";
import { SECTIONS } from "../pages/settings/state.js";

/**
 * Settings opens as a short index, so what its one long page held stands on seven section pages. This reads them
 * all as one page, for a test that asks only whether a setting, its state or its form is there.
 */
export async function everySection<W, R extends { readonly status: number; readonly body: string }>(
  h: { get(who: W, path: string): Promise<R> },
  who: W,
): Promise<R> {
  const pages: R[] = [];
  for (const s of SECTIONS) pages.push(await h.get(who, sectionHref(s)));
  const [first, ...rest] = pages as [R, ...R[]];
  // Of the other pages only the section itself: the title, the tabs and the search are already there.
  const more = rest.map((p) => p.body.slice(p.body.indexOf('<div class="settings">'), p.body.indexOf("</main>")));
  return {
    ...first,
    status: Math.max(...pages.map((p) => p.status)),
    body: first.body.replace("</main>", () => `${more.join("")}</main>`),
  };
}
