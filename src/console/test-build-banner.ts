import { TEST_BUILD } from "../release/build-kind.js";

const marker = "data-test-build";
export const TEST_BUILD_BANNER = TEST_BUILD ? `<aside ${marker} role="note">TEST BUILD</aside>` : "";

export function markTestHtml(html: string): string {
  if (!TEST_BUILD || html.includes(TEST_BUILD_BANNER)) return html;
  const tag = /<body\b[^>]*>/i;
  return tag.test(html) ? html.replace(tag, "$&" + TEST_BUILD_BANNER) : TEST_BUILD_BANNER + html;
}
