import { casePath } from "../pages/case-words.js";
import { findingPath } from "../pages/findings.js";
import { BACK_SECTION, REVIEW_WORDS } from "../words/review.js";
import type { ReadRecord } from "./decide.js";

/** Where the Recorded page of a kind other than genesis or a setting change leads back to. */
export function recordedBack(
  kind: string,
  source?: Pick<ReadRecord, "caseId" | "findingId">,
): { readonly href: string; readonly label: string } {
  // install.params is drafted from Install › Parameters, so its Recorded page leads back there.
  if (kind === "install.params") return { href: "/install#parameters", label: REVIEW_WORDS.back_parameters };
  if (kind === "release.adopt") return { href: "/release", label: "Back to release" };
  if (kind === "install.decommission") return { href: "/uninstall", label: "Back to uninstall" };
  if (kind.startsWith("case.")) {
    const href = casePath(source?.caseId ?? "");
    return { href, label: href === "/cases" ? "Back to cases" : "Back to case" };
  }
  // Closing one finding leads back to that finding; the same signature without one was drafted in Settings.
  if (kind === "baseline.accept" || (kind === "suppress" && source?.findingId !== undefined)) {
    const href = findingPath(source?.findingId ?? "") ?? "/findings";
    return { href, label: href === "/findings" ? "Back to findings" : "Back to finding" };
  }
  const section = kind.startsWith("defend.") ? "defend" : BACK_SECTION[kind];
  return section === undefined
    ? { href: "/", label: REVIEW_WORDS.back_now }
    : { href: `/settings#${section}`, label: REVIEW_WORDS.back_settings };
}
