// The impact of a code-scanning finding, from its CWE ids (V-046 CODE_WEAKNESS).

/**
 * The CWEs that make an advisory a `takeover` without `I:H`: code execution, authentication bypass, deserialisation,
 * path traversal to write.
 */
export const TAKEOVER_CWES: ReadonlySet<number> = new Set([
  22, 23, 73, 77, 78, 94, 95, 96, 287, 288, 290, 306, 434, 502,
]);

export type CodeImpact = "takeover" | "partial" | "unknown";

const CWE = /^CWE-([1-9][0-9]{0,4})$/;

export function codeImpact(cwes: unknown): CodeImpact {
  if (!Array.isArray(cwes)) return "unknown";
  let known = false;
  for (const c of cwes.slice(0, 32)) {
    if (typeof c !== "string") continue;
    const m = CWE.exec(c);
    if (m === null) continue;
    known = true;
    if (TAKEOVER_CWES.has(Number(m[1]))) return "takeover";
  }
  return known ? "partial" : "unknown";
}
