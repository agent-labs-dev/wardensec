import { isSignedModelParameter } from "../model/scanner-route.js";

export interface PlannedParam {
  readonly stack: string;
  readonly name: string;
  readonly class: "derived" | "keeper";
  readonly value_sha256: string;
  readonly shown: string | null;
}

// The keeper-parameter snapshot genesis signs, without a package: the install gate renders it into the chart's values
// (values.ts `genesis.installParams`) and its zip may hold no package.

const byteOrder = (a: string, b: string): number => (a < b ? -1 : a > b ? 1 : 0);
const isObject = (v: unknown): v is Record<string, unknown> => v !== null && typeof v === "object" && !Array.isArray(v);

const PARAM_IDENT = /^[A-Za-z][A-Za-z0-9-]{0,127}$/;
const HEX64 = /^[0-9a-f]{64}$/;
/** genesis.ts MAX_PARAMS: a snapshot larger than genesis takes is refused here, not cut. */
export const MAX_SNAPSHOT_PARAMS = 200;
/** genesis.ts MAX_SHOWN: a CloudFormation parameter value. */
const MAX_SHOWN = 4096;

/** Model grants follow the current signed lane choice, so genesis never carries their bootstrap values. */
export function carriesInInstallSnapshot(stack: string, name: string): boolean {
  return !isSignedModelParameter(stack, name);
}

/**
 * The `install.params` snapshot the console's browser genesis signs (.5), from the parameters the gate planned: every
 * parameter the gate carries after genesis, in stack then name order, as `{stack, name, value_sha256, shown}`
 * with the clear value where the plan shows one, else "".
 */
export function installParamsSnapshot(planned: unknown): string | undefined {
  if (!Array.isArray(planned)) return undefined;
  const out: { stack: string; name: string; value_sha256: string; shown: string }[] = [];
  const seen = new Set<string>();
  for (const p of planned) {
    if (!isObject(p)) return undefined;
    const { stack, name, value_sha256, shown } = p;
    if (p.class !== "keeper" && p.class !== "derived") return undefined;
    if (typeof stack !== "string" || !PARAM_IDENT.test(stack) || typeof name !== "string" || !PARAM_IDENT.test(name))
      return undefined;
    if (typeof value_sha256 !== "string" || !HEX64.test(value_sha256)) return undefined;
    if (shown !== null && (typeof shown !== "string" || shown.length > MAX_SHOWN || !/^[ -~]*$/.test(shown)))
      return undefined;
    const id = `${stack}\n${name}`;
    if (seen.has(id)) return undefined;
    seen.add(id);
    if (!carriesInInstallSnapshot(stack, name)) {
      if (p.class !== "derived") return undefined;
      continue;
    }
    out.push({ stack, name, value_sha256, shown: shown ?? "" });
  }
  if (out.length > MAX_SNAPSHOT_PARAMS) return undefined;
  out.sort((a, b) => byteOrder(a.stack, b.stack) || byteOrder(a.name, b.name));
  return JSON.stringify(out);
}
