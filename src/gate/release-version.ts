/** The longest version read, and the most runs of digits one may hold. */
const MAX_LENGTH = 128;
const MAX_NUMBERS = 32;

const DIGITS = /^\d+$/;
const IDENTIFIER = /^[0-9A-Za-z-]+$/;
const VERSION = /^v?(\d+)\.(\d+)\.(\d+)(?:-([^+]*))?(?:\+(.*))?$/;

const leadingZero = (s: string): boolean => s.length > 1 && s.startsWith("0") && DIGITS.test(s);

interface Parsed {
  readonly core: readonly string[];
  readonly pre: readonly string[];
}

function parse(version: string): Parsed | null {
  if (version.length > MAX_LENGTH || (version.match(/\d+/g) ?? []).length > MAX_NUMBERS) return null;
  const m = VERSION.exec(version);
  if (m === null) return null;
  const core = m.slice(1, 4);
  const pre = m[4]?.split(".") ?? [];
  const build = m[5]?.split(".") ?? [];
  if (![...pre, ...build].every((id) => IDENTIFIER.test(id)) || [...core, ...pre].some(leadingZero)) return null;
  return { core, pre };
}

/** Numbers by value, below words; words by byte. No number has a leading zero, so the longer one is larger. */
function compareIdentifier(a: string, b: string): number {
  const numeric = DIGITS.test(a);
  if (numeric !== DIGITS.test(b)) return numeric ? -1 : 1;
  if (numeric && a.length !== b.length) return a.length < b.length ? -1 : 1;
  return a === b ? 0 : a < b ? -1 : 1;
}

function compareLists(a: readonly string[], b: readonly string[]): number {
  for (const [i, id] of a.entries()) {
    const other = b[i];
    if (other === undefined) return 1;
    const order = compareIdentifier(id, other);
    if (order !== 0) return order;
  }
  return a.length === b.length ? 0 : -1;
}

/**
 * Two release versions in SemVer 2.0.0 order, with an optional leading "v": 1, 0 or -1, or null when either is not a
 * version. A prerelease comes before its release, and build metadata does not count.
 */
export function compareReleaseVersions(a: string, b: string): number | null {
  const x = parse(a);
  const y = parse(b);
  if (x === null || y === null) return null;
  const core = compareLists(x.core, y.core);
  if (core !== 0) return core;
  if (x.pre.length === 0 || y.pre.length === 0) return Math.sign(y.pre.length - x.pre.length);
  return compareLists(x.pre, y.pre);
}
