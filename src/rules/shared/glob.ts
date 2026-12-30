// IAM action globs (`*` any run, `?` one character), matched in time linear in the product of the two lengths, never by
// a compiled regular expression: both sides of a policy's Deny-against-Allow comparison are attacker-written, and a
// backtracking match of `*a*a*…b` against a long action stalls the whole rule pack.

export const GLOB_MAX = 256;

export function globMatch(pattern: string, text: string): boolean {
  let p = 0;
  let t = 0;
  let star = -1;
  let mark = 0;
  while (t < text.length) {
    if (p < pattern.length && (pattern[p] === "?" || pattern[p] === text[t])) {
      p += 1;
      t += 1;
    } else if (p < pattern.length && pattern[p] === "*") {
      star = p;
      mark = t;
      p += 1;
    } else if (star >= 0) {
      p = star + 1;
      mark += 1;
      t = mark;
    } else {
      return false;
    }
  }
  while (p < pattern.length && pattern[p] === "*") p += 1;
  return p === pattern.length;
}

// One character of a text that is not all known, or, with `many`, a run of any length: those it may be.
export type Piece = string | { takes: RegExp; many?: true };

// Whether the pattern matches some text of the shape.
export function globMeets(pattern: string, shape: readonly Piece[]): boolean {
  let below: boolean[] = [];
  for (let i = pattern.length; i >= 0; i--) {
    const row: boolean[] = [];
    const p = pattern[i];
    for (let j = shape.length; j >= 0; j--) {
      const q = shape[j];
      if (p === undefined && q === undefined) row[j] = true;
      else if (p === "*") row[j] = below[j] === true || row[j + 1] === true;
      else if (q === undefined) row[j] = false;
      else {
        const many = typeof q !== "string" && q.many === true;
        const taken = p !== undefined && (p === "?" || (typeof q === "string" ? p === q : q.takes.test(p)));
        row[j] = (many && row[j + 1] === true) || (taken && below[many ? j : j + 1] === true);
      }
    }
    below = row;
  }
  return below[0] === true;
}

export function actionCovers(pattern: string, action: string): boolean {
  return globMatch(pattern.toLowerCase(), action.toLowerCase());
}

// Service and operation names are nonempty. A single question mark with a star also covers every name.
function anyName(pattern: string): boolean {
  return pattern.includes("*") && !/[^*?]/.test(pattern) && pattern.indexOf("?") === pattern.lastIndexOf("?");
}

export function allActions(pattern: string): boolean {
  if (pattern === "*") return true;
  const [service, action] = pattern.split(":");
  return service !== undefined && action !== undefined && anyName(service) && anyName(action);
}

export function coversService(pattern: string, service: string): boolean {
  if (pattern === "*") return true;
  const [prefix, action] = pattern.split(":");
  return prefix !== undefined && action !== undefined && anyName(action) && actionCovers(prefix, service);
}

export function touchesService(pattern: string, service: string): boolean {
  return pattern === "*" || (pattern.includes(":") && actionCovers(pattern.slice(0, pattern.indexOf(":")), service));
}

export function broadResources(statement: {
  Resource?: readonly string[] | undefined;
  NotResource?: readonly string[] | undefined;
}): boolean {
  const excluded = statement.NotResource;
  return (
    statement.Resource?.includes("*") === true ||
    (excluded !== undefined && excluded.length > 0 && !excluded.includes("*"))
  );
}
