// The one CloudWatch Logs filter evaluator.

export class CwFilterError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "CwFilterError";
  }
}

type Step = { kind: "key"; name: string } | { kind: "index"; at: number };
type Op = "=" | "!=" | "<" | "<=" | ">" | ">=";
type Term =
  | { kind: "compare"; path: Step[]; op: Op; value: string | number }
  | { kind: "is"; path: Step[]; want: true | false | null }
  | { kind: "absent"; path: Step[] }
  | { kind: "all"; terms: Term[] }
  | { kind: "any"; terms: Term[] };

export interface FilterPattern {
  readonly text: string;
  test(event: unknown): boolean;
}

const TOKEN =
  /\s*(\$(?:\.[A-Za-z0-9_]+|\[[0-9]+\])+|"(?:[^"\\]|\\.)*"|-?[0-9]+(?:\.[0-9]+)?|&&|\|\||!=|<=|>=|=|<|>|\(|\)|\{|\}|IS|NOT|EXISTS|TRUE|FALSE|NULL|\S+)/y;

function tokenize(text: string): string[] {
  const out: string[] = [];
  TOKEN.lastIndex = 0;
  while (TOKEN.lastIndex < text.length) {
    const start = TOKEN.lastIndex;
    const m = TOKEN.exec(text);
    if (m === null) {
      if (/^\s*$/.test(text.slice(start))) break;
      throw new CwFilterError(`unreadable pattern at ${start}`);
    }
    out.push(m[1] as string);
  }
  return out;
}

function selector(token: string): Step[] {
  if (!/^\$(\.[A-Za-z0-9_]+|\[[0-9]+\])+$/.test(token)) throw new CwFilterError(`not a selector: ${token}`);
  const steps: Step[] = [];
  for (const m of token.slice(1).matchAll(/\.([A-Za-z0-9_]+)|\[([0-9]+)\]/g)) {
    steps.push(m[1] !== undefined ? { kind: "key", name: m[1] } : { kind: "index", at: Number(m[2]) });
  }
  return steps;
}

class Parser {
  private i = 0;
  constructor(private readonly tokens: readonly string[]) {}

  private peek(): string | undefined {
    return this.tokens[this.i];
  }

  private next(): string {
    const t = this.tokens[this.i];
    if (t === undefined) throw new CwFilterError("pattern ends early");
    this.i += 1;
    return t;
  }

  private expect(want: string): void {
    const got = this.next();
    if (got !== want) throw new CwFilterError(`expected ${want}, found ${got}`);
  }

  pattern(): Term {
    this.expect("{");
    const t = this.expr();
    this.expect("}");
    if (this.peek() !== undefined) throw new CwFilterError(`text after the pattern: ${this.peek()}`);
    return t;
  }

  private expr(): Term {
    const first = this.term();
    const joiner = this.peek();
    if (joiner !== "&&" && joiner !== "||") return first;
    const terms = [first];
    while (this.peek() === "&&" || this.peek() === "||") {
      if (this.next() !== joiner) throw new CwFilterError("&& and || together need parentheses");
      terms.push(this.term());
    }
    return { kind: joiner === "&&" ? "all" : "any", terms };
  }

  private term(): Term {
    if (this.peek() === "(") {
      this.next();
      const inner = this.expr();
      this.expect(")");
      return inner;
    }
    const path = selector(this.next());
    const op = this.next();
    if (op === "IS") {
      const word = this.next();
      if (word === "TRUE") return { kind: "is", path, want: true };
      if (word === "FALSE") return { kind: "is", path, want: false };
      if (word === "NULL") return { kind: "is", path, want: null };
      throw new CwFilterError(`IS ${word} is not modeled`);
    }
    if (op === "NOT") {
      this.expect("EXISTS");
      return { kind: "absent", path };
    }
    if (!["=", "!=", "<", "<=", ">", ">="].includes(op)) throw new CwFilterError(`operator ${op} is not modeled`);
    const raw = this.next();
    let value: string | number;
    if (raw.startsWith('"')) {
      if (raw.length < 2 || !raw.endsWith('"')) throw new CwFilterError(`unterminated string ${raw}`);
      if (op !== "=" && op !== "!=") throw new CwFilterError(`${op} compares numbers only`);
      value = JSON.parse(raw) as string;
    } else if (/^-?[0-9]+(\.[0-9]+)?$/.test(raw)) {
      value = Number(raw);
    } else {
      throw new CwFilterError(`value ${raw} is not modeled`);
    }
    return { kind: "compare", path, op: op as Op, value };
  }
}

const ABSENT: unique symbol = Symbol("absent");

function resolve(event: unknown, path: readonly Step[]): unknown {
  let at: unknown = event;
  for (const step of path) {
    if (step.kind === "key") {
      if (at === null || typeof at !== "object" || Array.isArray(at) || !Object.hasOwn(at, step.name)) return ABSENT;
      at = (at as Record<string, unknown>)[step.name];
    } else {
      if (!Array.isArray(at) || step.at >= at.length) return ABSENT;
      at = at[step.at];
    }
  }
  return at;
}

function glob(pattern: string, value: string): boolean {
  const body = pattern
    .split("*")
    .map((part) => part.replace(/[.+?^${}()|[\]\\]/g, "\\$&"))
    .join(".*");
  return new RegExp(`^${body}$`, "s").test(value);
}

function holds(t: Term, event: unknown): boolean {
  switch (t.kind) {
    case "all":
      return t.terms.every((x) => holds(x, event));
    case "any":
      return t.terms.some((x) => holds(x, event));
    case "absent":
      return resolve(event, t.path) === ABSENT;
    case "is":
      return resolve(event, t.path) === t.want;
    case "compare": {
      const v = resolve(event, t.path);
      if (typeof t.value === "string") {
        if (typeof v !== "string") return false;
        return t.op === "=" ? glob(t.value, v) : !glob(t.value, v);
      }
      if (typeof v !== "number") return false;
      switch (t.op) {
        case "=":
          return v === t.value;
        case "!=":
          return v !== t.value;
        case "<":
          return v < t.value;
        case "<=":
          return v <= t.value;
        case ">":
          return v > t.value;
        case ">=":
          return v >= t.value;
      }
    }
  }
}

export function parseFilterPattern(text: string): FilterPattern {
  const tree = new Parser(tokenize(text)).pattern();
  return Object.freeze({ text, test: (event: unknown) => holds(tree, event) });
}

// A log event's message as CloudWatch reads it for a JSON pattern: a JSON object, or nothing a JSON pattern matches.
function eventOf(line: string): Record<string, unknown> | null {
  try {
    const v = JSON.parse(line) as unknown;
    return v !== null && typeof v === "object" && !Array.isArray(v) ? (v as Record<string, unknown>) : null;
  } catch {
    return null;
  }
}

// A recorded event, given as the object its JSON message parses to (audit fixtures). Only an object is an event to a
// JSON pattern; the same missing-property reading applies: a comparison on a field the event lacks does not match, `!=`
// included, and only `NOT EXISTS` matches an absent field.
export function matchesEvent(pattern: string | FilterPattern, event: unknown): boolean {
  const p = typeof pattern === "string" ? parseFilterPattern(pattern) : pattern;
  return event !== null && typeof event === "object" && !Array.isArray(event) && p.test(event);
}

export function matchesLine(pattern: string | FilterPattern, line: string): boolean {
  const p = typeof pattern === "string" ? parseFilterPattern(pattern) : pattern;
  const event = eventOf(line);
  return event !== null && p.test(event);
}

export interface MetricFilterSpec {
  pattern: string;
  // A number, or a `$.selector` whose value is read off the matching event.
  value: string;
  defaultValue?: number;
}

// The points one metric filter publishes for these events, in order.
export function publish(filter: MetricFilterSpec, lines: readonly string[]): number[] {
  const p = parseFilterPattern(filter.pattern);
  const fixed = /^-?[0-9]+(\.[0-9]+)?$/.test(filter.value) ? Number(filter.value) : null;
  const path = fixed === null ? selector(filter.value) : null;
  const out: number[] = [];
  for (const line of lines) {
    const event = eventOf(line);
    if (event !== null && p.test(event)) {
      if (fixed !== null) out.push(fixed);
      else {
        const v = resolve(event, path as Step[]);
        if (typeof v === "number" && Number.isFinite(v)) out.push(v);
      }
    } else if (filter.defaultValue !== undefined) out.push(filter.defaultValue);
  }
  return out;
}

// A period's Sum: null when no point arrived, which an alarm reads as missing data.
export function sumOf(points: readonly number[]): number | null {
  return points.length === 0 ? null : points.reduce((a, b) => a + b, 0);
}

// Metric math FILL(m, value): the value where the metric has no data, the metric where it has.
export function fill(x: number | null, value: number): number {
  return x === null ? value : x;
}
