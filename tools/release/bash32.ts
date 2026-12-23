// Project out shell data while retaining active expansions and logical lines for the compatibility checks.
export function shellCode(source: string) {
  const text = source;
  const out = text.split("");
  const blank = (at: number) => {
    if (text[at] !== "\n") out[at] = " ";
  };
  const mask = (from: number, to: number) => {
    for (let at = from; at < to; at++) blank(at);
  };
  let i = 0;
  function expansion(): boolean {
    if (text.startsWith("$(", i) && !text.startsWith("$((", i)) {
      i += 2;
      code(true);
      return true;
    }
    if (text.startsWith("${", i)) {
      const end = text.indexOf("}", i + 2);
      if (end >= 0 && !text.slice(i + 2, end).includes("$(")) {
        i = end + 1;
        return true;
      }
    }
    return false;
  }
  function quoted(quote: string) {
    const start = i++;
    while (i < text.length && text[i] !== quote) {
      if (quote === '"' && text[i] === "\\") {
        mask(i, i + 2);
        i += 2;
      } else if (quote !== '"' || !expansion()) {
        if (text[i] !== "\n") out[i] = "x";
        i++;
      }
    }
    if (i < text.length) i++;
    // A quoted printf format is still interpreted by printf.
    if (/^['"]%\([^\n]*\)T/.test(text.slice(start, i))) {
      let line = text.lastIndexOf("\n", start - 1);
      while (line > 0 && out[line - 1] === "\\") line = text.lastIndexOf("\n", line - 1);
      if (
        /\bprintf[ \t]*$/.test(
          out
            .slice(line + 1, start)
            .join("")
            .replace(/\\\n/g, ""),
        )
      ) {
        out.splice(start, i - start, ...text.slice(start, i));
      }
    }
  }
  function code(substitution: boolean) {
    let depth = 1;
    const documents: { word: string; literal: boolean; tabs: boolean }[] = [];
    while (i < text.length) {
      const char = text[i];
      if (char === "\\" && text[i + 1] === "\n") {
        i += 2;
      } else if (char === "\\") {
        mask(i, i + 2);
        i += 2;
      } else if (char === "#" && (i === 0 || /[\s;|&()]/.test(text[i - 1] ?? ""))) {
        const end = text.indexOf("\n", i);
        mask(i, end < 0 ? text.length : end);
        i = end < 0 ? text.length : end;
      } else if (char === "'" || char === '"') {
        quoted(char);
      } else if (expansion()) {
        // Expansion consumed its input.
      } else if (char === "<" && !text.startsWith("<<<", i) && text[i - 1] !== "<") {
        const here = /^<<(-?)[ \t]*(['"]?)([A-Za-z_][\w-]*)\2(?=[\s;|&)]|$)/.exec(text.slice(i));
        if (here) {
          documents.push({ word: here[3] as string, literal: here[2] !== "", tabs: here[1] === "-" });
          i += here[0].length;
        } else i++;
      } else if (char === "\n" && documents.length > 0) {
        i++;
        for (const { word, literal, tabs } of documents.splice(0)) {
          while (i < text.length) {
            const end = text.indexOf("\n", i);
            const limit = end < 0 ? text.length : end;
            const row = text.slice(i, limit);
            if ((tabs ? row.replace(/^\t+/, "") : row) === word) {
              mask(i, limit);
              i = limit + 1;
              break;
            }
            while (i < limit) {
              if (!literal && text[i] === "\\") {
                mask(i, Math.min(i + 2, limit));
                i += 2;
              } else if (literal || !expansion()) {
                blank(i++);
              }
            }
            if (i === limit) i++;
          }
        }
      } else {
        i++;
        if (char === "(") depth++;
        if (char === ")" && --depth === 0 && substitution) return;
      }
    }
  }
  code(false);
  const continuations: number[] = [];
  const logical = out.join("").replace(/\\\n/g, (_match, offset: number) => {
    continuations.push(offset);
    return "";
  });
  const sourceAt = (offset: number) => {
    let physical = offset;
    for (const continuation of continuations) {
      if (continuation > physical) break;
      physical += 2;
    }
    return physical;
  };
  return {
    text: logical,
    sourceAt,
    lineAt: (offset: number) => source.slice(0, sourceAt(offset)).split("\n").length,
  };
}

const incompatible = [
  ["parameter case conversion", /\$\{!?[\w@*]+(?:\[[^\]\n]+\])?(?:\^\^?|,,?)[^}\n]*\}/],
  ["combined append redirection", /&>>/],
  ["combined pipe", /\|&/],
  ["associative array declaration", /\b(?:declare|typeset|local)\s+-[a-zA-Z]*A/],
  ["mapfile or readarray", /(?:^|[;|&({)]|\b(?:if|then|do|elif|while|until|else)\b)\s*(?:mapfile|readarray)\b/],
  ["printf time conversion", /\bprintf\s+['"]?%\([^\n]*?\)T/],
  ["nameref declaration", /\b(?:local|declare|typeset)\s+-[a-zA-Z]*n/],
  ["coprocess", /(?:^|[;|&({)]|\b(?:if|then|do|elif|while|until|else)\b)\s*coproc\b/],
  ["case fallthrough", /;;&|;&/],
] as const;

function endsEarly(body: string): boolean {
  const cases = [...body.matchAll(/(?:^|[\s;(|&{])case\s+\S+\s+in(?=\s|\()/g)];
  if (cases.length === 0) return false;
  const ends = body.match(/(?:^|[\s;])esac(?=$|[\s;)|&}])/g)?.length ?? 0;
  if (cases.length > ends) return true;
  const pattern = /^\s*(?:\(|esac\b)/;
  return (
    cases.some((m) => !pattern.test(body.slice(m.index + m[0].length))) ||
    [...body.matchAll(/;;/g)].some((m) => !pattern.test(body.slice(m.index + 2)))
  );
}

export function bash32Problems(source: string, path: string): string[] {
  const { text, lineAt } = shellCode(source);
  const problems: string[] = [];
  for (const match of text.matchAll(/\$\((?!\()/g)) {
    let depth = 1;
    const start = match.index + 2;
    let end = start;
    for (; end < text.length; end++) {
      if (text[end] === "(") depth++;
      if (text[end] === ")" && --depth === 0) break;
    }
    if (endsEarly(text.slice(start, end))) {
      problems.push(`${path}:${lineAt(match.index)}: case inside $() needs '(' before each pattern`);
    }
  }
  let offset = 0;
  for (const line of text.split("\n")) {
    for (const [name, pattern] of incompatible) {
      const match = pattern.exec(line);
      if (match) problems.push(`${path}:${lineAt(offset + match.index)}: ${name}`);
    }
    offset += line.length + 1;
  }
  return problems;
}
