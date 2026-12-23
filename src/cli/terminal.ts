const MAX_COLUMNS = 100;

/** A terminal that reports no width, or a width of 0 (a pty with no window size), gets the full width, not the floor. */
export function terminalWidth(columns?: number): number {
  const known = columns !== undefined && columns > 0 ? columns : MAX_COLUMNS;
  return Math.max(20, Math.min(MAX_COLUMNS, known));
}

const MARKER = /^ *(?:[·!…-] |\d+\. )?/;

// Continuation rows start under the text: after a bullet, or after a label column of two or more spaces.
function hangingIndent(text: string, width: number): string {
  const marker = MARKER.exec(text)?.[0].length ?? 0;
  const label = / {2,}(?=\S)/g;
  label.lastIndex = marker + 1;
  const column = label.exec(text);
  const at = column === null ? marker : column.index + column[0].length;
  return " ".repeat(at <= width / 2 ? at : marker <= width / 2 ? marker : 0);
}

// A root-pinned command, with or without the profile the launcher was given: copied whole, never wrapped as prose.
const PINNED_COMMAND = /warden (?:--profile=(?:'[^']*'|\S+) )?--root-sha256=/;

/** Break at spaces only. A word longer than a row keeps its own row whole, so no value is split. */
export function wrapLine(text: string, width: number, margin = hangingIndent(text, width)): string[] {
  const spans = text.split(/(`warden [^`]+`)/g);
  if (spans.length > 1) {
    if (text.length <= width) return [text.trimEnd()];
    const out: string[] = [];
    let prose = -1;
    for (const span of spans) {
      if (span.startsWith("`warden ")) {
        out.push(margin + span.slice(1, -1));
        continue;
      }
      const trimmed = span.trim();
      if (trimmed === "") continue;
      if (/^[.,:;]+$/.test(trimmed)) {
        // A colon introduces the command on the next row. The command's closing punctuation
        // belongs to the original inline sentence and cannot follow the colon.
        if (prose >= 0 && !out[prose]?.endsWith(":")) out[prose] = `${out[prose] ?? ""}${trimmed}`;
        continue;
      }
      out.push(...wrapLine(trimmed, width, margin));
      prose = out.length - 1;
    }
    return out;
  }
  if (PINNED_COMMAND.test(text)) return [text.trimEnd()];
  const out: string[] = [];
  let line = text.trimEnd();
  // A word too long for the hanging indent starts nearer the left edge rather than run past the row.
  const near = " ".repeat(Math.min(margin.length, (/^ */.exec(text)?.[0].length ?? 0) + 2));
  let start = MARKER.exec(line)?.[0].length ?? 0;
  while (line.length > width) {
    let cut = line.lastIndexOf(" ", width);
    if (cut <= start || line.slice(0, cut).trim() === "") {
      cut = line.indexOf(" ", Math.max(width, start) + 1);
      if (cut < 0) break;
    }
    out.push(line.slice(0, cut).trimEnd());
    const rest = line.slice(cut).trimStart();
    const word = rest.split(" ", 1)[0]?.length ?? 0;
    const indent = [margin, near].find((option) => option.length + word <= width) ?? margin.slice(0, 2);
    line = indent + rest;
    start = indent.length;
  }
  return [...out, line];
}

/** Format a generated setup command for the Unix shell, keeping its arguments copyable and each word whole. */
export function commandLines(command: string, width: number, prefix = ""): string[] {
  if (PINNED_COMMAND.test(command) || prefix.length + command.length <= width) return [prefix + command];
  // An indent-only prefix indents the command itself; a label stands on its own row above it.
  const indent = prefix.trim() === "" ? prefix : `${/^ */.exec(prefix)?.[0] ?? ""}  `;
  const out = prefix.trim() === "" ? [] : [prefix.trimEnd()];
  let lead = indent;
  let rest = command;
  while (lead.length + rest.length > width) {
    const room = width - lead.length - 2;
    let quoted = false;
    let boundary = 0;
    let inQuote = 0;
    let word = 0;
    for (let index = 0; index < rest.length && (index < room || (boundary === 0 && inQuote === 0)); index += 1) {
      const char = rest[index];
      if (!quoted && char === "\\") index += 1;
      else if (char === "'") quoted = !quoted;
      else if (char === " ") {
        // A flag and its value stay on one row, so a hash is read beside the flag that names it.
        const pair = rest.startsWith("--", word) && rest[index + 1] !== "-";
        if (!quoted && !pair) boundary = index;
        else if (quoted && index < room) inQuote = index;
        if (!quoted) word = index + 1;
      }
    }
    if (boundary > 0 && (boundary < room || inQuote === 0)) {
      out.push(`${lead}${rest.slice(0, boundary + 1)}\\`);
      rest = rest.slice(boundary + 1);
      lead = `${indent}  `;
    } else if (inQuote > 0) {
      // A quoted value breaks at one of its own spaces: close the quote, continue the line, reopen it. The next row
      // starts at the margin, since a space before the reopened quote would split the value in two.
      out.push(`${lead}${rest.slice(0, inQuote + 1)}'\\`);
      rest = `'${rest.slice(inQuote + 1)}`;
      lead = "";
    } else break;
  }
  return [...out, lead + rest];
}

// Keep leading shell assignments with the command, including after a setup approval label.
const COMMAND =
  /^( *|.*(?:approve it|with no terminal|read it): +)((?:[A-Za-z_]\w*=(?:'[^']*'|[^\s']*) +)*(?:(?:aws|kubectl) [^<>]+|warden (?:--profile=(?:'[^']*'|\S+) )?(?:--root-sha256=[0-9a-f]{64} )?setup [a-z]+(?: [^<>]+)?))$/;

/** Publication hints keep terminal layout separate from their single-line diagnostic text. */
export function publicationHintLines(text: string, width: number): string[] | undefined {
  const match = /^(.*) `(warden authority (?:submit|sign-offline) '?--publication=[^`]+)`$/.exec(text);
  if (match?.[1] !== undefined && match[2] !== undefined)
    return [...wrapLine(match[1], width), ...commandLines(match[2], width)];
  return undefined;
}

export function wrapLines(lines: readonly string[], width: number): string[] {
  const physical = lines.flatMap((text) => text.split("\n"));
  const out: string[] = [];
  for (let index = 0; index < physical.length; index += 1) {
    const line = physical[index] ?? "";
    // A shell command already broken with continuations is copied as it stands.
    if (line.endsWith("\\") || physical[index - 1]?.endsWith("\\")) {
      out.push(line);
      continue;
    }
    const command = COMMAND.exec(line);
    if (command?.[2] !== undefined) {
      out.push(...commandLines(command[2], width, command[1]));
      continue;
    }
    out.push(...(publicationHintLines(line, width) ?? wrapLine(line, width)));
  }
  return out;
}

/** Whether every word of every cell fits its column, so a table can be drawn without cutting a value. */
export function cellsFit(cells: readonly string[], widths: readonly number[]): boolean {
  return cells.every((cell, index) => cell.split(/\s+/).every((word) => word.length <= (widths[index] ?? 0)));
}

export function terminalRow(cells: readonly string[], widths: readonly number[]): string[] {
  // Breaks at spaces only: a word wider than its column keeps its own row whole and runs past the column.
  const wrapped = cells.map((cell, index) => wrapLine(cell, Math.max(1, widths[index] ?? 1), ""));
  const height = Math.max(...wrapped.map((column) => column.length));
  return Array.from({ length: height }, (_, row) =>
    wrapped
      .map((column, index) => (column[row] ?? "").padEnd(Math.max(0, widths[index] ?? 1)))
      .join("  ")
      .trimEnd(),
  );
}
