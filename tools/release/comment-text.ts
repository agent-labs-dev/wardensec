// The text strippers of shipped.ts, apart from it: shipped.ts loads the TypeScript compiler (about a second and a half
// to start), and the chart packer, which runs in every ceremony command that signs or checks a release, needs only
// these. shipped.ts re-exports both.

// ---- YAML and shell: whole-line comments -------------------------------------------------------------------------

const BLOCK_SCALAR = /(?:^|[\s:-])[|>][0-9+-]*\s*$/;

/**
 * A YAML text (a CloudFormation template or a chart file, Go template actions included) without its whole-line
 * comments.
 */
export function stripYamlComments(text: string): string {
  const out: string[] = [];
  let blockIndent = -1;
  let parentIndent = 0;
  for (const line of text.split("\n")) {
    const indent = line.length - line.trimStart().length;
    const blank = line.trim() === "";
    if (blockIndent !== -1) {
      if (blank) {
        out.push(line);
        continue;
      }
      if (blockIndent === 0) blockIndent = indent > parentIndent ? indent : -1;
      if (blockIndent !== -1 && indent >= blockIndent) {
        out.push(line);
        continue;
      }
      blockIndent = -1;
    }
    if (/^\s*#/.test(line)) continue;
    if (BLOCK_SCALAR.test(line.replace(/\s+#\s.*$/, ""))) {
      blockIndent = 0;
      parentIndent = indent;
    }
    out.push(line);
  }
  return collapseBlanks(out).join("\n");
}

/** A POSIX shell script without its whole-line comments. */
/** A linter directive is configuration the checker reads, not prose: it stays. */
const DIRECTIVE = /^\s*# shellcheck (disable|source|shell)=/;

export function stripShellComments(text: string, keep: readonly string[] = []): string {
  const out: string[] = [];
  let heredoc: string | null = null;
  text.split("\n").forEach((line, i) => {
    if (heredoc !== null) {
      out.push(line);
      if (line.replace(/^\t+/, "") === heredoc) heredoc = null;
      return;
    }
    const doc = /<<-?\s*(['"]?)([A-Za-z_][A-Za-z0-9_]*)\1/.exec(line);
    if (doc !== null) heredoc = doc[2] as string;
    if (i === 0 && line.startsWith("#!")) out.push(line);
    else if (keep.includes(line) || DIRECTIVE.test(line) || !/^\s*#/.test(line)) out.push(line);
  });
  return collapseBlanks(out).join("\n");
}

function collapseBlanks(lines: string[]): string[] {
  const out: string[] = [];
  for (const l of lines) {
    if (l.trim() === "" && (out.length === 0 || (out[out.length - 1] as string).trim() === "")) continue;
    out.push(l);
  }
  return out;
}
