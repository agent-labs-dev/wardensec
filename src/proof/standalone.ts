// The stand-alone wd.proof/1 verifier: node standalone.js <file.wdproof> [--at <RFC 3339 UTC>]. Its import closure is
// verify.ts, standard.ts, statement.ts and the kernel's strictjson.ts, which import only node:crypto, so the open-core
// export ships those five files alone. Prints one JSON verdict line with the Proof Standard version the statement meets
// or the reason it does not; exits 0 when the file verifies (a reference run verifies), 1 when refused, 2 on usage.

import { readFileSync, realpathSync } from "node:fs";
import { createRequire } from "node:module";
import { resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { judgeStandard } from "./standard.js";
import { verifyWdproof } from "./verify.js";

export const USAGE = "usage: wdproof-verify <file.wdproof> [--at <YYYY-MM-DDTHH:MM:SSZ>]";

export interface StandaloneOutcome {
  readonly code: 0 | 1 | 2;
  readonly out: string;
}

export function runStandalone(
  args: readonly string[],
  read: (path: string) => Uint8Array,
  nowMs: number,
): StandaloneOutcome {
  const file = args[0];
  const atFlag = args.indexOf("--at");
  const extra = args.length !== (atFlag === -1 ? 1 : 3) || (atFlag !== -1 && atFlag !== 1);
  if (file === undefined || file.startsWith("--") || extra) return { code: 2, out: USAGE };
  let at = nowMs;
  if (atFlag !== -1) {
    const v = args[2] ?? "";
    at = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/.test(v) ? Date.parse(v) : Number.NaN;
    if (!Number.isFinite(at)) return { code: 2, out: USAGE };
  }
  let bytes: Uint8Array;
  try {
    bytes = read(file);
  } catch {
    return { code: 2, out: "cannot read the file" };
  }
  const r = verifyWdproof(bytes, at);
  if (!r.ok) return { code: 1, out: JSON.stringify({ ok: false, reason: r.reason }) };
  const { statement: st } = r;
  const std = judgeStandard({ statement: st });
  return {
    code: 0,
    out: JSON.stringify({
      ok: true,
      id: st.id,
      assurance: r.assurance,
      view: r.view,
      statement_sha256: r.statement_sha256,
      estate_key_sha256: r.estate_key_sha256,
      domain: st.subject.domain,
      issued: st.validity.issued,
      expires: st.validity.expires,
      standard: std.ok
        ? { ok: true, version: std.standard, attested: std.attested }
        : { ok: false, version: std.standard, reason: std.reason, clause: std.clause },
    }),
  };
}

// Whether Node was started on this file. Node 22.18 and later say so. For an older one, Node's own resolver looks up
// the typed name, as it did to start the program, so one that only imports this file is never taken for it. If the
// resolver refuses the name, the name itself is compared. A miss would end with 0, the code for a verified
// file, with nothing checked.
function startedAsCommand(typed: string | undefined): boolean {
  if (typeof import.meta.main === "boolean") return import.meta.main;
  if (!typed) return false;
  // The program came on standard input, and Node names it so.
  if (typed === "-") return /\/\[eval\d+\]$/.test(import.meta.url);
  // Node ran the text of -e or -p, and the typed name is only its argument. A worker is handed the same flags, but
  // runs the file it names; Node disables chdir in one.
  const worker = "disabled" in process.chdir;
  if (!worker && process.execArgv.some((flag) => /^(?:-e|-pe?|--eval|--print)(?:=|$)/.test(flag))) return false;
  // --entry-url may name a data: URL, which has no file path.
  if (typed === import.meta.url) return true;
  if (!import.meta.url.startsWith("file:")) return false;
  const isThisFile = (path: string): boolean => {
    try {
      return realpathSync(path) === realpathSync(fileURLToPath(import.meta.url));
    } catch {
      return false;
    }
  };
  const file = resolve(typed);
  let program = file;
  try {
    program = createRequire(import.meta.url).resolve(file);
  } catch {
    // The typed name stands.
  }
  if (isThisFile(program)) return true;
  // Node makes a typed path absolute, and leaves a URL for --entry-url as it was typed.
  if (file === typed && !/--entry[-_]url/.test(`${process.execArgv} ${process.env.NODE_OPTIONS}`)) return false;
  try {
    return isThisFile(fileURLToPath(new URL(typed, pathToFileURL(`${resolve()}/`))));
  } catch {
    return false;
  }
}

if (startedAsCommand(process.argv[1])) {
  const { code, out } = runStandalone(process.argv.slice(2), (p) => readFileSync(p), Date.now());
  process.stdout.write(`${out}\n`);
  process.exitCode = code;
}
