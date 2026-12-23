// The stand-alone wd.proof/1 verifier: node standalone.js <file.wdproof> [--at <RFC 3339 UTC>]. Its import closure is
// verify.ts, standard.ts, statement.ts and the kernel's strictjson.ts, which import only node:crypto, so the open-core
// export ships those five files alone. Prints one JSON verdict line with the Proof Standard version the statement meets
// or the reason it does not; exits 0 when the file verifies (a reference run verifies), 1 when refused, 2 on usage.

import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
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

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const { code, out } = runStandalone(process.argv.slice(2), (p) => readFileSync(p), Date.now());
  process.stdout.write(`${out}\n`);
  process.exitCode = code;
}
