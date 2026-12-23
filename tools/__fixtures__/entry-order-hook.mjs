// The module hook tools/entry-order.test.ts loads each entry module under.
//
// It records the order in which modules start to evaluate, so the test can see whether any third-party module ran
// before intrinsics.ts captured its references. It uses Node's own synchronous hooks and Node's own type stripping,
// so the harness itself loads no package: nothing it brings can run before the entry's first import.
//
// What it changes, and why:
//   - Every TypeScript file under the repository is stripped of its types (the same erasure tsc does under
//     verbatimModuleSyntax: `import type` goes, an import whose names are all types stays as a bare import). A
//     relative ".js" specifier resolves to the ".ts" source beside it, as tsc's output does.
//   - Every evaluated module gets one line at the start of its body that appends a record. A slot module (the
//     entry's reserved first imports) also gets one at the end of its body, so "captured" means after its last
//     statement ran.
//   - The entry module itself is replaced by its own import list, in its own order, and nothing else. ES module
//     evaluation order follows the import declarations, not the body, so the order is unchanged; the entry's body
//     (the command dispatch) never runs.
//
// Inputs come from the environment: WARDEN_ENTRY_ORDER_ENTRY (the entry's file URL), _IMPORTS (a JSON list of
// its run-time import specifiers in source order), _SLOTS (a JSON list of slot file URLs) and _OUT (where to write
// the record, as JSON, when the process exits).

import { readFileSync, writeFileSync } from "node:fs";
import { registerHooks, stripTypeScriptTypes } from "node:module";
import { fileURLToPath } from "node:url";

const RECORD = Symbol.for("wardensec.entry-order");
const record = [];
globalThis[RECORD] = record;

const entry = process.env.WARDEN_ENTRY_ORDER_ENTRY ?? "";
const imports = JSON.parse(process.env.WARDEN_ENTRY_ORDER_IMPORTS ?? "[]");
const slots = new Set(JSON.parse(process.env.WARDEN_ENTRY_ORDER_SLOTS ?? "[]"));
const out = process.env.WARDEN_ENTRY_ORDER_OUT ?? "";

process.on("exit", () => {
  if (out !== "") writeFileSync(out, JSON.stringify(record));
});

const mark = (url, at) => `globalThis[Symbol.for("wardensec.entry-order")].push(${JSON.stringify({ url, at })});\n`;

// Where a CommonJS body may take a new first statement without losing a "use strict" directive: after an optional
// shebang, leading comments and whitespace, and the directive itself.
function afterPrologue(text) {
  let i = 0;
  if (text.startsWith("#!")) i = text.indexOf("\n") === -1 ? text.length : text.indexOf("\n") + 1;
  for (;;) {
    const rest = text.slice(i);
    const space = /^\s+/.exec(rest);
    if (space !== null) {
      i += space[0].length;
      continue;
    }
    if (rest.startsWith("//")) {
      const nl = rest.indexOf("\n");
      i += nl === -1 ? rest.length : nl + 1;
      continue;
    }
    if (rest.startsWith("/*")) {
      const close = rest.indexOf("*/");
      i += close === -1 ? rest.length : close + 2;
      continue;
    }
    break;
  }
  const directive = /^(['"])use strict\1[ \t]*;?/.exec(text.slice(i));
  return directive === null ? i : i + directive[0].length;
}

registerHooks({
  resolve(specifier, context, nextResolve) {
    try {
      return nextResolve(specifier, context);
    } catch (error) {
      const fromTs = context.parentURL?.endsWith(".ts") === true;
      const relative = specifier.startsWith("./") || specifier.startsWith("../");
      if (fromTs && relative && specifier.endsWith(".js")) {
        return nextResolve(`${specifier.slice(0, -3)}.ts`, context);
      }
      throw error;
    }
  },
  load(url, context, nextLoad) {
    if (url === entry) {
      const source = imports.map((spec) => `import ${JSON.stringify(spec)};\n`).join("");
      return { format: "module", source, shortCircuit: true };
    }
    if (url.startsWith("file:") && url.endsWith(".ts")) {
      const ts = readFileSync(fileURLToPath(url), "utf8");
      const js = stripTypeScriptTypes(ts, { mode: "transform", sourceUrl: url });
      const end = slots.has(url) ? `\n${mark(url, "end")}` : "";
      return { format: "module", source: `${mark(url, "start")}${js}${end}`, shortCircuit: true };
    }
    const loaded = nextLoad(url, context);
    if (!url.includes("/node_modules/")) return loaded;
    if (loaded.format !== "module" && loaded.format !== "commonjs") return loaded;
    const text = loaded.source == null ? readFileSync(fileURLToPath(url), "utf8") : String(loaded.source);
    const at = loaded.format === "commonjs" ? afterPrologue(text) : text.startsWith("#!") ? afterPrologue(text) : 0;
    return { ...loaded, source: `${text.slice(0, at)}\n${mark(url, "start")}${text.slice(at)}` };
  },
});
