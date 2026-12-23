import { escHtml } from "../../render/escape.js";
import { readFailures } from "../words/read-failures.js";
export function samplePathForTemplate(template: string, runId: string, findingId: string): string {
  if (template === "/vulnerabilities/long-tail") return "/vulnerabilities/long-tail.json";
  const params: Readonly<Record<string, string>> = {
    ":id":
      template.startsWith("/f/") || template.startsWith("/findings/")
        ? findingId.slice(2)
        : template === "/rules/:id/edit"
          ? "CR-001"
          : template.startsWith("/rules/")
            ? "V-001"
            : template.startsWith("/defend/orders/template/")
              ? "T1-sample"
              : template.startsWith("/runbooks/")
                ? "R-01"
                : template.startsWith("/vulnerabilities/")
                  ? "CVE-2026-0001"
                  : "01M7SYJETSASMSJVKWVV4YX001",
    ":run_id": runId,
    ":case_id": "a".repeat(64),
    ":case": "a".repeat(64),
    ":stage": "contain",
    ":section": "parameters",
    ":key": "scan.interval_seconds",
    ":seq": "1",
    ":act": "a".repeat(12),
    ":plan": "01M7SYJETSASMSJVKWVV4YX001",
    ":order": "b".repeat(64),
    ":handle": "res-1234",
    ":kind": "policy.set",
    ":ref": "deadbeef",
  };
  const resolved = template.replace(/:[a-z_]+/g, (token) => {
    const value = params[token];
    if (value === undefined) throw new Error(`unmapped route param ${token} in ${template}`);
    return value;
  });
  return resolved;
}
// Capture complete values, not just endings. A correct explanation followed
// by some other read's action cannot pass by its two parts independently.
export function captureDiagnostics() {
  const issued = new Set<string>();
  const originals = Object.entries(readFailures);
  for (const [key, make] of originals)
    Reflect.set(readFailures, key, (...args: unknown[]) => {
      const words = Reflect.apply(make, undefined, args) as string;
      issued.add(escHtml(words));
      return words;
    });
  return {
    issued,
    restore: () => {
      for (const [key, make] of originals) Reflect.set(readFailures, key, make);
    },
  };
}
