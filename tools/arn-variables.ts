import {
  asDocument,
  isObj,
  loadSources,
  type Obj,
  policyDocuments,
  policyFiles,
  renderings,
  TEMPLATE_DIRS,
} from "./policy-sources.js";

// IAM takes a policy variable only in an ARN's resource part, after the fifth colon. One in the Region field failed the
// four Defend action policies with "The policy failed legacy parsing", and Access Analyzer does not report
// it, so this offline check is the gate: tools/check-iam-size.ts runs it in CI and tools/policy-arns.test.ts holds it.

const FIELDS = ["partition", "service", "Region", "account"] as const;

/** Why `arn` carries a policy variable outside its resource part, or null. */
export function variableFault(arn: string): string | null {
  const parts = arn.split(":");
  if (parts[0] !== "arn" || parts.length < 6) return null;
  for (const [i, field] of FIELDS.entries()) {
    if ((parts[i + 1] ?? "").includes("${"))
      return `a policy variable in the ${field} field, which IAM refuses ("failed legacy parsing"): ${arn}`;
  }
  return null;
}

/** Every Resource and NotResource entry of a document, as text. */
export function resourceEntries(doc: Obj): string[] {
  const statements = Array.isArray(doc.Statement) ? doc.Statement : doc.Statement === undefined ? [] : [doc.Statement];
  const out: string[] = [];
  for (const st of statements) {
    if (!isObj(st)) continue;
    for (const key of ["Resource", "NotResource"]) {
      const v = st[key];
      if (v === undefined) continue;
      for (const e of Array.isArray(v) ? v : [v]) out.push(typeof e === "string" ? e : JSON.stringify(e));
    }
  }
  return out;
}

/** Every rendered document of every template and policy file, with where it is. */
export function renderedDocuments(dirs: readonly string[] = TEMPLATE_DIRS): { where: string; doc: Obj }[] {
  const out: { where: string; doc: Obj }[] = [];
  for (const s of loadSources(dirs)) {
    for (const d of policyDocuments(s)) {
      for (const v of renderings(s, d.raw).values) {
        const doc = asDocument(v);
        if (doc !== null) out.push({ where: d.where, doc });
      }
    }
  }
  for (const f of policyFiles(dirs)) out.push({ where: f.name, doc: f.doc });
  return out;
}

/** One line per ARN, in any shipped document, that holds a policy variable before its resource part. */
export function arnVariableIssues(docs = renderedDocuments()): string[] {
  const out = new Set<string>();
  for (const { where, doc } of docs) {
    for (const arn of resourceEntries(doc)) {
      const fault = variableFault(arn);
      if (fault !== null) out.add(`${where}: ${fault}`);
    }
  }
  return [...out];
}
