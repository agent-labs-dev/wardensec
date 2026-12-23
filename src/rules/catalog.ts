import { existsSync, readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { parse as parseYaml } from "yaml";
import { z } from "zod";
import type { EventName, RuleId } from "../model/index.js";
import {
  addIssue,
  EVENT_FAMILIES,
  type EventFamily,
  EventFamily as EventFamilySchema,
  FindingMode,
  Pack,
  RuleId as RuleIdSchema,
  Sev,
  SourceRef,
  sevRank,
  TemplateId,
} from "../model/index.js";
import type { Rule } from "./types.js";

// rules/catalog.yaml: every rule the design names with pack, phase, band and sources; the registry must agree with it
// for every implemented rule (compile-time test), and tools/gen-catalog.ts renders CATALOG.md and the block from it.
export const CatalogPhase = z.union([z.literal(1), z.literal(2), z.literal(3), z.literal("pack")]);
export type CatalogPhase = z.infer<typeof CatalogPhase>;

export const SourceNote = z.enum(["slice", "partial", "predicate"]);

// what a rule, or one of its checks, checks, in one plain sentence the Rules page shows as written.
export const WHAT_MAX = 160;

// Why a sentence is not one plain sentence; empty when it is.
export function sentenceProblems(s: string): string[] {
  const out: string[] = [];
  if (s.length < 12) out.push("shorter than a sentence");
  if (s.length > WHAT_MAX) out.push(`longer than ${String(WHAT_MAX)} characters`);
  if (!/^[A-Z]/.test(s)) out.push("does not start with a capital letter");
  if (!/[A-Za-z0-9)]\.$/.test(s)) out.push("does not end with a full stop");
  if (/[.!?;]\s/.test(s)) out.push("more than one sentence");
  if (/[\r\n\t]/.test(s)) out.push("breaks across lines");
  if (/[`|<>*_#\\]/.test(s)) out.push("carries markup");
  if (/\s{2}/.test(s)) out.push("double space");
  return out;
}

const What = z.string().check((ctx) => {
  for (const p of sentenceProblems(ctx.value)) addIssue(ctx, [], `what: ${p}`);
});

// A check id as a rule declares it (CheckDecl.id): code, never text.
const CheckKey = z.string().regex(/^[A-Za-z][A-Za-z0-9_]{0,63}$/);

const ThresholdKey = z.string().regex(/^[a-z][a-z0-9_]{0,63}$/);
export const ThresholdUnit = z.enum([
  "count",
  "objects",
  "calls",
  "keys",
  "users",
  "bytes",
  "seconds",
  "minutes",
  "hours",
  "days",
]);

// A number a rule compares against: the value its code holds (Rule.thresholds), the unit, the check it belongs to and
// what crossing it means.
const Threshold = z.strictObject({
  value: z.number().positive(),
  unit: ThresholdUnit,
  check: CheckKey.optional(),
  says: What,
});

export const CatalogEntry = z.strictObject({
  id: RuleIdSchema,
  title: z.string().min(1).max(120),
  what: What,
  // One sentence per check the registered rule declares, keyed by its id, in declaration order.
  checks: z.record(CheckKey, What).default({}),
  pack: Pack,
  phase: CatalogPhase,
  milestone: z.enum(["M1", "M2"]).optional(),
  slice: z.boolean().default(false),
  mode: z.array(FindingMode).min(1),
  band: z.tuple([Sev, Sev]),
  sources: z.array(SourceRef).min(1),
  source_notes: z.record(SourceRef, SourceNote).default({}),
  remediation: TemplateId,
  // Templates a sub-finding of the rule may name beside the rule's own (Rule.remediations).
  remediations: z.array(TemplateId).default([]),
  thresholds: z.record(ThresholdKey, Threshold).default({}),
  severity: z.partialRecord(Sev, What).default({}),
  actors: What.optional(),
});
export type CatalogEntry = z.infer<typeof CatalogEntry>;

export const CatalogFile = z
  .strictObject({
    version: z.literal(1),
    rules: z.array(CatalogEntry).min(1),
    // Which rules watch each event family: every family is listed, a family nobody watches yet with no owners.
    event_families: z.record(EventFamilySchema, z.array(RuleIdSchema)).optional(),
  })
  .check((ctx) => {
    const ids = new Set(ctx.value.rules.map((r) => r.id));
    for (const [family, owners] of Object.entries(ctx.value.event_families ?? {})) {
      if (owners.length > 0 && EVENT_FAMILIES[family as EventFamily].length === 0) {
        addIssue(ctx, ["event_families", family], `family ${family} has no names to own`);
      }
      owners.forEach((id, i) => {
        if (!ids.has(id)) addIssue(ctx, ["event_families", family, i], `owner ${id} is not in the catalog`);
        if (owners.indexOf(id) !== i) addIssue(ctx, ["event_families", family, i], `owner ${id} listed twice`);
      });
    }
    const seen = new Set<string>();
    ctx.value.rules.forEach((r, i) => {
      if (seen.has(r.id)) addIssue(ctx, ["rules", i, "id"], `duplicate rule id ${r.id}`);
      seen.add(r.id);
      if (sevRank(r.band[0]) > sevRank(r.band[1])) addIssue(ctx, ["rules", i, "band"], "ceiling below floor");
      const levels = Object.keys(r.severity) as Sev[];
      if (levels.length > 0) {
        for (const sev of levels) {
          if (sevRank(sev) < sevRank(r.band[0]) || sevRank(sev) > sevRank(r.band[1])) {
            addIssue(ctx, ["rules", i, "severity", sev], `severity ${sev} is outside the band`);
          }
        }
        for (const end of r.band) {
          if (!levels.includes(end)) addIssue(ctx, ["rules", i, "severity"], `severity names no condition for ${end}`);
        }
      }
      for (const [name, t] of Object.entries(r.thresholds)) {
        if (t.check !== undefined && !Object.hasOwn(r.checks, t.check)) {
          addIssue(ctx, ["rules", i, "thresholds", name], `threshold on an undeclared check ${t.check}`);
        }
      }
      for (const s of Object.keys(r.source_notes)) {
        if (!r.sources.includes(s)) addIssue(ctx, ["rules", i, "source_notes"], `note on an uncited source ${s}`);
      }
    });
  });
export type CatalogFile = z.infer<typeof CatalogFile>;

// phase 1: 11 modules + 4 posture slices, all core.
export const PHASE1_RULE_IDS: readonly RuleId[] = [
  "V-025",
  "V-001",
  "V-002",
  "V-003",
  "V-004",
  "V-008",
  "V-009",
  "V-010",
  "V-012",
  "V-022",
  "V-041",
  "V-011a",
  "V-013a",
  "V-014a",
  "V-014b",
  "V-015a",
  "V-017a",
  "V-019a",
];

// The yaml sits beside this module under src/; a dist build reaches back to it unless the image copied it.
export function catalogPath(): string {
  const beside = fileURLToPath(new URL("./catalog.yaml", import.meta.url));
  if (existsSync(beside)) return beside;
  return fileURLToPath(new URL("../../src/rules/catalog.yaml", import.meta.url));
}

export function parseCatalog(text: string): CatalogFile {
  return CatalogFile.parse(parseYaml(text, { uniqueKeys: true }));
}

export function loadCatalog(path: string = catalogPath()): CatalogFile {
  return parseCatalog(readFileSync(path, "utf8"));
}

export function catalogEntry(catalog: CatalogFile, id: string): CatalogEntry | undefined {
  return catalog.rules.find((r) => r.id === id);
}

function sameSet(a: readonly string[], b: readonly string[]): boolean {
  const sa = new Set(a);
  const sb = new Set(b);
  return sa.size === sb.size && [...sa].every((x) => sb.has(x));
}

// Where an implemented rule disagrees with its catalog row.
export function catalogMismatches(rule: Rule, entry: CatalogEntry | undefined): string[] {
  if (entry === undefined) return ["not in catalog"];
  const out: string[] = [];
  if (rule.title !== entry.title) out.push("title");
  if (rule.pack !== entry.pack) out.push("pack");
  if (!sameSet(rule.mode, entry.mode)) out.push("mode");
  if (rule.band[0] !== entry.band[0] || rule.band[1] !== entry.band[1]) out.push("band");
  if (!sameSet(rule.sources, entry.sources)) out.push("sources");
  if (rule.remediation !== entry.remediation) out.push("remediation");
  if (!sameSet(rule.remediations ?? [], entry.remediations)) out.push("remediations");
  const declared = (rule.checks ?? []).map((c) => c.id);
  const named = Object.keys(entry.checks);
  if (declared.length !== named.length || declared.some((id, i) => named[i] !== id)) out.push("checks");
  const held = Object.entries(rule.thresholds ?? {});
  if (held.length !== Object.keys(entry.thresholds).length || held.some(([k, v]) => entry.thresholds[k]?.value !== v)) {
    out.push("thresholds");
  }
  return out;
}

// The ATT&CK techniques a rule maps to, from its `sources` (never typed twice): sorted, each once.
export function techniquesOf(entry: Pick<CatalogEntry, "sources">): string[] {
  const out = new Set<string>();
  for (const s of entry.sources) {
    const m = /^attck (T[0-9]{4}(?:\.[0-9]{3})?)$/.exec(s);
    if (m?.[1] !== undefined) out.add(m[1]);
  }
  return [...out].sort();
}

export function phaseIds(catalog: CatalogFile, phase: CatalogPhase): RuleId[] {
  return catalog.rules.filter((r) => r.phase === phase).map((r) => r.id);
}

export function eventWatchUnion(rules: readonly Rule[]): Set<EventName> {
  return new Set(rules.flatMap((r) => r.eventWatch ?? []));
}

// Holds the registered rules' eventWatch to the catalog's family owners.
export function eventWatchGaps(
  rules: readonly Rule[],
  catalog: CatalogFile = loadCatalog(),
): { missing: EventName[]; extra: string[] } {
  const owners = catalog.event_families;
  const phase1 = new Set<string>(catalog.rules.filter((r) => r.phase === 1).map((r) => r.id));
  const registered = new Set<string>(rules.map((r) => r.id));
  const union = eventWatchUnion(rules);
  const missing = new Set<EventName>();
  const extra: string[] = [];
  for (const family of Object.keys(EVENT_FAMILIES) as EventFamily[]) {
    const own = owners?.[family] ?? [];
    if (own.length === 0) continue;
    if (!own.every((id) => phase1.has(id) || registered.has(id))) continue;
    for (const n of EVENT_FAMILIES[family]) if (!union.has(n)) missing.add(n);
  }
  for (const rule of rules) {
    const mine = (Object.keys(EVENT_FAMILIES) as EventFamily[]).filter((f) => owners?.[f]?.includes(rule.id));
    const allowed = new Set<EventName>(mine.flatMap((f) => EVENT_FAMILIES[f]));
    for (const n of new Set(rule.eventWatch ?? [])) if (!allowed.has(n)) extra.push(`${rule.id}: ${n}`);
  }
  return { missing: [...missing].sort(), extra: extra.sort() };
}

const CHECK_PREFIX_ORDER = ["ID", "LG", "DT", "NW", "CP", "PS", "K8", "SC", "CS", "SP", "DR"] as const;

function checkId(source: string): { prefix: string; n: number } | null {
  const m = /^aws ([A-Z][A-Z0-9])-([0-9]{2})$/.exec(source);
  return m?.[1] !== undefined && m[2] !== undefined ? { prefix: m[1], n: Number(m[2]) } : null;
}

const nn = (n: number): string => String(n).padStart(2, "0");

// One prefix in the notation: "LG-01..07" for a single unbroken run of three or more without notes, otherwise
// "ID-01/02/03" with " (note)" after a noted number.
function renderPrefix(prefix: string, entries: readonly { n: number; note?: string }[]): string {
  const sorted = [...entries].sort((a, b) => a.n - b.n);
  const first = sorted[0];
  const last = sorted[sorted.length - 1];
  if (first === undefined || last === undefined) return "";
  const unbroken = last.n - first.n === sorted.length - 1;
  if (sorted.length >= 3 && unbroken && sorted.every((e) => e.note === undefined)) {
    return `${prefix}-${nn(first.n)}..${nn(last.n)}`;
  }
  const list = sorted.map(
    (e, i) => `${i === 0 ? `${prefix}-` : ""}${nn(e.n)}${e.note !== undefined ? ` (${e.note})` : ""}`,
  );
  return list.join("/");
}

// Placement of every cited external check, grouped by phase then prefix.
export function placementSets(catalog: CatalogFile): Map<CatalogPhase, Map<string, { n: number; note?: string }[]>> {
  const out = new Map<CatalogPhase, Map<string, { n: number; note?: string }[]>>();
  for (const r of catalog.rules) {
    for (const s of r.sources) {
      const id = checkId(s);
      if (id === null) continue;
      let byPrefix = out.get(r.phase);
      if (byPrefix === undefined) {
        byPrefix = new Map();
        out.set(r.phase, byPrefix);
      }
      let list = byPrefix.get(id.prefix);
      if (list === undefined) {
        list = [];
        byPrefix.set(id.prefix, list);
      }
      if (list.some((e) => e.n === id.n)) continue;
      const note = r.source_notes[s];
      list.push(note !== undefined ? { n: id.n, note } : { n: id.n });
    }
  }
  return out;
}

/** `Covered (n): …` and `Partly covered (n): …`; a check one rule cites whole is covered. */
export function renderCoverage(catalog: CatalogFile): string[] {
  const whole = new Map<string, { prefix: string; n: number }>();
  const part = new Map<string, { prefix: string; n: number; note: string }>();
  for (const r of catalog.rules) {
    for (const s of r.sources) {
      const id = checkId(s);
      if (id === null) continue;
      const key = `${id.prefix}-${nn(id.n)}`;
      const note = r.source_notes[s];
      if (note === undefined) whole.set(key, id);
      else if (!part.has(key)) part.set(key, { ...id, note });
    }
  }
  for (const key of whole.keys()) part.delete(key);
  const line = (label: string, entries: readonly { prefix: string; n: number; note?: string }[]): string => {
    const groups = CHECK_PREFIX_ORDER.map((p) => entries.filter((e) => e.prefix === p))
      .filter((g) => g.length > 0)
      .map((g) => renderPrefix(g[0]?.prefix ?? "", g));
    return `${label} (${entries.length}): ${groups.join("; ")}.`;
  };
  const out = [line("Covered", [...whole.values()])];
  if (part.size > 0) out.push("", line("Partly covered", [...part.values()]));
  return out;
}

const PHASE_LABEL: Readonly<Record<string, string>> = {
  "1": "Phase 1",
  pack: "Crypto-signing pack",
  "2": "Phase 2",
  "3": "Phase 3",
};

export function renderPlacementBlock(catalog: CatalogFile): string {
  const sets = placementSets(catalog);
  const lines: string[] = [];
  for (const phase of [1, "pack", 2, 3] as const) {
    const byPrefix = sets.get(phase);
    if (byPrefix === undefined) continue;
    const count = [...byPrefix.values()].reduce((n, l) => n + l.length, 0);
    const groups = CHECK_PREFIX_ORDER.filter((p) => byPrefix.has(p)).map((p) => renderPrefix(p, byPrefix.get(p) ?? []));
    lines.push(`${PHASE_LABEL[String(phase)]} (${count}): ${groups.join("; ")}.`);
  }
  return lines.join(" ");
}

// Every check id a-style block names: "ID-01/02/03", "LG-01..07", "DT-01/04".
export function parseCheckIds(text: string): Set<string> {
  const out = new Set<string>();
  const head = /\b([A-Z][A-Z0-9])-([0-9]{2})/g;
  const note = /^\s*\([a-z]+\)/;
  const range = /^\.\.([0-9]{2})/;
  const next = /^\/([0-9]{2})/;
  for (const m of text.matchAll(head)) {
    const prefix = m[1] as string;
    let n = Number(m[2]);
    out.add(`${prefix}-${nn(n)}`);
    let pos = m.index + m[0].length;
    for (;;) {
      const rest = text.slice(pos);
      const noted = note.exec(rest);
      if (noted !== null) {
        pos += noted[0].length;
        continue;
      }
      const r = range.exec(rest);
      if (r !== null) {
        for (let k = n + 1; k <= Number(r[1]); k += 1) out.add(`${prefix}-${nn(k)}`);
        break;
      }
      const s = next.exec(rest);
      if (s === null) break;
      n = Number(s[1]);
      out.add(`${prefix}-${nn(n)}`);
      pos += s[0].length;
    }
  }
  return out;
}

export const GEN_BEGIN = "<!-- gen-catalog:begin -->";
export const GEN_END = "<!-- gen-catalog:end -->";

// Check placement is stored by phase and family so the list remains independent of the catalog it checks.
export function placementText(value: unknown): string {
  const phases = z.record(z.string(), z.record(z.string(), z.array(z.string()))).parse(value);
  return Object.entries(phases)
    .map(([phase, families]) => {
      const groups = Object.entries(families).map(([prefix, runs]) => runs.map((run) => `${prefix}-${run}`).join(", "));
      return `${phase}: ${groups.join("; ")}.`;
    })
    .join(" ");
}

export function docBlock(docText: string): string | null {
  const a = docText.indexOf(GEN_BEGIN);
  const b = docText.indexOf(GEN_END);
  if (a < 0 || b < 0 || b < a) return null;
  return docText.slice(a + GEN_BEGIN.length, b).trim();
}

export interface PlacementCheck {
  doc_block: string | null;
  rendered: string;
  matches: boolean;
  // Named by the doc, cited by no rule.
  uncited: string[];
  // Cited by a rule, absent from the doc.
  unplaced: string[];
}

export function placementCheck(docText: string, catalog: CatalogFile): PlacementCheck {
  const rendered = renderPlacementBlock(catalog);
  const block = docBlock(docText);
  const docIds = block === null ? new Set<string>() : parseCheckIds(block);
  const cited = parseCheckIds(rendered);
  return {
    doc_block: block,
    rendered,
    matches: block !== null && block === rendered,
    uncited: [...docIds].filter((id) => !cited.has(id)).sort(),
    unplaced: [...cited].filter((id) => !docIds.has(id)).sort(),
  };
}

const INTERNAL_SOURCE = /^(?:aws [A-Z][A-Z0-9]-[0-9]{2}|[HG][0-9]+)$/;

/** Public standard references a reader can look up (CIS, ATT&CK and similar). */
export function isPublicSource(source: string): boolean {
  return !INTERNAL_SOURCE.test(source);
}

export function renderCatalogMd(catalog: CatalogFile, registry: readonly Rule[]): string {
  // Every rule the catalog lists runs: a catalog row with no registered rule is a build error, not a "no" column.
  const implemented = new Set<string>(registry.map((r) => r.id));
  const missing = catalog.rules.filter((r) => !implemented.has(r.id)).map((r) => r.id);
  if (missing.length > 0) throw new Error(`catalog rules with no registered rule: ${missing.join(", ")}`);
  const rows = catalog.rules.map((r) => {
    const sources = r.sources.filter(isPublicSource).join(", ") || "-";
    return `| ${r.id} | ${r.title} | ${r.what} | ${r.pack} | ${r.mode.join("+")} | ${r.band[0]}–${r.band[1]} | ${sources} | ${r.remediation} |`;
  });
  const details = catalog.rules.flatMap((r) => {
    const clauses = [
      ...Object.values(r.severity),
      ...(r.actors === undefined ? [] : [r.actors]),
      ...Object.values(r.thresholds).map((t) => `${t.value} ${t.unit}. ${t.says}`),
    ];
    return clauses.length === 0 ? [] : [`### ${r.id} · ${r.title}`, "", ...clauses.map((text) => `- ${text}`), ""];
  });
  return [
    "# Rule catalog",
    "",
    "Generated from the rule catalog; do not edit.",
    "",
    "| Rule | Title | What it checks | Pack | Mode | Band | Sources | Template |",
    "|---|---|---|---|---|---|---|---|",
    ...rows,
    "",
    ...(details.length === 0 ? [] : ["## Rule conditions", "", ...details]),
  ].join("\n");
}

export function catalogClaimFields(row: CatalogEntry): Record<string, string> {
  const claims: Record<string, string> = { what: row.what };
  for (const [key, text] of Object.entries(row.checks)) claims[`checks.${key}`] = text;
  for (const [key, text] of Object.entries(row.severity)) claims[`severity.${key}`] = text;
  for (const [key, t] of Object.entries(row.thresholds)) claims[`thresholds.${key}`] = t.says;
  if (row.actors) claims.actors = row.actors;
  return Object.fromEntries(Object.entries(claims).map(([key, text]) => [`${row.id}.${key}`, text]));
}
