// The self-play ratchet.
import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { sevRank } from "../../src/model/index.js";
import type { VariantFinding } from "../../src/selfplay/play.js";
import { play, type RatchetEntry, readScore, renderScore, type Score } from "../../src/selfplay/score.js";

export const SCORE_PATH = "tools/selfplay-score.json";
export const ROOT = fileURLToPath(new URL("../../", import.meta.url));

export interface Drop {
  // The technique, benign generator or "control-day" the drop belongs to; "ratchet" for a removed entry.
  technique: string;
  what: string;
}

const owner = (variantId: string): string => variantId.slice(0, variantId.indexOf("."));
const same = (a: RatchetEntry, b: RatchetEntry): boolean =>
  a.technique === b.technique && a.reason === b.reason && a.reviewer === b.reviewer;

/** Every number of `current` that fell below `parent`'s, whether excused or not. */
export function drops(parent: Score, current: Score): Drop[] {
  const out: Drop[] = [];
  for (const [t, p] of Object.entries(parent.techniques)) {
    const c = current.techniques[t];
    if (c === undefined) out.push({ technique: t, what: "technique removed" });
    else if (c.recall < p.recall) out.push({ technique: t, what: `recall ${p.recall} -> ${c.recall}` });
  }
  for (const [v, hits] of Object.entries(parent.variants)) {
    const now = current.variants[v];
    if (now === undefined) out.push({ technique: owner(v), what: `variant ${v} removed` });
    else for (const h of hits) if (!now.includes(h)) out.push({ technique: owner(v), what: `${v} no longer: ${h}` });
  }
  // A check that still fires at a lower severity than it did: the best it reaches on the variant is what counts.
  const best = (findings: readonly VariantFinding[], check: string): number =>
    Math.max(-1, ...findings.filter((f) => f.check === check).map((f) => sevRank(f.severity)));
  for (const [v, findings] of Object.entries(parent.variant_findings ?? {})) {
    const now = current.variant_findings?.[v];
    for (const check of new Set(findings.map((f) => f.check))) {
      const held = best(now ?? [], check);
      // One that is gone altogether is named above.
      if (now === undefined || (held >= 0 && held < best(findings, check)))
        out.push({ technique: owner(v), what: `${v} severity fell: ${check}` });
    }
  }
  for (const [b, fps] of Object.entries(parent.benign)) {
    const now = current.benign[b];
    if (now === undefined) out.push({ technique: owner(b), what: `benign variant ${b} removed` });
    else
      for (const f of now) if (!fps.includes(f)) out.push({ technique: owner(b), what: `${b} false positive: ${f}` });
  }
  // The vulnerability precision corpus: recall, precision and the share of questions answered as the design says never
  // fall, and a case that passed keeps passing.
  if (parent.vulns !== undefined) {
    const now = current.vulns;
    if (now === undefined) out.push({ technique: "vulns", what: "the vulnerability corpus score removed" });
    else {
      if (now.recall < parent.vulns.recall)
        out.push({ technique: "vulns", what: `recall ${parent.vulns.recall} -> ${now.recall}` });
      if (now.precision < parent.vulns.precision) {
        out.push({ technique: "vulns", what: `precision ${parent.vulns.precision} -> ${now.precision}` });
      }
      if (now.passed / Math.max(1, now.expectations) < parent.vulns.passed / Math.max(1, parent.vulns.expectations)) {
        out.push({
          technique: "vulns",
          what: `answers as designed ${parent.vulns.passed}/${parent.vulns.expectations} -> ${now.passed}/${now.expectations}`,
        });
      }
      for (const [id, r] of Object.entries(parent.vulns.results)) {
        const n = now.results[id];
        if (n === undefined) out.push({ technique: "vulns", what: `case ${id} removed` });
        else if (r === "pass" && n !== "pass") out.push({ technique: "vulns", what: `case ${id} no longer passes` });
      }
    }
  }
  for (const o of current.control_day_open) {
    if (!parent.control_day_open.includes(o)) out.push({ technique: "control-day", what: `quiet day opens: ${o}` });
  }
  for (const r of parent.ratchet) {
    if (!current.ratchet.some((x) => same(x, r)))
      out.push({ technique: "ratchet", what: `entry for ${r.technique} removed` });
  }
  return out;
}

/** The drops no ratchet entry added in this commit excuses. A removed ratchet entry is never excused. */
export function unexcused(parent: Score, current: Score): Drop[] {
  const added = current.ratchet.filter((r) => !parent.ratchet.some((p) => same(p, r)));
  const ok = new Set(added.filter((r) => r.reason.trim() !== "" && r.reviewer.trim() !== "").map((r) => r.technique));
  return drops(parent, current).filter((d) => d.technique === "ratchet" || !ok.has(d.technique));
}

// `git` runs one git command in the repository and answers its stdout, or null when it fails (the test supplies it:
// this module runs no process).
export type Git = (args: string[]) => string | null;

// The branches a build is cut from, in the order the ratchet looks for one.
export const MAIN_REFS = ["main", "origin/main"] as const;

/**
 * The reference score every number is held to: a fixed point, never the previous commit, so a drop committed early on a
 * branch cannot become the bar for the commits after it.
 */
export function parentScore(working: string, git: Git): Score | null {
  const headId = git(["rev-parse", "--verify", "HEAD"])?.trim();
  if (headId === undefined) throw new Error("self-play ratchet: no git history to read");
  let base: string | undefined;
  for (const ref of MAIN_REFS) {
    base = git(["merge-base", "HEAD", ref])?.trim();
    if (base !== undefined && base !== "") break;
  }
  if (base === undefined || base === "") {
    throw new Error("self-play ratchet: no main branch to measure against (fetch main)");
  }
  if (base !== headId) {
    const atBase = git(["show", `${base}:${SCORE_PATH}`]);
    return atBase === null ? null : readScore(atBase);
  }
  const head = git(["show", `HEAD:${SCORE_PATH}`]);
  if (head !== null && head !== working) return readScore(head);
  if (git(["rev-parse", "--verify", "HEAD^"]) === null) {
    if (head === null) return null;
    // A full clone whose HEAD has no parent is at the repository's first commit: its own score is the baseline.
    if (git(["rev-parse", "--is-shallow-repository"])?.trim() === "false") return readScore(head);
    throw new Error("self-play ratchet: the parent commit is not in this clone (fetch its history)");
  }
  const parent = git(["show", `HEAD^:${SCORE_PATH}`]);
  return parent === null ? null : readScore(parent);
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const path = resolve(ROOT, SCORE_PATH);
  let ratchet: RatchetEntry[] = [];
  try {
    ratchet = readScore(readFileSync(path, "utf8")).ratchet;
  } catch {
    ratchet = [];
  }
  void play(ratchet).then(({ score }) => {
    const text = renderScore(score);
    if (process.argv.includes("--write")) writeFileSync(path, text);
    else process.stdout.write(text);
  });
}
