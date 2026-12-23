// The four answers for one advisory id across the running resources, as the advisory page lists them.

import type { AdvisoryAnswers, AnswerKind, AnswerLine, AnswerWhy } from "../console/model/vuln-detail.js";
import { ANSWER_KINDS } from "../console/model/vuln-detail.js";
import type { LongTailKind } from "../console/model/vulns.js";
import { knowledgeStates, type ResourceReads } from "./knowledge.js";
import { type Answer, answerFor } from "./match/answers.js";
import type { ResourceInventory, VulnMatch } from "./match/index.js";
import type { FeedRecord } from "./match/osv.js";
import { isEcosystem } from "./purl.js";

export interface AnswerResource {
  readonly inventory: ResourceInventory;
  readonly reads: ResourceReads;
  /** Warden's handle for it. */
  readonly handle: string;
  /** The name the estate wrote. */
  readonly name: string;
  readonly kind: LongTailKind;
}

/** The kind of software an advisory is about, from the first identity that names a purl ecosystem. */
export function advisoryEcosystem(records: readonly FeedRecord[]): string | null {
  for (const r of records) {
    const id = r.identity;
    if (!id.startsWith("purl:pkg:")) continue;
    const slash = id.indexOf("/");
    const t = slash === -1 ? "" : id.slice(9, slash);
    if (isEcosystem(t)) return t;
  }
  return null;
}

function whyOf(a: Answer, ecosystem: string | null, via: "ssm" | null): AnswerWhy {
  switch (a.answer) {
    case "affected":
      return a.by === "scanner"
        ? { kind: "affected", by: "scanner", confidence: "confirmed" }
        : { kind: "affected", by: "match", confidence: a.confidence };
    case "not_affected":
      return { kind: "not_affected", by: a.by, narrowed: a.narrowed ?? null };
    case "scanner_reports_none":
      return { kind: "scanner_reports_none", source: a.source };
    case "could_not_tell":
      return { kind: "could_not_tell", reason: a.reason, ecosystem, via };
  }
}

const byHandle = (a: AnswerLine, b: AnswerLine): number =>
  a.handle < b.handle ? -1 : a.handle > b.handle ? 1 : a.name < b.name ? -1 : a.name > b.name ? 1 : 0;

/** Every resource's answer for `id`, in four lists. */
export function computeAnswers(
  id: string,
  resources: readonly AnswerResource[],
  matches: readonly VulnMatch[],
  findings: ReadonlyMap<string, ReadonlySet<string>>,
  records: readonly FeedRecord[],
): AdvisoryAnswers {
  const mine = records.filter((r) => r.advisory.id === id);
  const ecosystem = advisoryEcosystem(mine);
  const lists: Record<AnswerKind, AnswerLine[]> = {
    affected: [],
    not_affected: [],
    scanner_reports_none: [],
    could_not_tell: [],
  };
  const known = knowledgeStates(resources.map((r) => r.reads));
  for (const r of resources) {
    const knowledge = known.find((k) => k.resource === r.inventory.resource);
    if (knowledge === undefined) continue;
    const a = answerFor(id, {
      resource: r.inventory,
      knowledge,
      reads: r.reads,
      matches: matches.filter((m) => m.resource === r.inventory.resource),
      findings: findings.get(r.inventory.resource) ?? new Set<string>(),
      records: mine,
    });
    lists[a.answer].push({
      handle: r.handle,
      name: r.name,
      kind: r.kind,
      why: whyOf(a, ecosystem, r.reads.ssm?.read === "complete" ? "ssm" : null),
    });
  }
  for (const k of ANSWER_KINDS) lists[k].sort(byHandle);
  return { state: "computed", lists };
}
