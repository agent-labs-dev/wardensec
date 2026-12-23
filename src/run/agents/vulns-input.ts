import type { Advisory } from "../../advisories/format.js";
import { identityOf } from "../../advisories/format.js";
import { type FixMatchInput, fixSpecOf } from "../../agent/jobs/vulns.js";
import type { EvidenceStore } from "../../intel/store.js";
import { AgentsResult } from "../../model/agents-result.js";
import { stateKeys } from "../../model/manifest.js";
import type { RunId } from "../../model/primitives.js";
import type { KeyedHasher } from "../../normalise/handles.js";
import type { LedgerWindow } from "../../state/ledger.js";
import type { StateStore } from "../../state/s3.js";
import { platformOfMatch } from "../../vulns/open.js";
import { rankedUnits, unitCardId } from "../../vulns/page-model.js";
import type { Composition } from "../composition.js";
import { scanReadPass } from "../scan-read.js";
import { packageKeyOf } from "../vulns-view.js";
import type { AgentsVulnInput, AgentsVulnUnit } from "./step.js";

// what the agents step is handed of the run's vulnerabilities.

/** The run's units as the agents step reads them; undefined when the run built no view. */
export function agentsVulnUnits(
  c: Pick<Composition, "vulns" | "vulnsOpen" | "vulnAdvisories" | "packages" | "platforms" | "keyed">,
  store: EvidenceStore,
  now_ms: number,
): AgentsVulnUnit[] | undefined {
  if (c.vulns === null) return undefined;
  const handleOf = resourceHandles(store, c.keyed);
  const pkgByKey = new Map(c.packages.map((p) => [p.key, p]));
  return rankedUnits(c.vulns.items, c.vulnsOpen).units.map((u) => {
    const head = u.matches[0]?.match;
    const resource = head === undefined ? undefined : handleOf(head.resource);
    const eids = c.vulns?.items.filter((i) => u.matches.some((m) => m.match === i.match)).map((i) => i.eid) ?? [];
    const inputs: FixMatchInput<Advisory["affects"][number]["target"]>[] = u.matches.map(({ match: m }) => {
      const pkg = m.source === "platform" ? undefined : pkgByKey.get(packageKeyOf(m, c.packages) ?? "");
      const row = m.source === "platform" ? platformOfMatch(m, c.platforms) : undefined;
      return {
        identity: m.identity,
        target: m.target,
        ...(m.installed === undefined ? {} : { installed: m.installed }),
        ...(m.fixed === undefined ? {} : { fixed: m.fixed }),
        resource: m.resource,
        advisory: c.vulnAdvisories.get(m.advisory),
        ...(pkg === undefined ? {} : { package: { ecosystem: pkg.purl.ecosystem, name: pkg.purl.name } }),
        ...(row === undefined ? {} : { platform: row.name }),
      };
    });
    return {
      ref: {
        key: u.key,
        band: u.band,
        // The workload's handle when the store knows it; else the record the match cites, which the store holds.
        resource: resource ?? eids[0] ?? "",
      },
      id: unitCardId(u.key),
      eids,
      fix: fixSpecOf(u.kind, inputs, now_ms, (t) => identityOf(t)),
    };
  });
}

// A raw resource string to the store's handle for it, through its keyed hash; undefined when the store has none.
function resourceHandles(store: EvidenceStore, keyed: KeyedHasher): (resource: string) => string | undefined {
  const byHash = new Map<string, string>();
  for (const [handle, hash] of store.handles.entries()) if (handle.startsWith("res-")) byHash.set(hash, handle);
  return (resource) => byHash.get(keyed(resource));
}

/**
 * The looks today's earlier runs made, from their own agents records. Any record that cannot be read makes the count
 * unknown (NaN), and an unknown count makes no looks: the spend is bounded, never guessed.
 */
export async function vulnLooksToday(
  store: Pick<StateStore, "getJson" | "scope">,
  window: LedgerWindow,
  own: RunId,
): Promise<number> {
  if (!window.complete) return Number.NaN;
  let n = 0;
  for (const r of window.records) {
    if (r.record.run_id === own) continue;
    try {
      const result = await scanReadPass("agents_reads", () =>
        store.getJson(AgentsResult, stateKeys.agentRun(store.scope, r.record.run_id as RunId)),
      );
      n += result?.vuln_checks?.length ?? 0;
    } catch {
      return Number.NaN;
    }
  }
  return n;
}

export function agentsVulnInput(units: AgentsVulnUnit[] | undefined, done_today: number): AgentsVulnInput | undefined {
  return units === undefined ? undefined : { units, done_today };
}
