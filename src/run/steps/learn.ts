import { type LearnOutput, learn } from "../../baseline/learn.js";
import { rollAggregates } from "../../diff/aggregates.js";
import type { KeyedHash, Tid } from "../../model/index.js";
import { errorInfo } from "../../obs/errors.js";
import { logId } from "../../obs/fields.js";
import { recordSyncObservations, withoutSyncObservations } from "../../rules/core/secret-sync.js";
import { compositionOf, degrade, type LearnedWrites } from "../composition.js";
import { fenced } from "../freeze.js";
import type { RunArtifacts, Stage, StepContext } from "../lifecycle.js";

// The learn step: after the seal and after late meta, roll today into the behaviour baseline minus everything the run
// accused (src/baseline/learn.ts), and write what it kept out: runs/<run_id>.excluded.json once, and the day's union to
// aggregates/excluded.json, bound in trusted_state as `excluded_index`.

export const LEARN_FAILED = "LEARN_FAILED" as const;
export const EXCLUDED_WRITE_FAILED = "EXCLUDED_WRITE_FAILED" as const;

export function stage(): Stage {
  return fenced(learnStage());
}

function learnStage(): Stage {
  return async (ctx: StepContext, a: RunArtifacts) => {
    const c = compositionOf(a);
    const now = ctx.run.clock.now();
    const date = new Date(now).toISOString().slice(0, 10);
    const base = {
      ...(c.previousHistory ? { previousHistory: c.previousHistory } : {}),
      previous: c.syncAggregatesBound === true ? c.previousAggregates : withoutSyncObservations(c.previousAggregates),
      date,
      events: a.events,
      receipts: a.receipts,
      fingerprintKeyId: c.policy.keyring.keyId,
      ...(c.rekey === undefined ? {} : { rekey: c.rekey }),
      scopes: c.eventScopes,
    };
    let out: LearnOutput;
    try {
      out = learn({
        ...base,
        run_id: ctx.run.run_id,
        now_ms: now,
        findings: a.findings,
        prior_index: c.excludedPrior,
        accepts: c.authority?.state.intel_records?.baseline_accepts ?? [],
        hash_tid: (t: Tid) => c.policy.keyring.hash(t),
        prior_unread: c.excludedUnread,
      });
    } catch (e) {
      ctx.log.error("learn.failed", { code: LEARN_FAILED, error: errorInfo(e) });
      c.roll = rollAggregates({ ...base, teach: () => "none" });
      degrade(c, "DEGRADED", LEARN_FAILED);
      return { state: "DEGRADED" };
    }
    c.roll = out.roll;
    ctx.log.info("learn.finished", {
      events_excluded: out.events_excluded,
      events_released: out.events_released,
      saturated: out.saturated,
      excluded_tids: out.excluded.tids_h.length,
      excluded_lineage: out.excluded.lineage_h.length,
      day_runs: out.index.runs.length,
    });
    const store = c.store;
    if (store === null || ctx.run.config.config.scan.profile !== "full") return {};
    try {
      let object: LearnedWrites["object"] | null = null;
      await store.putExcluded(ctx.run.run_id, out.excluded, (o, outcome) => {
        object = { ...o, bucket: "state", refused: outcome === "refused" };
      });
      const put = await store.putExcludedIndex(out.index);
      const written = object as LearnedWrites["object"] | null;
      if (written === null) throw new Error("the exclusion file's write settled nothing");
      if (!out.saturated && !c.excludedUnread && put.version_id !== null) {
        const blocked = new Set<string>();
        const keys = new Set<KeyedHash>();
        const events = new Map(a.events.map((e) => [e.tid as string, e]));
        for (const f of a.findings) {
          if (f.severity.assigned !== "critical" && f.severity.assigned !== "high") continue;
          // Unknown sync volume alone cannot establish misuse or prevent recording an observation: a sync that both
          // checks file every day would otherwise never be measured.
          if (
            f.rule_id === "V-018" &&
            (f.facts.code === "SECRET_BURST" || f.facts.code === "SECRET_SWEEP_NEW") &&
            f.facts.sync_context === "unknown" &&
            f.facts.hostile_source !== true &&
            f.facts.outside_org !== true &&
            f.facts.by_root !== true
          )
            continue;
          for (const cite of f.evidence) {
            blocked.add(cite.ref);
            const key = events.get(cite.ref)?.principal.access_key_h;
            if (key !== undefined) keys.add(key);
          }
        }
        recordSyncObservations(
          {
            events: a.events,
            windows: c.eventScopes,
            receipts: a.receipts,
            identityReceipts: a.receipts,
            roles: a.evidence.filter((r) => r.kind === "iam.role"),
          },
          out.roll.aggregates,
          date,
          now,
          (e) => blocked.has(e.tid) || (e.principal.access_key_h !== undefined && keys.has(e.principal.access_key_h)),
        );
      }
      c.learned = {
        object: written,
        index_binding:
          put.version_id === null ? null : { key: put.key, version_id: put.version_id, sha256: put.sha256 },
      };
      if (put.version_id === null) {
        ctx.log.error("state.trusted.unversioned", {
          step: "excluded_index",
          run_id: logId("run_id", ctx.run.run_id),
        });
      }
      return {};
    } catch (e) {
      ctx.log.error("learn.failed", { code: EXCLUDED_WRITE_FAILED, error: errorInfo(e) });
      // What this run kept could not be recorded, so a re-run today could not keep it: today teaches nothing.
      c.roll = rollAggregates({ ...base, teach: () => "none" });
      degrade(c, "DEGRADED", EXCLUDED_WRITE_FAILED);
      return { state: "DEGRADED" };
    }
  };
}
