import { EvidenceKind } from "../../model/evidence.js";
import { rulesForPacks } from "../../rules/index.js";
import { ORG_MEMBERSHIP_KINDS } from "../../rules/shared/org.js";
import type { Rule } from "../../rules/types.js";
import { readHeldState } from "../../state/held.js";
import { rulesStage } from "../analyse.js";
import { compositionOf, degrade, hasComposition } from "../composition.js";
import { worstState } from "../exit.js";
import { sealedAtEnd } from "../freeze.js";
import type { RunArtifacts, Stage, StepContext } from "../lifecycle.js";
import { absentReadReceipt, failedReadReceipt, recordReadReceipt, scanRead } from "../scan-read.js";
import { overlayEvidence, readTickRecords, type TickOverlayRead } from "../tick-records.js";
import { refineVulnView } from "../vulns-view.js";
import type { StageDeps } from "./common.js";

// Step 7: the rule engine, the correlator and the policy (run/analyse.ts), then the freeze seal and the rules-only
// checkpoint (run/freeze.ts).
export function stage(deps: StageDeps = {}): Stage {
  // the adopted vendor pack's stocked source (src/run/vendor-pack.ts), read before the rules run.
  const rules = rulesStage(deps.vendorPacks);
  return sealedAtEnd(async (ctx, a) => {
    const overlayUnread = await readHeld(ctx, a);
    // the vulnerability view, rebuilt with the graph's answer before the rules read it.
    if (hasComposition(a)) refineVulnView(ctx, a);
    const outcome = await rules(ctx, a);
    return overlayUnread ? { ...outcome, state: worstState(outcome.state ?? "COMPLETE", "PARTIAL") } : outcome;
  });
}

// Every kind a check of these rules names in its snapshot needs.
export function heldKinds(rules: readonly Rule[]): Set<EvidenceKind> {
  return new Set(rules.flatMap((r) => (r.checks ?? []).flatMap((c) => c.snapshot_needs?.kinds ?? [])));
}

// Every kind a state-mode rule reads: what the tick's pass and a log run's tick overlay hold of the full run's
// snapshot.
export function stateKinds(rules: readonly Rule[]): Set<EvidenceKind> {
  return new Set(
    rules
      .filter((r) => r.mode.includes("state"))
      .flatMap((r) => r.needs.filter((n): n is EvidenceKind => EvidenceKind.safeParse(n).success)),
  );
}

// Intelligence 3.17 snapshot needs: an hourly check that also needs state reads the newest chained full run's snapshot,
// at the bytes that run sealed (state/held.ts). Only a `log` run does, and only when a rule it runs has such a check.
export async function readHeld(ctx: StepContext, a: RunArtifacts): Promise<boolean> {
  const config = ctx.run.config;
  if (config.config.scan.profile !== "log") return false;
  const kinds = heldKinds(rulesForPacks(config.policy.rules.packs));
  if (kinds.size === 0) return false;
  const c = compositionOf(a);
  const store = c.consoleStore ?? c.store;
  const now = ctx.run.clock.now();
  // The ticks' refreshed records since the full run held: when there are any, the state rules' kinds are read too, so
  // the records can be judged against the whole of what that run saw.
  const full = store === null ? null : store.withProfile("full");
  const head = c.fullHead ?? null;
  let overlayFailure: { api: string; error: unknown } | undefined;
  const retry = { clock: ctx.run.clock, signal: ctx.signal, remaining: () => ctx.deadline.remaining() };
  const tick: TickOverlayRead =
    full === null || head === null || head.rc === undefined
      ? { objects: 0, cycles: [], unread: false }
      : await readTickRecords(
          {
            prefix: full.prefix,
            listKeys: async (dir, opts) => {
              const res = await scanRead(
                "tick_overlay_list",
                () => full.listKeys(dir, { ...opts, signal: ctx.signal }),
                {
                  retry,
                },
              );
              if (res.kind === "gap") {
                overlayFailure = { api: "s3:ListObjectsV2", error: res.gap.error };
                throw res.gap.error;
              }
              return res.kind === "ok" ? res.value : { keys: [], complete: true };
            },
            getBytes: async (key, maxBytes) => {
              const res = await scanRead("tick_overlay_get", () => full.getBytes(key, maxBytes, ctx.signal), { retry });
              if (res.kind === "gap") {
                overlayFailure = { api: "s3:GetObject", error: res.gap.error };
                throw res.gap.error;
              }
              return res.kind === "ok" ? res.value : null;
            },
          },
          Date.parse(head.finished),
          now,
        );
  // The organization records travel with any held state: every rule that places an account reads them (rules/shared/org.ts).
  const wanted = new Set([
    ...kinds,
    ...ORG_MEMBERSHIP_KINDS,
    ...(tick.objects === 0 ? [] : stateKinds(rulesForPacks(config.policy.rules.packs))),
  ]);
  const emptyHeld = {
    status: "none" as const,
    run_id: null,
    age_hours: null,
    evidence: [],
    receipts: [],
    regions_by_account: {},
    clusters: [],
  };
  const heldResult =
    store === null
      ? null
      : await scanRead("held_observations_sidecar", () =>
          readHeldState(store.withProfile("full"), head, new Date(now), wanted, ctx.signal),
        );
  const held = heldResult?.kind === "ok" ? heldResult.value : emptyHeld;
  c.held = held;
  const diagnosticsUnread = "observations_unread" in held ? held.observations_unread : undefined;
  if (typeof diagnosticsUnread === "string" && a.plan !== undefined) {
    a.receipts.push(
      failedReadReceipt(
        "selfcheck",
        { account: a.plan.hub_account, region: a.plan.home_region },
        "s3:GetObject",
        { name: diagnosticsUnread },
        { subject: "receipt_observations", role: a.hub?.role_arn ?? null },
      ),
    );
  }

  if (tick.unread) {
    ctx.log.warn("tick.overlay.unread", { objects: tick.objects });
    if (a.plan !== undefined) {
      const failure = overlayFailure ?? { api: "scan:TickOverlay", error: { name: "TickRecordsIncomplete" } };
      a.receipts.push(
        failedReadReceipt(
          "selfcheck",
          { account: a.plan.hub_account, region: a.plan.home_region },
          failure.api,
          failure.error,
          {
            subject: "tick_overlay",
            role: a.hub?.role_arn ?? null,
            ...(held.status === "read" && head !== null ? { prior: { run_id: head.run_id, at: head.finished } } : {}),
            ...(failure.api === "s3:GetObject" ? { permission: "s3:GetObject" } : {}),
          },
        ),
      );
    }
    degrade(c, "PARTIAL");
  } else if (tick.objects === 0 && full !== null && head?.rc !== undefined && a.plan !== undefined) {
    recordReadReceipt(
      a.receipts,
      absentReadReceipt({ account: a.plan.hub_account, region: a.plan.home_region }, "tick_overlay"),
    );
  }
  if (!tick.unread && tick.objects > 0 && held.status === "read" && head !== null) {
    const over = overlayEvidence(held.evidence, tick.cycles, head.finished);
    if (over.eids.size > 0) {
      // The held state the run's rules read is the full run's with the ticks' records laid over it.
      c.held = { ...held, evidence: over.evidence };
      c.tick = { eids: over.eids, objects: tick.objects, records: over.records, gone: over.gone };
    }
    ctx.log.info("tick.overlay.read", { objects: tick.objects, records: over.records, gone: over.gone });
  }
  ctx.log.info("state.held.read", {
    status: held.status,
    age_hours: held.age_hours === null ? -1 : Math.floor(held.age_hours),
    kinds: kinds.size,
    records: held.evidence.length,
  });
  return tick.unread || diagnosticsUnread !== undefined;
}
