// The tick gate's own fold: the gate reads the authority ledger each time it starts, so the schedule it decides from is
// the signed one.

import { policyView } from "../authority/project.js";
import { ledgerPolicy } from "../config/ledger-policy.js";
import type { PolicyFile } from "../model/config.js";
import { errorInfo } from "../obs/errors.js";
import { keeperSigningKeys } from "../policy/keeper-keys.js";
import type { StoredCredential } from "../policy/webauthn.js";
import type { StateStore } from "../state/index.js";
import { publishNoticeTests } from "./alert-test.js";
import { type AuthoritySources, authorityBucket, heldLkg, readAndFold, sdkSources } from "./authority.js";
import type { GateContext } from "./lifecycle.js";
import { scanReadTrust } from "./scan-read.js";
import { defaultSchedule, type ScanSchedule, scheduleOf } from "./schedule.js";
import type { StageDeps } from "./steps/common.js";

type Hub = Awaited<ReturnType<GateContext["broker"]["hub"]>>;

// The gate's ledger sources: the fixture's seam, none where a fixture stands in the state bucket (it has no authority
// bucket beside it, as the scope step's fold), else the SDK on the hub session the gate already holds.
export function gateSources(
  ctx: GateContext,
  deps: StageDeps,
  hub: Hub,
  s3: Parameters<typeof sdkSources>[0],
): ((signal: AbortSignal) => AuthoritySources) | null {
  if (deps.gateAuthority !== undefined) return deps.gateAuthority(ctx, hub);
  if (deps.gateState !== undefined || deps.state !== undefined) return null;
  const config = ctx.run.config.config;
  return (signal) =>
    sdkSources(
      s3,
      ctx.clients.client("iam", { account: hub.account, region: ctx.run.home_region }),
      authorityBucket(hub.account, config.instance_id, config.authority.generation),
      signal,
    );
}

export interface GateFold {
  readonly schedule: ScanSchedule;
  readonly beforeFirstSignature: boolean;
  /**
   * The fold's policy (its signed keys over the defaults in force; the defaults for a degraded fold), for what the run
   * reads before its own fold in the scope step: the watch scope. Null when the gate could not fold.
   */
  readonly policy: PolicyFile | null;
  /** The roster's signing keys from the same fold (its last known good when degraded); none when it could not fold. */
  readonly keeperKeys: readonly StoredCredential[];
}

// Read at use: the gate folds the ledger each time it starts and takes the schedule from the effective `scan.*`. A
// degraded fold holds the defaults in force and the last known good's shorter interval; a fold that cannot run at all
// holds the defaults.
export async function gateFold(
  ctx: GateContext,
  deps: StageDeps,
  store: StateStore,
  sources: ((signal: AbortSignal) => AuthoritySources) | null,
): Promise<GateFold> {
  const config = ctx.run.config.config;
  const profile = config.scan.profile;
  const log = ctx.log.child({ module: "run.gate" });
  let schedule: ScanSchedule = defaultSchedule("unread", profile);
  let policy: PolicyFile | null = null;
  let keeperKeys: readonly StoredCredential[] = [];
  let beforeFirstSignature = false;
  if (sources !== null) {
    try {
      const hub = await scanReadTrust("hub_session", () => ctx.broker.hub());
      const f = await readAndFold({
        account: hub.account,
        instance_id: config.instance_id,
        generation: config.authority.generation,
        sources,
        ...(deps.gateClock === undefined ? {} : { clock: deps.gateClock(ctx) }),
      });
      const lkg =
        f.state.degraded === null
          ? null
          : await heldLkg(store, f, config.instance_id, config.authority.generation).catch(() => null);
      schedule = scheduleOf(f.state, ctx.run.clock.now(), { lkg, profile });
      policy = ledgerPolicy(policyView(f.state), f.state).policy;
      keeperKeys = keeperSigningKeys(lkg ?? f.state).map((k) => k.credential);
      beforeFirstSignature =
        f.state.degraded === null && f.state.status === "awaiting_genesis" && f.state.genesis === null;
      await publishNoticeTests(ctx, f.state, store.withProfile("full"), hub.account);
    } catch (e) {
      log.warn("gate.schedule.unread", { error: errorInfo(e) });
    }
  }
  log.info("gate.schedule", {
    source: schedule.source,
    paused: schedule.paused !== null,
    interval_seconds: schedule.interval_seconds,
  });
  return { schedule, policy, keeperKeys, beforeFirstSignature };
}
