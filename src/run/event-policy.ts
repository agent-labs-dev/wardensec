import { fromLastModified } from "../authority/kernel/clock.js";
import type { FoldState } from "../authority/kernel/fold.js";
import { replayKey } from "../authority/kernel/policykeys.js";
import type { LoadedConfig } from "../model/config.js";
import { type EventRecord, SIGNED_DEPLOYER, SIGNED_NETWORK } from "../model/event.js";
import { globToRegExp } from "../normalise/assets.js";
import { CLOUDFORMATION_PRINCIPAL, linkEvents } from "../normalise/events.js";
import { inCidr, isPrivateAddress, parseCidr, parseIp } from "../normalise/ipclass.js";
import type { Composition } from "./composition.js";

const NETWORK = "network.org_egress_cidrs";
const DEPLOYER = "allowlists.deployer_principals";
const SESSION = /^arn:(aws(?:-[a-z]+)*):sts::(\d{12}):assumed-role\/([A-Za-z0-9+=,.@_-]+)\/[^/]+$/;
const ROLE = /^arn:(aws(?:-[a-z]+)*):iam::(\d{12}):role\/(?:[^*?\s]+\/)?([A-Za-z0-9+=,.@_-]+)$/;
const EMPTY: readonly string[] = [];
const sameList = (left: unknown, right: readonly string[]) =>
  Array.isArray(left) && left.length === right.length && left.every((v, i) => v === right[i]);

// Fail closed on an incomplete timeline. A proposal's projection is never used as signed evidence.
function listsAt(state: FoldState, key: string, cutoff: number, configured: readonly string[]) {
  if (
    state.status !== "folded" ||
    state.degraded !== null ||
    state.install?.genesis_lm === undefined ||
    !sameList(state.policy[key], configured)
  )
    return () => EMPTY;
  const changes = state.policy_changes[key] ?? [];
  const by = state.policy_by[key] ?? [];
  const decisions = new Map(state.decisions.map((row) => [row.body_sha256, row]));
  const timed = changes.map((change, i) => ({
    change,
    from: by[i] === null ? state.install?.genesis_lm : decisions.get(by[i] ?? "")?.effective_at,
  }));
  if (timed.some((row) => row.from === undefined)) return () => EMPTY;
  const boundaries = [
    ...new Set(
      timed.flatMap(({ change, from }) =>
        change.expires_ms === undefined ? [from as number] : [from as number, change.expires_ms],
      ),
    ),
  ].sort((a, b) => a - b);
  const cache = new Map<number, readonly string[]>();
  return (ms: number): readonly string[] => {
    if (ms < (state.install?.genesis_lm as number) || ms > cutoff) return EMPTY;
    let lo = 0;
    let hi = boundaries.length;
    while (lo < hi) {
      const mid = (lo + hi) >>> 1;
      if ((boundaries[mid] as number) <= ms) lo = mid + 1;
      else hi = mid;
    }
    const boundary = boundaries[lo - 1];
    if (boundary === undefined || ms === boundary) return EMPTY;
    const cached = cache.get(boundary);
    if (cached !== undefined) return cached;
    const value = replayKey(
      key,
      timed.filter(({ from }) => (from as number) <= boundary).map(({ change }) => change),
      fromLastModified(boundary),
    ).value;
    const list =
      Array.isArray(value) && value.every((entry) => typeof entry === "string") ? (value as string[]) : EMPTY;
    cache.set(boundary, list);
    return list;
  };
}

/** Bind CloudTrail's exact inputs to the applicable signed values. Raw observations are process-local. */
export function projectEventPolicy(
  c: Pick<Composition, "eventObservations" | "authority">,
  events: readonly EventRecord[],
  config: Pick<LoadedConfig, "policy" | "allowlists">,
  preview = false,
): EventRecord[] {
  const observations = c.eventObservations;
  if (observations === undefined) return [...events];
  const authority = c.authority;
  const networkList = config.policy.network.org_egress_cidrs;
  const deployerList = config.allowlists.deployer_principals;
  const network = preview
    ? () => networkList
    : authority === null
      ? () => EMPTY
      : listsAt(authority.state, NETWORK, authority.now.early, networkList);
  const deployer = preview
    ? () => deployerList
    : authority === null
      ? () => EMPTY
      : listsAt(authority.state, DEPLOYER, authority.now.early, deployerList);
  const networks = new Map<readonly string[], ReturnType<typeof parseCidr>[]>();
  const roles = new Map<readonly string[], RegExp[]>();
  return linkEvents(
    events.map((event) => {
      const { origin_class: _origin, origin_tid: _source, ...src } = event.src;
      const { deployer_via: _via, caused_by: _cause, ...rest } = event;
      const {
        "roleARN.deployer": _passed,
        [SIGNED_NETWORK]: _network,
        [SIGNED_DEPLOYER]: _deployer,
        ...request
      } = event.request;
      const obs = observations.get(event.tid);
      const ms = Date.parse(event.time);
      const cidrs = network(ms);
      let ranges = networks.get(cidrs);
      if (ranges === undefined) {
        ranges = cidrs.map(parseCidr);
        networks.set(cidrs, ranges);
      }
      const ip = obs == null ? null : parseIp(obs.address.trim());
      const inside = ip !== null && obs?.foreign === false && ranges.some((cidr) => cidr !== null && inCidr(ip, cidr));
      const outside =
        ip?.v === 4 && obs != null && !obs.endpoint && !isPrivateAddress(obs.address) && src.ip_class !== "org_egress";
      const signedNetwork =
        ranges.length > 0 && ranges.every((cidr) => cidr !== null)
          ? inside
            ? "inside"
            : outside
              ? "outside"
              : undefined
          : undefined;

      const declared = deployer(ms);
      let allowed = roles.get(declared);
      if (allowed === undefined) {
        allowed = declared.map(globToRegExp);
        roles.set(declared, allowed);
      }
      const session = SESSION.exec(obs?.actor ?? "");
      const issuer = ROLE.exec(obs?.issuer ?? "");
      const identity =
        obs != null &&
        allowed.length > 0 &&
        event.principal.type === "AssumedRole" &&
        session !== null &&
        issuer !== null &&
        session[1] === issuer[1] &&
        session[2] === issuer[2] &&
        issuer[2] === event.principal.account &&
        session[3] === issuer[3];
      const matched =
        identity && allowed.some((pattern) => pattern.test(obs.issuer ?? "") || pattern.test(obs.actor ?? ""));
      const invocationKnown = event.invoked_by !== undefined || (obs?.invokerPresent === false && ip !== null);
      const via =
        matched && invocationKnown ? (event.invoked_by === CLOUDFORMATION_PRINCIPAL ? "iac" : "direct") : undefined;
      const passed =
        obs?.passed !== undefined && ROLE.test(obs.passed) && allowed.some((pattern) => pattern.test(obs.passed ?? ""));
      return {
        ...rest,
        request: {
          ...request,
          ...(passed ? { "roleARN.deployer": true } : {}),
          ...(preview || signedNetwork === undefined ? {} : { [SIGNED_NETWORK]: signedNetwork }),
          ...(preview || !identity ? {} : { [SIGNED_DEPLOYER]: matched ? "matched" : "unmatched" }),
        },
        principal: {
          ...event.principal,
          is_deployer: event.principal.is_deployer || via !== undefined || event.principal.wd_own === true,
        },
        src: {
          ...src,
          ...(inside ? { ip_class: "org_egress" as const } : {}),
        },
        ...(via === undefined ? {} : { deployer_via: via }),
      };
    }),
  );
}
