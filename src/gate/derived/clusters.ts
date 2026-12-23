import type { Json } from "../../authority/kernel/strictjson.js";
import type { Deriver, EffectiveParam, GuidedStep } from "../effective.js";

// Reader access entries from the cluster scope ("Narrowing never deletes").
//
// The member template (deployed to every watched member account; StackSet never targets the hub) carries one
// parameter per stack instance, READER_ACCESS_PARAM: the names of the clusters in that account and Region whose access
// entry maps the reader role in. The gate derives it; nobody signs it. Warden's own cluster (genesis
// `install.hub.cluster_arn`) is never in it: its access entries are the cluster stack's (wardensec-cluster.yaml), and
// a second AccessEntry for the same principal would collide with them. A cluster is in when
//   - the effective `scope.clusters` watches it now;
//   - any value the row ever had named it under `only` (the ledger's own memory of "ever included"); or
//   - the live stack already holds it. Entries only grow: narrowing is read at use by the scanner, which skips the
//     cluster, while the entry stays, so widening again is instant and nobody else can take the entry's place.
// A held entry stays even when this run did not see its cluster: no value this deriver emits can delete one.
//
// A cluster whose authentication mode refuses access entries (CONFIG_MAP), or whose mode the gate could not read, is
// left out of the parameter (CloudFormation would fail the whole stack on it) and reported as the guided step
// `eks_access_entries`: changing a cluster's mode is its owner's call, never Warden's.
//
// Proof or silence: with the cluster list, Warden's own cluster or a member account's stack it would write unread,
// the row is refused with GATE_PARAM_NOT_READ and nothing is derived. The hub account has no member stack: a hub
// instance is written only when a live member stack there was read, and its absence refuses nothing (another hub
// cluster the reader cannot reach is the Check's `cluster_unread`, never quiet). Every identifier is checked against the closed EKS ARN and
// name shapes before it reaches a parameter or a step; a list longer than a parameter holds is refused, never cut.

export const READER_ACCESS_PARAM = "ReaderAccessClusters";

/** The authentication modes in which a cluster takes access entries. */
export const ACCESS_ENTRY_MODES: ReadonlySet<string> = new Set(["API", "API_AND_CONFIG_MAP"]);

/** CloudFormation's limit on one parameter value, in bytes; the names are ASCII. */
export const MAX_PARAM_CHARS = 4096;

const ROW = "scope.clusters";
const NAME = /^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/;
const ARN =
  /^arn:aws(?:-[a-z]+)*:eks:([a-z]{2}(?:-[a-z]+)+-[0-9]):([0-9]{12}):cluster\/([A-Za-z0-9][A-Za-z0-9_-]{0,99})$/;

interface Parsed {
  readonly arn: string;
  readonly region: string;
  readonly account: string;
  readonly name: string;
}

function parse(arn: unknown): Parsed | null {
  if (typeof arn !== "string") return null;
  const m = ARN.exec(arn);
  if (m === null) return null;
  return { arn, region: m[1] as string, account: m[2] as string, name: m[3] as string };
}

interface Scope {
  readonly mode: string;
  readonly clusters: readonly string[];
}

function scopeOf(v: Json | undefined): Scope | null {
  if (v === null || typeof v !== "object" || Array.isArray(v)) return null;
  const o = v as Readonly<Record<string, Json>>;
  if (typeof o.mode !== "string") return null;
  const list = Array.isArray(o.clusters) ? o.clusters.filter((c): c is string => typeof c === "string") : [];
  return { mode: o.mode, clusters: list };
}

/** Whether a scope watches a cluster now. A value of no known shape watches nothing new (fail closed). */
function watches(s: Scope | null, arn: string): boolean {
  if (s === null) return false;
  if (s.mode === "all") return true;
  if (s.mode === "only") return s.clusters.includes(arn);
  if (s.mode === "except") return !s.clusters.includes(arn);
  return false;
}

const notRead = (what: string) => ({ refusal: "GATE_PARAM_NOT_READ", detail: `not read: ${what}` }) as const;

export const CLUSTER_ACCESS: Deriver = {
  rows: [ROW],
  derive(rows, ctx) {
    const own = parse(ctx.own_cluster_arn);
    if (own === null && !ctx.on_ecs) return notRead("Warden's own cluster");
    if (ctx.clusters === null) return notRead("the clusters");

    // Every cluster the gate read, by ARN; a duplicate keeps the mode that was read.
    const mode = new Map<string, string | null>();
    const parsed = new Map<string, Parsed>();
    for (const c of ctx.clusters) {
      const p = parse(c.arn);
      if (p === null) continue;
      parsed.set(p.arn, p);
      if (!mode.has(p.arn) || mode.get(p.arn) === null) mode.set(p.arn, c.auth_mode);
    }
    // The hub's account: the own cluster's, and the install's when it names one.
    const hub = new Set([own?.account, ...(ctx.hub_account_id === null ? [] : [ctx.hub_account_id])]);

    const now = scopeOf(rows.get(ROW)?.value);
    const named = new Set<string>();
    for (const v of ctx.history(ROW)) {
      const s = scopeOf(v);
      if (s?.mode === "only") for (const c of s.clusters) named.add(c);
    }

    // Per stack instance: the clusters wanted there, and what the live stack holds.
    const instances = new Map<string, { account: string; region: string; wanted: Parsed[] }>();
    for (const p of parsed.values()) {
      if (p.arn === own?.arn) continue;
      const wanted = watches(now, p.arn) || named.has(p.arn);
      if (!wanted) continue;
      const key = `${p.account}/${p.region}`;
      const at = instances.get(key) ?? { account: p.account, region: p.region, wanted: [] };
      at.wanted.push(p);
      instances.set(key, at);
    }

    const params: EffectiveParam[] = [];
    const steps: GuidedStep[] = [];
    let unread = 0;
    for (const [key, at] of [...instances.entries()].sort(([a], [b]) => a.localeCompare(b))) {
      const live = ctx.member_live.get(key);
      if (live === undefined || live === null) {
        // No member stack in the hub to read or write: skipped, never refused for it.
        if (!(hub.has(at.account) && live === undefined)) unread += 1;
        continue;
      }
      const held = new Set((live[READER_ACCESS_PARAM] ?? "").split(",").filter((n) => NAME.test(n)));
      const names = new Set(held);
      for (const p of at.wanted) {
        if (held.has(p.name)) continue;
        const m = mode.get(p.arn) ?? null;
        if (m !== null && ACCESS_ENTRY_MODES.has(m)) names.add(p.name);
        else
          steps.push({
            check: "eks_access_entries",
            subject: p.arn,
            reason: m === null ? "cluster_unread" : "mode_config_map",
          });
      }
      if (names.size === 0) continue;
      const value = [...names].sort().join(",");
      if (value.length > MAX_PARAM_CHARS) {
        return {
          refusal: "GATE_TEMPLATE_SHAPE",
          detail: `the access-entry list for one account and Region is longer than a stack parameter holds`,
        };
      }
      params.push({
        stack: "member",
        name: READER_ACCESS_PARAM,
        account: at.account,
        region: at.region,
        value,
        rows: [ROW],
      });
    }
    if (unread > 0)
      return notRead(`the member stack in ${unread} ${unread === 1 ? "account and Region" : "accounts and Regions"}`);
    steps.sort((a, b) => a.subject.localeCompare(b.subject));
    return { params, steps };
  },
};
