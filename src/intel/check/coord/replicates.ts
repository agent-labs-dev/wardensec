import type { EventRecord, FieldPath, Tid } from "../../../model/index.js";
import type { CheckResult, ClaimOf } from "../../claims.js";
import { type LineageNode, type LineageTree, lineageTree, pathTo, REPLICATES_DEPTH } from "../../lineage.js";
import { type EvidenceStore, judgedCall } from "../../store.js";
import { cite, confirmed, eventAbsenceVouched, eventOf, type Resolved, rejected, undecidable } from "../common.js";

// `replicates(root)`: the lineage from the root reaches depth 2 (something the root's actors created went
// on to create something in the lineage edge set) by actors not proven `iac`, at any branching factor.

// The root event of a lineage claim: the event itself, or a principal's earliest judged event in the store.
export function originOf(ref: string, store: EvidenceStore): Resolved<EventRecord> {
  if (ref.startsWith("t/")) return eventOf(ref as Tid, store);
  const k = store.handles.get(ref);
  const first = (k === undefined ? undefined : store.byPrincipal.get(k))?.find((t) => {
    const e = store.events.get(t);
    return e !== undefined && judgedCall(store, e);
  });
  return first === undefined ? { ok: false, result: undecidable("REF_UNRESOLVED") } : eventOf(first, store);
}

// Which field of the creating record proves the child, and which proves the actor that made it.
const CHILD_FIELD: Readonly<Record<LineageNode["kind"], FieldPath>> = {
  principal: "principal.arn_h",
  access_key: "response_ref.access_key_h",
  session: "response_ref.access_key_h",
  user: "lineage.user_h",
  role: "lineage.role_h",
  login_profile: "lineage.user_h",
  service_credential: "lineage.cred_h",
  workload: "lineage.workloads_h",
  external: "lineage.outside",
};
const ACTOR_FIELD: Readonly<Record<string, FieldPath>> = {
  key: "principal.access_key_h",
  principal: "principal.arn_h",
  iam: "principal.name_h",
  workload: "principal.session_name_h",
  external: "principal.account",
};

/** The citations that put a node in the tree: each creating or session record on its path, with what it proves. */
export function pathCites(tree: LineageTree, id: string, store: EvidenceStore): CheckResult["cites"] {
  const out: CheckResult["cites"][number][] = [];
  for (const n of pathTo(tree, id)) {
    const e = store.events.get(n.via);
    if (e === undefined) continue;
    const by = n.parent === null ? undefined : ACTOR_FIELD[n.parent.slice(0, n.parent.indexOf(":"))];
    const fields: FieldPath[] = ["event_name", "time", CHILD_FIELD[n.kind]];
    if (by !== undefined && !fields.includes(by)) fields.push(by);
    out.push(cite(e, fields));
  }
  return out;
}

export function checkReplicates(c: ClaimOf<"replicates">, store: EvidenceStore): CheckResult {
  const o = originOf(c.root, store);
  if (!o.ok) return o.result;
  if (o.v.deployer_via === "iac") return rejected("MISMATCH", [cite(o.v, ["deployer_via"])]);
  const tree = lineageTree(o.v.tid, store);
  if (tree === undefined) return undecidable("REF_UNRESOLVED");
  const deep = tree.nodes.find((n) => n.depth >= REPLICATES_DEPTH);
  if (deep !== undefined) return confirmed(pathCites(tree, deep.id, store));
  return undecidable(eventAbsenceVouched(store) ? "OUTSIDE_WINDOW" : "NOT_COVERED");
}
