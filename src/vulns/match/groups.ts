// Advisory groups.

import { type Advisory, type AdvisoryScheme, schemeOf } from "../../advisories/format.js";

const DISTRO: ReadonlySet<AdvisoryScheme> = new Set(["ALAS", "USN", "DSA", "RHSA", "BRSA", "ALSA", "RLSA", "SUSE"]);

/** Whether an alias edge is one of the trusted kinds for these two ids (re-checked here, not taken on the record's word). */
export function trustedEdge(a: Advisory, alias: Advisory["aliases"][number]): boolean {
  const x = schemeOf(a.id);
  const y = schemeOf(alias.id);
  if (x === null || y === null || (x === "CVE") === (y === "CVE")) return false;
  const other = x === "CVE" ? y : x;
  switch (alias.edge) {
    case "github_reviewed":
      return other === "GHSA";
    case "distro_feed":
      return DISTRO.has(other);
    case "curator":
      return other === "WD" && a.curated !== undefined;
  }
}

export interface AdvisoryGroups {
  /** The group an id belongs to: its name. An id never seen is its own group. */
  groupOf(id: string): string;
  /** Every id in a group, in byte order. */
  members(group: string): string[];
  /** Edges dropped because they would have put two distinct CVE ids in one group. */
  readonly dropped: number;
}

export function buildGroups(advisories: Iterable<Advisory>): AdvisoryGroups {
  const parent = new Map<string, string>();
  const cve = new Map<string, string | null>();
  const find = (id: string): string => {
    let r = id;
    while (parent.get(r) !== r) {
      const p = parent.get(r);
      if (p === undefined) {
        parent.set(r, r);
        cve.set(r, schemeOf(r) === "CVE" ? r : null);
        return r;
      }
      r = p;
    }
    // Path compression.
    let n = id;
    while (n !== r) {
      const p = parent.get(n) as string;
      parent.set(n, r);
      n = p;
    }
    return r;
  };
  const edges: [string, string][] = [];
  for (const a of advisories) {
    find(a.id);
    for (const x of a.aliases) if (trustedEdge(a, x)) edges.push([a.id, x.id]);
  }
  edges.sort((p, q) => (p[0] < q[0] ? -1 : p[0] > q[0] ? 1 : p[1] < q[1] ? -1 : p[1] > q[1] ? 1 : 0));
  let dropped = 0;
  for (const [a, b] of edges) {
    const ra = find(a);
    const rb = find(b);
    if (ra === rb) continue;
    const ca = cve.get(ra) ?? null;
    const cb = cve.get(rb) ?? null;
    if (ca !== null && cb !== null && ca !== cb) {
      dropped++;
      continue;
    }
    const [root, child] = ra < rb ? [ra, rb] : [rb, ra];
    parent.set(child, root);
    cve.set(root, ca ?? cb);
  }
  const members = new Map<string, string[]>();
  const nameOf = (root: string): string => {
    const c = cve.get(root) ?? null;
    if (c !== null) return c;
    return root;
  };
  for (const id of [...parent.keys()].sort()) {
    const name = nameOf(find(id));
    const list = members.get(name);
    if (list === undefined) members.set(name, [id]);
    else list.push(id);
  }
  // The lowest id of a group without a CVE is its root already (roots are the lower of two joined roots).
  return {
    groupOf: (id) => (parent.has(id) ? nameOf(find(id)) : id),
    members: (group) => [...(members.get(group) ?? [])],
    dropped,
  };
}
