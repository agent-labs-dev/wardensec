import type { Advisory } from "../advisories/format.js";
import {
  type AccountId,
  type Eid,
  EVIDENCE_KINDS,
  type EvidenceKind,
  type EvidenceRecord,
  eidFor,
  IsoDateTime,
} from "../model/index.js";
import { stateKeys } from "../model/manifest.js";
import { AccountId as AccountIdSchema, Region, type RunId } from "../model/primitives.js";
import type { KeyedHasher } from "../normalise/handles.js";
import type { HeldRead } from "../state/held.js";
import type { StateStore } from "../state/s3.js";
import { type PackageRaw, type PlatformRaw, platformKey } from "../vulns/inventory.js";
import type { VulnMatch } from "../vulns/match/index.js";
import { matchesDigest } from "../vulns/open.js";
import { nameKey, type PurlIdentity } from "../vulns/purl.js";
import { type VulnInventoryDoc, VulnViewDoc } from "../vulns/read.js";
import { cellViews } from "../vulns/view-build.js";
import { scanReadPass } from "./scan-read.js";
import { KnowledgeState } from "./vuln-chain.js";
import { IAM_KINDS, type InspectorSeen } from "./vulns-reach.js";
import { packageKeyOf, vulnViewOf } from "./vulns-view.js";

// A full run's first match. The first full run comes before the first signature: it stores what runs, and matches
// nothing, because only the release a person approved says which advisory list to trust. The next 5-minute check after the
// signature matches that stored inventory (run/tick-vulns.ts) and writes the result here, so the Vulnerabilities page
// fills within minutes and not after the next full run. It reads no estate again: the view is built from the run's
// inventory and its sealed snapshot. The run's own objects are not touched, and the next full run files the findings.

/** Every kind the view is built from (vulns-reach.ts, vulns-view.ts). A kind left out would read as "not there". */
export const VULN_VIEW_KINDS: ReadonlySet<EvidenceKind> = new Set<EvidenceKind>([
  // What the roles' privileges are judged on.
  ...EVIDENCE_KINDS.filter((k) => k.startsWith("iam.")),
  ...IAM_KINDS,
  "ai.endpoint",
  "apigw.api",
  "ec2.address",
  "ec2.eni",
  "ec2.instance",
  "ec2.security_group",
  "eks.nodegroup",
  "eks.pod_identity_assoc",
  "elb.load_balancer",
  "guardduty.finding",
  "insp.coverage",
  "insp.finding",
  "k8s.ingress",
  "k8s.pod",
  "k8s.service",
  "k8s.serviceaccount",
  "kms.key",
  "lambda.function",
  "sw.image",
  "sw.package",
  "sw.platform",
]);

type Held = Pick<HeldRead, "evidence" | "receipts" | "regions_by_account">;

const INSTANCE_ID = /^i-[0-9a-f]{8,17}$/;
const DIGEST = /^sha256:[0-9a-f]{64}$/;
const byPlace = (a: EvidenceRecord, b: EvidenceRecord): number => {
  const [x, y] = [a, b].map((r) => `${r.source.account}/${r.source.region}`) as [string, string];
  return x < y ? -1 : x > y ? 1 : 0;
};

/** The account and region a resource was read in, from its ARN or from the run's own record of it; else undefined. */
function placer(held: Held, keyed: KeyedHasher): (resource: string) => { account: string; region: string } | undefined {
  const instances = new Map<string, EvidenceRecord>();
  const images = new Map<string, EvidenceRecord>();
  for (const r of [...held.evidence].sort(byPlace)) {
    if (r.kind === "ec2.instance" && !instances.has(r.resource.stable_id_h)) instances.set(r.resource.stable_id_h, r);
    const digest = r.kind === "sw.image" ? r.material.digest : undefined;
    if (typeof digest === "string" && !images.has(digest)) images.set(digest, r);
  }
  return (resource) => {
    const parts = resource.split(":", 6);
    if (parts.length === 6 && parts[0] === "arn") {
      const region = Region.safeParse(parts[3]);
      const account = AccountIdSchema.safeParse(parts[4]);
      return region.success && account.success ? { account: account.data, region: region.data } : undefined;
    }
    const record = INSTANCE_ID.test(resource)
      ? instances.get(keyed(resource))
      : DIGEST.test(resource)
        ? images.get(resource)
        : undefined;
    return record === undefined ? undefined : { account: record.source.account, region: String(record.source.region) };
  };
}

/** The run's platform rows, each with the record it is in the snapshot by; a row with no record there has none. */
function platformRecords(rows: readonly PlatformRaw[], held: Held): Map<string, Eid> {
  const known = new Set(held.evidence.filter((r) => r.kind === "sw.platform").map((r) => r.eid));
  const scopes = Object.entries(held.regions_by_account).flatMap(([account, regions]) =>
    [...regions, "global"].map((region) => ({ account, region: String(region) })),
  );
  const out = new Map<string, Eid>();
  for (const row of rows) {
    const key = platformKey(row);
    const eid = scopes.map((s) => eidFor("sw.platform", s.account, s.region, key)).find((e) => known.has(e));
    if (eid !== undefined) out.set(key, eid);
  }
  return out;
}

/** Inspector's active findings as the view reads them, for the resources the inventory names. */
function inspectorSeen(doc: VulnInventoryDoc, held: Held, keyed: KeyedHasher): InspectorSeen[] {
  const findings = held.evidence.filter((r) => r.kind === "insp.finding" && r.material.status === "ACTIVE");
  if (findings.length === 0) return [];
  const names = new Map(doc.inventory.map((r) => [keyed(r.resource), r.resource]));
  return findings.flatMap((r): InspectorSeen[] => {
    const { resource_h, type, vuln_id, exploit_available: said } = r.material;
    const resource = typeof resource_h === "string" ? names.get(resource_h as never) : undefined;
    if (resource === undefined) return [];
    const exploit_available = said === "YES" || said === "NO" ? said : "UNKNOWN";
    if (type === "NETWORK_REACHABILITY") return [{ resource, type: "network", exploit_available }];
    if (type !== "PACKAGE_VULNERABILITY" || typeof vuln_id !== "string") return [];
    return [{ resource, type: "flaw", vuln_id, exploit_available }];
  });
}

/** The view of a stored inventory's matches, as the full run would have built it from the same reads. */
export function firstMatchView(input: {
  doc: VulnInventoryDoc;
  held: Held;
  matches: readonly VulnMatch[];
  advisories: ReadonlyMap<string, Advisory>;
  keyed: KeyedHasher;
  hub: AccountId;
  now: Date;
}): { view: VulnViewDoc; left_out: number } {
  const { doc, held, keyed } = input;
  const at = IsoDateTime.parse(doc.at);
  const run_id = doc.run_id as RunId;
  const platforms = doc.inventory.flatMap((r) => r.platforms) as PlatformRaw[];
  const packages = doc.inventory.flatMap((r) =>
    r.packages.flatMap((p): PackageRaw[] =>
      p.kind !== "package"
        ? []
        : [
            {
              resource: r.resource,
              key: `${r.resource}\u0000${nameKey(p.purl as PurlIdentity)}\u0000${p.purl.version}`,
              purl: p.purl as PackageRaw["purl"],
              ...(p.path === undefined ? {} : { path: p.path }),
              source: p.source,
              captured_at: at,
              reported_by: p.reported_by,
            },
          ],
    ),
  );
  const place = placer(held, keyed);
  const packageEids = new Map<string, Eid>();
  for (const m of input.matches) {
    if (m.status !== "affected" || m.source === "platform") continue;
    const key = packageKeyOf(m, packages);
    const scope = key === undefined ? undefined : place(m.resource);
    if (key !== undefined && scope !== undefined)
      packageEids.set(key, eidFor("sw.package", scope.account, scope.region, key));
  }
  const built = vulnViewOf(
    {
      platforms,
      packages,
      platformEids: platformRecords(platforms, held),
      packageEids,
      vulnSources: null,
      vulnsOpen: null,
      vulnBlindSeen: [],
      vulnInspector: inspectorSeen(doc, held, keyed),
      vulnCells: doc.receipts === undefined ? [] : cellViews(doc.receipts),
      keyed,
      jewelReach: null,
      knowledge: { record: { source: "feed" } },
    },
    { matches: input.matches, advisories: input.advisories },
    held.receipts,
    held.evidence,
    { iam: { run_id, hub: input.hub, now: IsoDateTime.parse(input.now.toISOString()) } },
  );
  return {
    view: VulnViewDoc.parse({ v: 1, run_id, at, matches_sha256: matchesDigest(input.matches), view: built.view }),
    left_out: built.left_out,
  };
}

type FirstStore = Pick<StateStore, "putJson" | "putVersionedJsonForMerge" | "scope">;

/**
 * Keeps the list a run's inventory was matched on, so a restart does not match it again and no older one is accepted.
 * Only over the record the match started from (`etag`): one another check wrote meanwhile stands, and the put fails.
 */
export async function writeFirstKnowledge(
  store: FirstStore,
  run: RunId,
  knowledge: KnowledgeState,
  etag: string | null,
): Promise<void> {
  await scanReadPass("vulns_state", () =>
    store.putVersionedJsonForMerge(KnowledgeState, stateKeys.firstMatchKnowledge(store.scope, run), knowledge, etag),
  );
}

/** Writes the pair, the view first and under its list's name: until the knowledge lands, the earlier pair stands. */
export async function writeFirstMatch(
  store: FirstStore,
  view: VulnViewDoc,
  knowledge: KnowledgeState,
  etag: string | null,
): Promise<void> {
  const list = knowledge.chain?.last.sha256;
  if (list === undefined) throw new Error("a first match names its list");
  const run = view.run_id as RunId;
  await scanReadPass("vulns_state", () =>
    store.putJson(VulnViewDoc, stateKeys.firstMatchView(store.scope, run, list), view),
  );
  await writeFirstKnowledge(store, run, knowledge, etag);
}
