import { z } from "zod";
import { AwsCallError } from "../../install/aws-call.js";
import type { ReadOnlyAws } from "../../install/checks/types.js";
import { readStack } from "../../install/context.js";
import { STACK_NAMES } from "../../install/contract.js";
import type { ReleaseDirPort } from "../a03.js";
import type { SetupLedgerSources } from "../a17-walk.js";
import type { SetupAws } from "../aws.js";
import type { TrustIo } from "../launcher-trust.js";
import { HANDOFF_FILE, type NamedBytes, writeHandoff } from "./handoff.js";

// `warden handoff org`: bundle writer over its real reads, in the hub account, under
// the caller's own session through setup's read door.

export const HANDOFF_COMMAND = "warden handoff org";
const RECORD_KEY = /^r\/[0-9]{12}\.json$/;
const ROOT_FILE = /^root-[0-9]{1,6}\.txt$/;
const MAX_RECORD_BYTES = 256 * 1024;
const MAX_PAGES = 1000;
const Org = z.object({ Organization: z.object({ Id: z.string().optional() }).optional() });

export interface HandoffEntryDeps {
  readonly aws: SetupAws;
  readonly readOnly: ReadOnlyAws;
  readonly ledger: () => Promise<SetupLedgerSources["hub"]>;
  readonly releaseDir: ReleaseDirPort | null;
  readonly trust: TrustIo;
  readonly trustDir: string;
  readonly outDir: string;
  readonly writeBytes: (path: string, bytes: Uint8Array) => void;
}

export interface HandoffEntryResult {
  readonly ok: boolean;
  readonly lines: readonly string[];
}

const no = (why: string): HandoffEntryResult => ({
  ok: false,
  lines: [`${HANDOFF_COMMAND}: ${why} Nothing was written.`],
});

async function organisationOf(aws: SetupAws): Promise<string | null | { unread: string }> {
  try {
    const out = await aws.call("organizations", "DescribeOrganization", {}, Org);
    return out.Organization?.Id ?? { unread: "DescribeOrganization named no organization" };
  } catch (e) {
    if (e instanceof AwsCallError && e.code === "AWSOrganizationsNotInUseException") return null;
    return { unread: `organizations:DescribeOrganization answered ${e instanceof AwsCallError ? e.code : "an error"}` };
  }
}

async function authorityRecords(
  d: HandoffEntryDeps,
): Promise<{ key: string; bytes: Uint8Array }[] | { unread: string }> {
  const out: { key: string; bytes: Uint8Array }[] = [];
  try {
    const hub = await d.ledger();
    let after: string | null = null;
    for (let n = 0; ; n++) {
      if (n >= MAX_PAGES) return { unread: "the ledger bucket's listing did not end" };
      const page = await hub.listVersions(after);
      for (const o of page.objects) {
        if (o.delete_marker || !RECORD_KEY.test(o.key)) continue;
        const got = await hub.getObject(o.key, o.version_id, MAX_RECORD_BYTES);
        out.push({ key: o.key, bytes: got.bytes });
      }
      if (page.next === null) break;
      after = page.next;
    }
  } catch (e) {
    return {
      unread:
        e instanceof AwsCallError
          ? `AWS refused or failed the ledger read (${e.service} ${e.action}, ${e.code}). Use the authorized hub account session and retry`
          : "The ledger could not be read. Use the authorized hub account session and retry",
    };
  }
  return out;
}

/** The stack must explicitly identify a single-account install. */
async function singleAccountHub(d: HandoffEntryDeps): Promise<"ecs" | boolean> {
  try {
    const hub = await readStack(d.readOnly, STACK_NAMES.hub);
    if (hub?.parameters.Hosting === "ecs") return "ecs";
    return hub?.parameters.OrgId === "";
  } catch {
    return false;
  }
}

export async function handoffEntry(d: HandoffEntryDeps): Promise<HandoffEntryResult> {
  const unnecessary = { ok: true, lines: ["An organization hand-off is not needed for a single-account install."] };
  const single = await singleAccountHub(d);
  if (single === "ecs") return no("Organization hand-off is EKS only. This install uses ECS.");
  if (single) return unnecessary;
  const org = await organisationOf(d.aws);
  if (org === null) return unnecessary;
  if (org !== null && typeof org === "object")
    return no(`${org.unread}, so whether there is an organization admin is not known.`);
  if (d.releaseDir === null) return no("the launcher mounted no verified release directory.");
  const b = d.releaseDir.bytes;
  const release: NamedBytes[] = [
    { name: "release.txt", bytes: b.text },
    ...b.sigs
      .filter((s) => s.file === "release.txt")
      .map((s) => ({ name: `release.txt.${s.kid}.sig`, bytes: s.bytes })),
  ];
  const index: NamedBytes[] = [
    ...b.indexes.map((x) => ({ name: `index-${String(x.serial).padStart(8, "0")}.txt`, bytes: x.bytes })),
    ...b.sigs.filter((s) => s.file === "index.txt").map((s) => ({ name: `index.txt.${s.kid}.sig`, bytes: s.bytes })),
  ];
  const roots: NamedBytes[] = [];
  for (const name of [...d.trust.list(d.trustDir)].filter((n) => ROOT_FILE.test(n)).sort()) {
    const bytes = d.trust.read(`${d.trustDir}/${name}`);
    if (bytes !== null) roots.push({ name, bytes });
  }
  const records = await authorityRecords(d);
  if ("unread" in records) return no(`${records.unread}.`);
  const r = writeHandoff({ organisationId: org, release, roots, index, records });
  if (!r.ok) return no(`${r.why} (${r.code}).`);
  const path = `${d.outDir.replace(/\/+$/, "")}/${HANDOFF_FILE}`;
  try {
    d.writeBytes(path, r.tar);
  } catch {
    return no(`the bundle could not be written to ${path}.`);
  }
  return {
    ok: true,
    lines: [
      `Wrote ${path}: the release, its roots, the index chain and ${r.records} signed records, signed facts only.`,
      `sha256 ${r.sha256}`,
      "Give this file to your organization admin and read them the sha256 over a channel you trust. It carries no",
      "parameter. The tree that verifies it in the management account is not in this release, so nothing is launched",
      "from it yet.",
    ],
  };
}
