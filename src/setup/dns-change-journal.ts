import { createHash } from "node:crypto";
import { join } from "node:path";
import { z } from "zod";
import {
  type AccountZonesInput,
  type AuthoritativeCutReads,
  type ClosestPublicZoneCut,
  DnsCutEvidence,
  dnsCutEvidenceOf,
  resolveClosestPublicZoneCut,
} from "../install/dns-cut.js";
import {
  DnsChangeId,
  DnsChangeUnverified,
  DnsRecord,
  type DnsRecordSet,
  dnsRecordName,
  sameDnsRecord,
  sameMembers,
} from "../install/dns-records.js";
import { type NamesIo, nodeNamesIo } from "./names-io.js";

const digest = (value: unknown) => createHash("sha256").update(JSON.stringify(value)).digest("hex");

const ABSENT = "Change status unread. Records absent after the propagation wait.";

const Batch = z.array(z.strictObject({ Action: z.enum(["CREATE", "DELETE"]), ResourceRecordSet: DnsRecord }));
type Change = z.infer<typeof Batch>[number];

function parseRequest(raw: string): Change[] {
  try {
    return Batch.parse(JSON.parse(raw));
  } catch {
    throw new DnsChangeUnverified(
      "The original DNS records could not be read from the journal. Nothing was submitted.",
    );
  }
}

function parseCutEvidence(raw: string): DnsCutEvidence {
  try {
    return DnsCutEvidence.parse(JSON.parse(raw));
  } catch {
    throw new DnsChangeUnverified("The saved DNS cut evidence could not be read from the journal.");
  }
}

function cutEvidencePath(dir: string, domain: string): { readonly parent: string; readonly file: string } {
  const parent = join(dir, "dns-changes");
  const key = digest(["dns-cut", dnsRecordName(domain)]);
  return { parent, file: join(parent, `cut-${key}.json`) };
}

export function readDnsCutEvidence(dir: string, domain: string, io: NamesIo = nodeNamesIo()): DnsCutEvidence | null {
  const { file } = cutEvidencePath(dir, domain);
  const raw = io.read(file);
  if (raw === null) return null;
  return parseCutEvidence(raw);
}

export function recordDnsCutEvidence(
  dir: string,
  evidence: DnsCutEvidence,
  io: NamesIo = nodeNamesIo(),
): DnsCutEvidence {
  const parsed = DnsCutEvidence.parse({ ...evidence, domain: dnsRecordName(evidence.domain) });
  const { parent, file } = cutEvidencePath(dir, parsed.domain);
  const priorRaw = io.read(file);
  const prior = priorRaw === null ? null : parseCutEvidence(priorRaw);
  const mergedTtl =
    prior !== null &&
    prior.cutZone === parsed.cutZone &&
    prior.delegationState === parsed.delegationState &&
    prior.observedTtl !== null
      ? parsed.observedTtl === null
        ? prior.observedTtl
        : Math.max(prior.observedTtl, parsed.observedTtl)
      : parsed.observedTtl;
  const next: DnsCutEvidence = { ...parsed, observedTtl: mergedTtl };
  const serialized = JSON.stringify(next);
  if (priorRaw === serialized) return next;
  io.mkdir(parent);
  const tmp = `${file}.tmp`;
  io.write(tmp, serialized);
  io.rename(tmp, file);
  return next;
}

/** Resolve the closest public zone cut via `resolveClosestPublicZoneCut` and persist cut provenance when readable. */
export function recordResolvedDnsCut(
  dir: string,
  domain: string,
  accountPublicZones: AccountZonesInput,
  authoritativeCutReads: AuthoritativeCutReads,
  opts?: { readonly observedTtl?: number | null | undefined; readonly recordedAt?: string | undefined },
  io: NamesIo = nodeNamesIo(),
): { readonly cut: ClosestPublicZoneCut; readonly evidence: DnsCutEvidence | null } {
  const cut = resolveClosestPublicZoneCut(domain, accountPublicZones, authoritativeCutReads);
  if (cut.classification === "unread") return { cut, evidence: null };
  const evidence = recordDnsCutEvidence(dir, dnsCutEvidenceOf(cut, opts), io);
  return { cut, evidence };
}

export function dnsChangeJournal(dir: string, io: NamesIo = nodeNamesIo()) {
  const parent = join(dir, "dns-changes");
  const journal = (operation: string, identity: unknown) => {
    const path = join(parent, digest([operation, identity]));
    const save = (file: string, value: string) => {
      if (io.read(file) === value) return;
      if (!io.writeNew) throw new Error("Cannot save the DNS change receipt.");
      io.mkdir(parent);
      io.writeNew(file, value);
    };
    return {
      requested: () => io.read(path) !== null,
      createdTarget: (record: DnsRecordSet) => {
        const raw = io.read(path);
        if (raw === null) return false;
        return parseRequest(raw).some(
          (change) => change.Action === "CREATE" && sameDnsRecord(change.ResourceRecordSet, record),
        );
      },
      absentAfterWait: () => io.read(`${path}.absent`) === ABSENT,
      recordAbsent: () => save(`${path}.absent`, ABSENT),
      request: (changes: Change[]): Change[] => {
        const raw = io.read(path);
        if (raw === null) {
          save(path, JSON.stringify(changes));
          return changes;
        }
        const saved = parseRequest(raw);
        if (
          !sameMembers(
            saved,
            changes,
            (a, b) => a.Action === b.Action && sameDnsRecord(a.ResourceRecordSet, b.ResourceRecordSet),
          )
        )
          throw new DnsChangeUnverified(
            "The DNS records differ from the approved change in the journal. Nothing was submitted.",
          );
        return saved;
      },
      id: () => {
        const raw = io.read(`${path}.reply`);
        if (raw === null) return null;
        if (!DnsChangeId.safeParse(raw).success)
          throw new DnsChangeUnverified("The saved DNS change ID could not be read.");
        return raw;
      },
      reply: (id: string) => save(`${path}.reply`, id),
    };
  };
  return Object.assign(journal, {
    recordCut: (evidence: DnsCutEvidence) => recordDnsCutEvidence(dir, evidence, io),
    readCut: (domain: string) => readDnsCutEvidence(dir, domain, io),
  });
}

export type DnsChangeJournal = ReturnType<typeof dnsChangeJournal>;
