import { randomUUID } from "node:crypto";
import { join } from "node:path";
import { z } from "zod";
import { AwsCallError, type AwsCaller } from "../../install/aws-call.js";
import { STACK_NAMES } from "../../install/contract.js";
import type { StackEvidence } from "../../install/removal-evidence.js";
import type { RemovalScope } from "../../install/removal-target.js";
import { readRemovalStack } from "../../install/stack-removal.js";
import { recorded } from "./edge-firewall.js";
import type { NamesIo } from "./names.js";

// The console certificate CloudFormation could not delete: the deploy role deletes only certificates carrying the
// install tag, so one requested but never tagged outlives its stack, which is then deleted with it retained. The
// administrator's own session deletes it after the stack, only when each check holds, each read fresh: the exact ARN
// shape of this install's account and Region, the stack's own two hostnames on it, nothing using it, and no other
// install's tag. Then it reads back that ACM reports it absent.

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const INSTALL_TAG = "wardensec:install";

const Described = z.object({
  Certificate: z.object({
    CertificateArn: z.string(),
    DomainName: z.string().optional(),
    SubjectAlternativeNames: z.array(z.string()).optional(),
    InUseBy: z.array(z.string()).optional(),
  }),
});
const Tags = z.object({ Tags: z.array(z.object({ Key: z.string(), Value: z.string().optional() })).optional() });

/** Exactly arn:<partition>:acm:<region>:<account>:certificate/<uuid> of this install's scope. */
export function scopedCertificate(arn: string, scope: RemovalScope): boolean {
  const prefix = `arn:${scope.partition}:acm:${scope.region}:${scope.account}:certificate/`;
  return arn.startsWith(prefix) && UUID.test(arn.slice(prefix.length));
}

const absent = (e: unknown): boolean => e instanceof AwsCallError && e.code === "ResourceNotFoundException";
export const answered = (e: unknown): string =>
  e instanceof AwsCallError ? `${e.service}:${e.action} answered ${e.code}` : "its answer could not be read";
const sameNames = (a: readonly string[], b: readonly string[]): boolean => {
  const x = [...new Set(a)].sort();
  const y = [...new Set(b)].sort();
  return a.length === x.length && x.length === y.length && x.every((v, i) => v === y[i]);
};

export type CertificateRemoval =
  | "removed"
  | "absent"
  | { readonly kept: string; readonly deleteSent?: true; readonly unread?: true };

export interface KeptCertificate {
  readonly why: string;
  readonly deleteSent?: true;
  /** The deletion was sent by an earlier run, and this run could not read ACM. */
  readonly sentBefore?: true;
  readonly unknownArn?: string;
  readonly pending?: true;
}

export type EdgeCertificateRead =
  | { readonly ok: true; readonly arn: string }
  | { readonly ok: false; readonly why: string };

/** Reads the physical ARN of logical id Certificate from this install's verified wardensec-edge stack. */
export async function readEdgeCertificate(
  aws: AwsCaller,
  scope: RemovalScope,
  id: string,
  approved: StackEvidence,
): Promise<EdgeCertificateRead> {
  try {
    const arn = await recorded(
      aws,
      scope,
      { id, evidence: approved },
      STACK_NAMES.edge,
      "Certificate",
      "AWS::CertificateManager::Certificate",
    );
    if (arn === null || arn === "")
      return { ok: false, why: "cloudformation:ListStackResources returned no Certificate resource" };
    return { ok: true, arn };
  } catch (e) {
    if (e instanceof AwsCallError) return { ok: false, why: answered(e) };
    if (e instanceof Error && e.message.includes("empty"))
      return { ok: false, why: "cloudformation:ListStackResources returned no Certificate resource" };
    return { ok: false, why: "the Certificate resource did not match the approved stack resources" };
  }
}

const JournalEntry = z
  .object({
    arn: z.string().min(1).max(1600),
    stackId: z.string().min(1).max(1600),
    state: z.enum(["pending", "left"]),
    why: z.string().min(1).max(1600).optional(),
    deleteSent: z.literal(true).optional(),
  })
  .strict();

export type CertificateJournalEntry = z.infer<typeof JournalEntry>;

const CertificateJournalDoc = z
  .object({
    scope: z
      .object({
        install: z.string(),
        account: z.string(),
        region: z.string(),
        partition: z.string(),
      })
      .strict(),
    certificates: z.array(JournalEntry).max(100),
  })
  .strict();

export function certificatesJournal(io: NamesIo, dir: string, scope: RemovalScope) {
  const parent = join(dir, scope.install);
  const path = join(parent, "uninstall-stopped-certificates");
  const read = (): CertificateJournalEntry[] => {
    const raw = io.read(path);
    if (raw === null) return [];
    const doc = CertificateJournalDoc.parse(JSON.parse(raw));
    if (
      doc.scope.install !== scope.install ||
      doc.scope.account !== scope.account ||
      doc.scope.region !== scope.region ||
      doc.scope.partition !== scope.partition
    )
      throw new Error("certificate journal scope changed");
    return doc.certificates;
  };
  const save = (certificates: readonly CertificateJournalEntry[]) => {
    const text = JSON.stringify(CertificateJournalDoc.parse({ scope, certificates }));
    io.mkdir(parent);
    const tmp = `${path}.${randomUUID()}.tmp`;
    io.write(tmp, text);
    io.rename(tmp, path);
  };
  return {
    read,
    markPending(arn: string, stackId: string) {
      const rest = read().filter((c) => c.arn !== arn);
      save([...rest, { arn, stackId, state: "pending" }]);
    },
    markLeft(arn: string, stackId: string, why: string, deleteSent?: true) {
      const rest = read().filter((c) => c.arn !== arn);
      save([...rest, { arn, stackId, state: "left", why, ...(deleteSent ? { deleteSent: true as const } : {}) }]);
    },
    clear(arn: string) {
      const prev = read();
      const next = prev.filter((c) => c.arn !== arn);
      if (next.length !== prev.length) save(next);
    },
  };
}

export type CertificatesJournal = ReturnType<typeof certificatesJournal>;

/**
 * Deletes `arn`, the physical id of the edge stack's Certificate read before its DeleteStack, once that stack is gone.
 * `"removed"` once deleted and read back absent, `"absent"` when ACM already reported it gone, otherwise why it was
 * kept, as the end of one sentence.
 */
export async function deleteRetainedCertificate(
  aws: AwsCaller,
  scope: RemovalScope,
  stackId: string,
  arn: string,
): Promise<CertificateRemoval> {
  const keep = (kept: string): CertificateRemoval => ({ kept });
  const unread = (e: unknown): CertificateRemoval => ({
    kept: `it could not be checked (${answered(e)})`,
    unread: true,
  });
  if (!scopedCertificate(arn, scope))
    return keep(
      `its ARN is not an ACM certificate ARN for partition ${scope.partition}, account ${scope.account} and ${scope.region}`,
    );
  const opts = { region: scope.region };
  const read = () => aws.call("acm", "DescribeCertificate", { CertificateArn: arn }, Described, opts);
  let stack: Awaited<ReturnType<typeof readRemovalStack>>;
  try {
    stack = await readRemovalStack(aws, scope, STACK_NAMES.edge, stackId);
  } catch (e) {
    return e instanceof AwsCallError ? unread(e) : keep(`${STACK_NAMES.edge}'s identity could not be verified`);
  }
  if (stack?.StackStatus !== "DELETE_COMPLETE") return keep(`${STACK_NAMES.edge} is not deleted yet`);
  const p = Object.fromEntries((stack.Parameters ?? []).map((x) => [x.ParameterKey, x.ParameterValue ?? ""]));
  const consoleName = (p.ConsoleHostname ?? "").trim();
  const signing = (p.SigningHostname ?? "").trim();
  if (consoleName === "" || signing === "" || consoleName === signing)
    return keep(`${STACK_NAMES.edge} did not name both its console and signing hostnames`);
  try {
    let cert: z.infer<typeof Described>["Certificate"];
    try {
      cert = (await read()).Certificate;
    } catch (e) {
      if (absent(e)) return "absent";
      throw e;
    }
    if (cert.CertificateArn !== arn) return keep("ACM described a different certificate");
    if (cert.DomainName !== consoleName || !sameNames(cert.SubjectAlternativeNames ?? [], [consoleName, signing]))
      return keep(`ACM shows it is not for exactly ${consoleName} and ${signing}`);
    const users = cert.InUseBy ?? [];
    if (users.length > 0)
      return keep(`ACM shows ${users.length === 1 ? "a resource uses" : `${users.length} resources use`} it`);
    const tags = (await aws.call("acm", "ListTagsForCertificate", { CertificateArn: arn }, Tags, opts)).Tags ?? [];
    if (tags.some((t) => t.Key === INSTALL_TAG && t.Value !== scope.install))
      return keep(`it carries another install's ${INSTALL_TAG} tag`);
  } catch (e) {
    return unread(e);
  }
  try {
    await aws.call("acm", "DeleteCertificate", { CertificateArn: arn }, z.unknown(), { ...opts, singleAttempt: true });
  } catch (e) {
    return keep(`ACM refused its deletion (${e instanceof AwsCallError ? e.code : "no readable answer"})`);
  }
  try {
    await read();
    return keep("ACM still lists it after its deletion");
  } catch (e) {
    return absent(e) ? "removed" : { kept: answered(e), deleteSent: true };
  }
}

/** How a journaled certificate is reported before this run settles it. */
export const journalNote = (c: CertificateJournalEntry): KeptCertificate =>
  c.state === "left" && c.why !== undefined
    ? { why: c.why, ...(c.deleteSent ? { deleteSent: true as const, sentBefore: true as const } : {}) }
    : { why: "its deletion has not run yet", pending: true as const };

export interface CertificateReport {
  print(lines: string[]): void;
  kept(arn: string, note: KeptCertificate): void;
  cleared(arn: string, removed: boolean): void;
}

/**
 * Takes one journaled certificate through deleteRetainedCertificate. The outcome is reported before the journal is
 * written, so a journal that cannot be written never hides it. A deletion an earlier run sent stays sent while ACM
 * cannot be read.
 */
export async function settleCertificate(
  aws: AwsCaller,
  scope: RemovalScope,
  journal: CertificatesJournal | null | undefined,
  entry: Pick<CertificateJournalEntry, "arn" | "stackId" | "deleteSent">,
  report: CertificateReport,
): Promise<void> {
  const out = await deleteRetainedCertificate(aws, scope, entry.stackId, entry.arn);
  if (out === "removed" || out === "absent") {
    report.cleared(entry.arn, out === "removed");
    report.print([
      out === "removed"
        ? `Certificate ${entry.arn} is removed: ACM no longer lists it.`
        : `Certificate ${entry.arn}: already absent.`,
    ]);
    journal?.clear(entry.arn);
    return;
  }
  const sentBefore = out.deleteSent !== true && out.unread === true && entry.deleteSent === true;
  const note: KeptCertificate = {
    why: out.kept,
    ...(out.deleteSent || sentBefore ? { deleteSent: true as const } : {}),
    ...(sentBefore ? { sentBefore: true as const } : {}),
  };
  report.kept(entry.arn, note);
  journal?.markLeft(entry.arn, entry.stackId, out.kept, note.deleteSent);
}

const regionOf = (arn: string): string => arn.split(":")[3] ?? "";

/** The plan's words for a console certificate its stack may leave behind: deleted after the stack, under the checks. */
export const certificatePlanLines = (arns: readonly string[]): string[] =>
  arns.map(
    (arn) =>
      `Certificate ${arn} goes with ${STACK_NAMES.edge}: if CloudFormation cannot delete it, this uninstall deletes it after the stack, once its ARN matches this account and Region, ACM shows it names this install's console and signing hostnames, nothing uses it and it carries no other install's tag.`,
  );

/** A certificate unresolved after its stack: why, and the one command to check or delete it. */
export const keptCertificateLines = (kept: ReadonlyMap<string, KeptCertificate>): string[] =>
  [...kept].flatMap(([arn, note]) => {
    if (note.unknownArn !== undefined) {
      return [
        `The Certificate of ${STACK_NAMES.edge} could not be read after its retaining delete (${note.why}).`,
        `Check ACM in ${note.unknownArn} for any console certificate left by this install:`,
        `  aws acm list-certificates --region ${note.unknownArn}`,
      ];
    }
    if (note.deleteSent) {
      return [
        note.sentBefore
          ? `Certificate ${arn}: its deletion was already sent to ACM and could not be read back (${note.why}).`
          : `Certificate ${arn}: its deletion was sent to ACM and could not be read back (${note.why}).`,
        "Check whether ACM still lists it:",
        `  aws acm describe-certificate --certificate-arn ${arn} --region ${regionOf(arn)}`,
      ];
    }
    if (note.pending) {
      return [
        `Certificate ${arn} is pending deletion after ${STACK_NAMES.edge}.`,
        "Check whether ACM still lists it, or run warden uninstall again to finish:",
        `  aws acm describe-certificate --certificate-arn ${arn} --region ${regionOf(arn)}`,
      ];
    }
    return [
      `Certificate ${arn} is still there: ${note.why}.`,
      "If it is this install's and nothing uses it, delete it yourself:",
      `  aws acm delete-certificate --certificate-arn ${arn} --region ${regionOf(arn)}`,
    ];
  });
