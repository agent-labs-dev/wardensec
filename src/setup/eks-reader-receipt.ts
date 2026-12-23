import { join } from "node:path";
import { z } from "zod";
import { type KubeObject, type KubeRef, refOf } from "../install/kube/client.js";
import { eksEndpointUrl } from "../install/kube/endpoint.js";
import type { ClusterAccess } from "../install/kube/prerequisites.js";
import { type EksReaderGrant, readerAccessDigest } from "../install/kube/reader-grant.js";
import { EksReaderProof } from "../model/eks-reader-proof.js";
import { sha256Hex } from "../model/primitives.js";
import { recordedReleaseCommand } from "../release/command.js";
import { accessReceipts, checkEksAccess, createEksAccess, eksAccessSha256, removeEksAccess } from "./eks-access.js";
import { writeGoPlan } from "./go-output.js";
import { type JournalIo, nodeJournalIo } from "./journal.js";

const Base64 = /^[A-Za-z0-9+/]+={0,2}$/;
const ReceiptObjects = z.object({
  items: z
    .array(
      z
        .object({
          kind: z.enum(["ClusterRole", "ClusterRoleBinding"]),
          metadata: z.object({ name: z.string() }).passthrough(),
        })
        .passthrough(),
    )
    .length(2),
});

export function readerAccessReview(grant: EksReaderGrant, cluster: ClusterAccess) {
  if (grant.clusterArn !== cluster.arn || !Base64.test(cluster.caBase64))
    throw new Error("The selected reader cluster identity could not be verified.");
  const ca = Buffer.from(cluster.caBase64, "base64");
  if (!ca.length || ca.toString("base64") !== cluster.caBase64)
    throw new Error("The selected reader cluster certificate authority could not be verified.");
  const { items } = ReceiptObjects.parse(JSON.parse(grant.manifest));
  if (
    items[0]?.kind !== "ClusterRole" ||
    items[1]?.kind !== "ClusterRoleBinding" ||
    items.some((item) => item.metadata.name !== grant.group)
  )
    throw new Error("The reader manifest differs from the approved plan.");
  const manifest = items.map((object) => JSON.stringify(object)).join("\n---\n");
  const manifestDigest = eksAccessSha256(manifest);
  const planDigest = readerAccessDigest(grant, cluster.endpoint, sha256Hex(ca));
  return {
    manifest,
    manifestDigest,
    planDigest,
    cluster: cluster.arn,
    caSha256: sha256Hex(ca),
    endpoint: eksEndpointUrl(cluster.arn, cluster.endpoint).href,
    installId: grant.installId,
    items,
  };
}

type Review = ReturnType<typeof readerAccessReview>;

/** The administrator's reader command, root-pinned without --to (src/release/command.ts recordedReleaseCommand). */
export const readerAccessCommand = (arn: string, digest: string, release: string | undefined): string =>
  recordedReleaseCommand(
    "setup",
    "eks-access",
    ["--parameter", `WatchInsideEks=${arn}`, "--plan-sha", digest],
    release,
  );

/** The reader cleanup, root-pinned without --to: the launcher takes none for eks-access-remove. */
export const readerRemovalCommand = (arn: string, digest: string, release: string | undefined): string =>
  recordedReleaseCommand(
    "setup",
    "eks-access-remove",
    ["--parameter", `WatchInsideEks=${arn}`, "--plan-sha", digest],
    release,
  );

export function reviewedReaderReceipts(review: Review, dir: string, files?: JournalIo) {
  const name = `eks-reader-complete-${review.planDigest}`;
  const path = join(dir, name);
  const io = files ?? nodeJournalIo();
  return {
    ...accessReceipts(dir, review.cluster, review.planDigest, files),
    completion: () => (io.exists(path) ? io.read(path) : ""),
    setCompletion: (value: string) => writeGoPlan(dir, name, value, files),
  };
}

export async function applyReaderAccess(
  review: Review,
  approved: string,
  receipts: ReturnType<typeof reviewedReaderReceipts>,
  admin: Parameters<typeof createEksAccess>[3],
): Promise<string | null> {
  if (approved !== review.planDigest || !receipts.offered()) return "Read the cluster’s reader access plan first.";
  receipts.setCompletion("");
  const problem = await createEksAccess(review.manifest, review.manifestDigest, receipts, admin);
  if (problem !== null) return problem;
  const proof = readerProofFromUids(review, receipts);
  if (!proof || !(await verifyReaderAccess(review, receipts, (ref) => admin.get(ref))))
    return "The reviewed reader objects could not be verified.";
  receipts.setCompletion(JSON.stringify(proof));
  return null;
}

export async function verifyReaderAccess(
  review: Review,
  receipts: ReturnType<typeof reviewedReaderReceipts>,
  read: (ref: KubeRef) => Promise<KubeObject | null>,
): Promise<boolean> {
  return receipts.offered() && (await checkEksAccess(review.manifest, read, receipts)).state === "applied";
}

export async function removeReaderAccess(
  review: Review,
  approved: string,
  receipts: ReturnType<typeof reviewedReaderReceipts>,
  admin: Parameters<typeof removeEksAccess>[3],
): Promise<string[]> {
  if (approved !== review.planDigest || !receipts.offered()) throw new Error("The reader access receipt is missing.");
  receipts.setCompletion("");
  return await removeEksAccess(review.manifest, review.manifestDigest, receipts, admin);
}

function readerProofFromUids(review: Review, receipts: ReturnType<typeof reviewedReaderReceipts>) {
  if (!receipts.offered()) return null;
  const [role, binding] = review.items;
  if (!role || !binding) return null;
  const parsed = EksReaderProof.safeParse({
    installId: review.installId,
    arn: review.cluster,
    endpoint: review.endpoint,
    caSha256: review.caSha256,
    accessPlan: review.planDigest,
    roleUid: receipts.uid(refOf(role)),
    bindingUid: receipts.uid(refOf(binding)),
  });
  return parsed.success ? parsed.data : null;
}

export function recordedReaderProof(review: Review, receipts: ReturnType<typeof reviewedReaderReceipts>) {
  const proof = readerProofFromUids(review, receipts);
  return proof && receipts.completion() === JSON.stringify(proof) ? proof : null;
}
