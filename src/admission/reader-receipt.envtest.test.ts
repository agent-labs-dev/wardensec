import { expect, it } from "vitest";
import { parseAllDocuments } from "yaml";
import { KubeDeleter } from "../gate/retire/kube.js";
import { KubeClient, type KubeObject } from "../install/kube/client.js";
import { sha256Hex } from "../model/primitives.js";
import { proveEksReader } from "../run/k8s/reader-proof.js";
import { memoryIo } from "../setup/__fixtures__/acts.js";
import { eksReaderGrant } from "../setup/eks-reader.js";
import {
  applyReaderAccess,
  readerAccessReview,
  recordedReaderProof,
  removeReaderAccess,
  reviewedReaderReceipts,
  verifyReaderAccess,
} from "../setup/eks-reader-receipt.js";
import { envtestPlan, startApiServer } from "../testing/apiserver.js";

it.skipIf(envtestPlan().mode === "skip")(
  "requires a creation receipt from the selected cluster and checks RBAC as the reader",
  async () => {
    const server = await startApiServer();
    try {
      const arn = "arn:aws:eks:us-east-1:123456789012:cluster/example";
      const grant = eksReaderGrant(arn, "123456789012", "abcd2345");
      const cluster = { arn, endpoint: "https://example.gr7.us-east-1.eks.amazonaws.com", caBase64: "Y2E=" };
      const review = readerAccessReview(grant, cluster);
      const io = memoryIo();
      const receipt = reviewedReaderReceipts(review, "/journal", io);
      receipt.offer();
      const admin = new KubeClient(server.clientOptions({ user: "administrator", groups: ["system:masters"] }));
      const reader = new KubeClient(server.clientOptions({ user: "reader", groups: [grant.group] }));
      const read = reader.get.bind(reader);
      const objects = parseAllDocuments(review.manifest).map((doc) => doc.toJS() as KubeObject);
      for (const object of objects) expect((await server.create(object)).status).toBe(201);
      expect(await verifyReaderAccess(review, receipt, read)).toBe(false);
      expect(await applyReaderAccess(review, review.planDigest, receipt, admin)).toContain("without adopting it");
      for (const kind of ["ClusterRoleBinding", "ClusterRole"])
        expect((await server.delete("rbac.authorization.k8s.io/v1", kind, grant.group)).status).toBe(200);
      expect(await applyReaderAccess(review, review.planDigest, receipt, admin)).toBeNull();
      await server.eventually(async () => ((await verifyReaderAccess(review, receipt, read)) ? true : undefined));
      const proof = recordedReaderProof(review, receipt);
      expect(proof).not.toBeNull();
      if (!proof) throw new Error("missing reader proof");
      const readerIdentity = { user: "reader", groups: [grant.group] };
      const transport = {
        get: async (path: string) => {
          const live = await server.request("GET", path, undefined, { as: readerIdentity });
          const text = JSON.stringify(live.body);
          return { status: live.status, bytes: Buffer.byteLength(text), sha256: sha256Hex(text), body: live.body };
        },
      };
      const ca = Buffer.from(cluster.caBase64, "base64");
      expect(await proveEksReader(transport, proof, ca, cluster.endpoint)).toBe(true);
      expect(await proveEksReader(transport, proof, Buffer.from("other"), cluster.endpoint)).toBe(false);
      const otherCa = readerAccessReview(grant, { ...cluster, caBase64: "b3RoZXI=" });
      expect(await verifyReaderAccess(otherCa, reviewedReaderReceipts(otherCa, "/journal", io), read)).toBe(false);
      const patched = { ...objects[0], rules: [] } as KubeObject;
      expect((await server.update(patched)).status).toBe(200);
      expect(await verifyReaderAccess(review, receipt, read)).toBe(false);
      expect(await applyReaderAccess(review, review.planDigest, receipt, admin)).toContain("changed");
      expect(recordedReaderProof(review, receipt)).toBeNull();
      expect(await proveEksReader(transport, proof, ca, cluster.endpoint)).toBe(false);
      const removal = new KubeDeleter(server.clientOptions({ user: "administrator", groups: ["system:masters"] }));
      expect(
        await removeReaderAccess(review, review.planDigest, receipt, {
          get: removal.get.bind(removal),
          inventory: removal.inventory.bind(removal),
          lease: removal.lease.bind(removal),
          deleteLease: removal.deleteLease.bind(removal),
          // Envtest supplies the API server without the garbage-collector controller.
          deleteWithIdentity: async (ref, uid, resourceVersion) => {
            const path = await server.path(ref.apiVersion, ref.kind, undefined, ref.name);
            const deleted = await server.request("DELETE", path, {
              apiVersion: "v1",
              kind: "DeleteOptions",
              preconditions: { uid, resourceVersion },
              propagationPolicy: "Background",
            });
            expect(deleted.status).toBe(200);
            return "deleted";
          },
        }),
      ).toHaveLength(2);
    } finally {
      await server.stop();
    }
  },
  120_000,
);
