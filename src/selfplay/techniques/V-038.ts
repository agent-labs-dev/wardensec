// V-038: the control plane of the hardware security module (catalog aws).
import { IDENTITY, REGION, trailRecord } from "../estate.js";
import type { Technique } from "../play.js";

const SOURCE = "cloudhsm.amazonaws.com";
const call = (id: string, at: number, name: string, request: Record<string, unknown>) =>
  trailRecord({ id, at, name, source: SOURCE, identity: IDENTITY.alice, request, extra: { awsRegion: REGION } });

export const technique: Technique = {
  rule: "V-038",
  attck: [],
  variants: [
    {
      id: "V-038.delete-cluster",
      what: "A console user deletes the signing cluster",
      attck: [],
      act(e, at, rand) {
        e.trail.push(call(rand.uuid(), at - 40 * 60_000, "DeleteCluster", { ClusterId: "cluster-selfplay0001" }));
      },
      expect: [{ rule: "V-038", title: "HSM cluster deleted", min: "critical" }],
    },
    {
      id: "V-038.delete-backups",
      what: "A console user deletes the cluster's backup, the only way back",
      attck: [],
      act(e, at, rand) {
        e.trail.push(call(rand.uuid(), at - 40 * 60_000, "DeleteBackup", { BackupId: "backup-selfplay0001" }));
      },
      expect: [{ rule: "V-038", title: "HSM backup deleted", min: "high" }],
    },
    {
      id: "V-038.copy-backup-out",
      what: "A console user copies the backup to a region nobody uses",
      attck: [],
      act(e, at, rand) {
        e.trail.push(
          call(rand.uuid(), at - 40 * 60_000, "CopyBackupToRegion", {
            BackupId: "backup-selfplay0001",
            DestinationRegion: "ap-southeast-3",
          }),
        );
      },
      expect: [{ rule: "V-038", title: "HSM backup copied to another region", min: "critical" }],
    },
    {
      id: "V-038.cluster-from-backup",
      what: "A console user builds a new cluster from the backup, in a network of their own",
      attck: [],
      act(e, at, rand) {
        e.trail.push(
          call(rand.uuid(), at - 40 * 60_000, "CreateCluster", {
            HsmType: "hsm2m.medium",
            SourceBackupId: "backup-selfplay0001",
          }),
        );
      },
      expect: [{ rule: "V-038", title: "HSM cluster built or restored from a backup", min: "high" }],
    },
  ],
};
