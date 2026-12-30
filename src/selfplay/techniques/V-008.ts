// V-008: a database snapshot handed to another account (attck T1537; catalog aws DT-04).
import { ACCOUNT, FOREIGN_ACCOUNT, REGION } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-008",
  attck: ["T1537"],
  variants: [
    {
      id: "V-008.rds-snapshot-shared-out",
      what: "A manual database snapshot is shared with an account outside the organization",
      attck: ["T1537"],
      act(e, at) {
        e.db_snapshots.push({
          snapshot: {
            DBSnapshotIdentifier: "orders-manual-1",
            DBInstanceIdentifier: "orders",
            DBSnapshotArn: `arn:aws:rds:${REGION}:${ACCOUNT}:snapshot:orders-manual-1`,
            SnapshotType: "manual",
            Status: "available",
            Engine: "postgres",
            Encrypted: true,
            SnapshotCreateTime: new Date(at - 4 * 3600_000).toISOString(),
          },
          restore: [FOREIGN_ACCOUNT],
        });
      },
      expect: [{ rule: "V-008", title: "RDS snapshot shared with an out-of-org account", min: "critical" }],
    },
  ],
};
