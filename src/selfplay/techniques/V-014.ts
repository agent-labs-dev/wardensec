// V-014: a database made publicly accessible and its security group opened to every address on its port (aws NW-01,
// PS-09; the access that follows is T1190).
import type { Technique } from "../play.js";

const GROUP = "sg-0selfplaydb000001";

export const technique: Technique = {
  rule: "V-014",
  attck: [],
  variants: [
    {
      id: "V-014.database-opened-to-internet",
      what: "A database is made publicly accessible and its security group admits every address on its port",
      attck: ["T1190"],
      act(e) {
        e.security_groups.push({
          GroupId: GROUP,
          GroupName: "orders-db",
          VpcId: "vpc-0selfplay0000001",
          OwnerId: "123456789012",
          IpPermissions: [
            { IpProtocol: "tcp", FromPort: 5432, ToPort: 5432, IpRanges: [{ CidrIp: "0.0.0.0/0" }], Ipv6Ranges: [] },
          ],
          IpPermissionsEgress: [],
        });
        e.db_instances.push({
          DBInstanceIdentifier: "orders",
          DBInstanceArn: "arn:aws:rds:us-east-1:123456789012:db:orders",
          DbiResourceId: "db-SELFPLAYORDERS0000000000",
          Engine: "postgres",
          EngineVersion: "16.3",
          DBInstanceClass: "db.t4g.medium",
          DBInstanceStatus: "available",
          PubliclyAccessible: true,
          StorageEncrypted: true,
          Endpoint: { Address: "orders.example.us-east-1.rds.amazonaws.com", Port: 5432 },
          VpcSecurityGroups: [{ VpcSecurityGroupId: GROUP, Status: "active" }],
          InstanceCreateTime: "2026-04-01T00:00:00.000Z",
        });
      },
      expect: [
        { rule: "V-014", title: "Publicly accessible database open to the internet on its port", min: "critical" },
      ],
    },
  ],
};
