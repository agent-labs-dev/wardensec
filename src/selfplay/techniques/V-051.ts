// V-051: baseline settings both public AWS baselines rate high or critical. Not an attack in themselves: what an
// internet scanner or a careless change finds first.
import { ACCOUNT } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-051",
  attck: [],
  variants: [
    {
      id: "V-051.private-ssh-open-to-world",
      what: "A group on a private instance opens SSH to every address",
      attck: [],
      act(e) {
        e.security_groups.push({
          GroupId: "sg-0selfplaypriv0001",
          GroupName: "batch-ssh",
          VpcId: "vpc-0selfplay0000001",
          OwnerId: ACCOUNT,
          IpPermissions: [
            { IpProtocol: "tcp", FromPort: 22, ToPort: 22, IpRanges: [{ CidrIp: "0.0.0.0/0" }], Ipv6Ranges: [] },
          ],
          IpPermissionsEgress: [],
        });
        e.instances.push({
          InstanceId: "i-0selfplaybatch001",
          InstanceType: "t3.micro",
          State: { Name: "running" },
          LaunchTime: "2026-04-01T00:00:00.000Z",
          PrivateIpAddress: "10.0.1.7",
          SecurityGroups: [{ GroupId: "sg-0selfplaypriv0001", GroupName: "batch-ssh" }],
          MetadataOptions: {
            HttpTokens: "required",
            HttpPutResponseHopLimit: 1,
            HttpEndpoint: "enabled",
            State: "applied",
          },
        });
      },
      expect: [{ rule: "V-051", title: "Security group opens a remote admin port to the internet", min: "medium" }],
    },
    {
      id: "V-051.database-minor-upgrades-off",
      what: "A database is created with automatic minor upgrades off",
      attck: [],
      act(e) {
        e.db_instances.push({
          DBInstanceIdentifier: "ledger",
          DBInstanceArn: `arn:aws:rds:us-east-1:${ACCOUNT}:db:ledger`,
          DbiResourceId: "db-SELFPLAYLEDGER0000000000",
          Engine: "postgres",
          EngineVersion: "16.3",
          DBInstanceClass: "db.t4g.medium",
          DBInstanceStatus: "available",
          PubliclyAccessible: false,
          StorageEncrypted: true,
          MultiAZ: true,
          AutoMinorVersionUpgrade: false,
          InstanceCreateTime: "2026-04-01T00:00:00.000Z",
        });
      },
      expect: [{ rule: "V-051", title: "Database instance does not take minor version upgrades", min: "medium" }],
    },
  ],
};
