// V-014b: an admin port opened to the internet on a public instance (attck T1190, T1133).
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-014b",
  attck: [],
  variants: [
    {
      id: "V-014b.ssh-open-to-world",
      what: "A public instance's security group opens SSH to every address",
      attck: ["T1133"],
      act(e) {
        e.security_groups.push({
          GroupId: "sg-0selfplayssh00001",
          GroupName: "jump-ssh",
          VpcId: "vpc-0selfplay0000001",
          OwnerId: "123456789012",
          IpPermissions: [
            { IpProtocol: "tcp", FromPort: 22, ToPort: 22, IpRanges: [{ CidrIp: "0.0.0.0/0" }], Ipv6Ranges: [] },
          ],
          IpPermissionsEgress: [],
        });
        e.instances.push({
          InstanceId: "i-0selfplayjump0001",
          InstanceType: "t3.micro",
          State: { Name: "running" },
          LaunchTime: "2026-04-01T00:00:00.000Z",
          PrivateIpAddress: "10.0.0.5",
          PublicIpAddress: "198.51.100.40",
          SecurityGroups: [{ GroupId: "sg-0selfplayssh00001", GroupName: "jump-ssh" }],
          Tags: [{ Key: "Name", Value: "jump" }],
          MetadataOptions: {
            HttpTokens: "required",
            HttpPutResponseHopLimit: 1,
            HttpEndpoint: "enabled",
            State: "applied",
          },
        });
      },
      expect: [{ rule: "V-014b", title: "Admin port open to the internet on a public instance", min: "high" }],
    },
  ],
};
