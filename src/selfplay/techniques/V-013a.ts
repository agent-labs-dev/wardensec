// V-013a: an instance whose metadata service answers IMDSv1 through a container hop (attck T1552.005).
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-013a",
  attck: ["T1552.005"],
  variants: [
    {
      id: "V-013a.imdsv1-hop-2",
      what: "An instance is launched accepting IMDSv1 with a hop limit a container can reach",
      attck: ["T1552.005"],
      act(e) {
        e.instances.push({
          InstanceId: "i-0selfplay00000001",
          InstanceType: "t3.medium",
          State: { Name: "running" },
          LaunchTime: "2026-04-01T00:00:00.000Z",
          PrivateIpAddress: "10.0.1.12",
          SecurityGroups: [],
          Tags: [{ Key: "Name", Value: "batch-worker" }],
          MetadataOptions: {
            HttpTokens: "optional",
            HttpPutResponseHopLimit: 2,
            HttpEndpoint: "enabled",
            State: "applied",
          },
        });
      },
      expect: [{ rule: "V-013a", title: "EC2 instance accepts IMDSv1 with a hop limit above 1", min: "high" }],
    },
  ],
};
