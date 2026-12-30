// V-013: an auto scaling group's launch template starts every machine accepting IMDSv1.
import type { Technique } from "../play.js";

const fromTemplate = (id: string, at: string) => ({
  InstanceId: id,
  InstanceType: "t3.medium",
  State: { Name: "running" },
  LaunchTime: at,
  PrivateIpAddress: "10.0.1.20",
  SecurityGroups: [],
  Tags: [
    { Key: "Name", Value: "web-fleet" },
    { Key: "aws:ec2launchtemplate:id", Value: "lt-0selfplay0000001" },
    { Key: "aws:ec2launchtemplate:version", Value: "4" },
  ],
  MetadataOptions: { HttpTokens: "optional", HttpPutResponseHopLimit: 1, HttpEndpoint: "enabled", State: "applied" },
});

export const technique: Technique = {
  rule: "V-013",
  attck: [],
  variants: [
    {
      id: "V-013.template-imdsv1-fleet",
      what: "A launch template is published accepting IMDSv1 and its group launches two machines from it",
      attck: [],
      act(e) {
        e.instances.push(
          fromTemplate("i-0selfplay00000013", "2026-04-01T00:00:00.000Z"),
          fromTemplate("i-0selfplay00000014", "2026-04-01T00:05:00.000Z"),
        );
      },
      expect: [{ rule: "V-013", title: "Launch template launches instances that accept IMDSv1", min: "high" }],
    },
  ],
};
