// V-017: an outsider with a stolen key sweeps regions looking for where the estate runs (catalog aws ID-20, ID-23).
import { IDENTITY, trailRecord } from "../estate.js";
import type { Technique } from "../play.js";

const REGIONS = ["us-east-1", "us-east-2", "us-west-1", "us-west-2", "eu-west-1", "eu-central-1"];

export const technique: Technique = {
  rule: "V-017",
  attck: [],
  variants: [
    {
      id: "V-017.region-sweep",
      what: "A stolen key, used from an outside network, lists instances in six regions inside a minute",
      attck: [],
      act(e, at, rand) {
        for (const [i, region] of REGIONS.entries()) {
          e.trail.push(
            trailRecord({
              id: rand.uuid(),
              at: at - 3600_000 + i * 8_000,
              name: "DescribeInstances",
              source: "ec2.amazonaws.com",
              identity: IDENTITY.alice,
              ip: "203.0.113.77",
              extra: { awsRegion: region, readOnly: true },
            }),
          );
        }
      },
      expect: [
        { rule: "V-017", title: "One principal calling into five or more regions within a minute", min: "high" },
      ],
    },
  ],
};
