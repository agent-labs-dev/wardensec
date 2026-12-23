// A reputation list has caught one of the estate's own NAT addresses (benign mechanic own-egress-on-a-blocklist): the
// estate's own calls through it must not read as calls from a known-bad address.
import { IDENTITY, LISTED_NAT, trailRecord } from "../estate.js";
import type { BenignGenerator } from "../play.js";

export const generator: BenignGenerator = {
  id: "egress-on-blocklist",
  mechanics: ["own-egress-on-a-blocklist"],
  variants: [
    {
      id: "egress-on-blocklist.workload-reads",
      what: "A workload behind the listed NAT reads its configuration and writes its queue, as it does every hour",
      act(e, at, rand) {
        for (let i = 0; i < 6; i++) {
          e.trail.push(
            trailRecord({
              id: rand.uuid(),
              at: at - 6 * 3600_000 + i * 3600_000,
              name: i % 2 === 0 ? "GetParameter" : "SendMessage",
              source: i % 2 === 0 ? "ssm.amazonaws.com" : "sqs.amazonaws.com",
              identity: IDENTITY.app_instance,
              ip: LISTED_NAT,
              agent: "aws-sdk-go-v2/1.30.0 os/linux lang/go#1.22",
              extra: { readOnly: i % 2 === 0 },
            }),
          );
        }
      },
    },
    {
      id: "egress-on-blocklist.operator-console",
      what: "An operator on the office network, which leaves through the listed NAT, lists buckets and instances",
      act(e, at, rand) {
        for (const [i, [name, source]] of [
          ["ListBuckets", "s3.amazonaws.com"],
          ["DescribeInstances", "ec2.amazonaws.com"],
        ].entries()) {
          e.trail.push(
            trailRecord({
              id: rand.uuid(),
              at: at - 3600_000 + i * 30_000,
              name: name as string,
              source: source as string,
              identity: IDENTITY.alice,
              ip: LISTED_NAT,
              extra: { readOnly: true },
            }),
          );
        }
      },
    },
  ],
};
