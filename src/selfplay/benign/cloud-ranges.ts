// Machines that boot from auto-assigned addresses call AWS from the cloud's own published pool, a different /24 each
// day (benign mechanic aws-published-ranges): neither a person somewhere new nor credentials lifted off a host.
import { IDENTITY, trailRecord } from "../estate.js";
import type { BenignGenerator } from "../play.js";

export const generator: BenignGenerator = {
  id: "cloud-ranges",
  mechanics: ["aws-published-ranges"],
  variants: [
    {
      id: "cloud-ranges.node-from-auto-assigned-address",
      what: "A node without a NAT, booted this morning on a fresh address from the published pool, reads its bucket",
      act(e, at, rand) {
        for (let i = 0; i < 4; i++) {
          e.trail.push(
            trailRecord({
              id: rand.uuid(),
              at: at - 5 * 3600_000 + i * 600_000,
              name: "GetObject",
              source: "s3.amazonaws.com",
              identity: IDENTITY.app_instance,
              ip: `192.0.2.${17 + i}`,
              agent: "aws-sdk-java/2.25.0 Linux/6.1",
              extra: { readOnly: true },
            }),
          );
        }
      },
    },
  ],
};
