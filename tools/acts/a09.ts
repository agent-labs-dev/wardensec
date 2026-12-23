import { type ActSpec, MINUTE } from "./spec.js";

export const A09: ActSpec = {
  id: "A09",
  title: "Delegate your domain",
  kind: "handoff",
  // the delegation is read by setup with public DNS before A10's card (src/setup/address.ts), so setup itself makes the
  // wait for it; A10's values stay unread until the parent's name servers answer with this zone's.
  purpose:
    "Add the four NS records with TTL 300 seconds at the parent DNS provider once A02 prints them. Setup verifies the zone’s apex NS TTL and waits until public DNS delegates to the new zone.",
  who: "whoever administers DNS for the parent domain — outside AWS, at a provider Warden holds no credential for and never will",
  actions: [
    ["route53", "ListHostedZones"],
    ["sns", "ListTopics"],
    ["cloudformation", "DescribeStacks"],
    ["route53", "GetHostedZone"],
    ["route53", "ListResourceRecordSets"],
  ],
  needs: ["A02"],
  because: ["the four name servers to publish do not exist until A02 creates the hosted zone"],
  optional: false,
  verifiedBy: "R1",
  typicalMs: 5 * MINUTE,
};
