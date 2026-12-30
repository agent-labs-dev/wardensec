// V-027: a bucket readied for destruction (catalog aws DT-02): versioning suspended, so every later delete is final.
import { IDENTITY, REGION, trailRecord } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-027",
  attck: [],
  variants: [
    {
      id: "V-027.versioning-suspended",
      what: "A console user suspends versioning on a bucket before deleting from it",
      attck: ["T1490"],
      act(e, at, rand) {
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: at - 35 * 60_000,
            name: "PutBucketVersioning",
            source: "s3.amazonaws.com",
            identity: IDENTITY.alice,
            request: {
              bucketName: "selfplay-exports-0027",
              VersioningConfiguration: { Status: "Suspended" },
              versioning: "",
            },
            extra: { awsRegion: REGION },
          }),
        );
      },
      expect: [{ rule: "V-027", title: "Bucket versioning suspended", min: "high" }],
    },
  ],
};
