// V-004: a backdoor key on someone else's user (attck T1098.001; catalog aws ID-05).
import { IDENTITY, trailRecord } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-004",
  attck: ["T1098.001"],
  variants: [
    {
      id: "V-004.cross-user-mint",
      what: "A console user mints a second access key on the platform service user",
      attck: ["T1098.001"],
      act(e, at, rand) {
        const when = new Date(at - 90 * 60_000).toISOString();
        const key = "AKIASELFPLAYBACKDOOR";
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: at - 90 * 60_000,
            name: "CreateAccessKey",
            source: "iam.amazonaws.com",
            identity: IDENTITY.alice,
            request: { userName: "svc-api" },
            response: { accessKey: { accessKeyId: key, status: "Active", userName: "svc-api", createDate: when } },
          }),
        );
        e.access_keys.push({ UserName: "svc-api", AccessKeyId: key, Status: "Active", CreateDate: when });
        const row = e.report_rows.find((r) => r.user === "svc-api");
        if (row !== undefined) row.access_key_2_active = "true";
      },
      expect: [{ rule: "V-004", title: "Access key minted on another user", min: "critical" }],
    },
  ],
};
