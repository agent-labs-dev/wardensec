// V-035: a credential nobody claimed (catalog aws SC-06). The adversary's quietest foothold is a long-lived key on an
// identity no one owns: it is never rotated, never missed, and nobody can say what a revocation would break.
import { ACCOUNT, reportRow, user } from "../estate.js";
import type { Technique } from "../play.js";

const DAY = 86_400_000;
const TITLE = "Active access key whose user has no owner or consumer tag";
// A user and its key, with the credential-report row the report-against-listing control counts beside them.
function addUserWithKey(
  e: Parameters<Technique["variants"][number]["act"]>[0],
  name: string,
  id: string,
  keyId: string,
  createdAt: number,
  tags: unknown[],
): void {
  e.users.push(user(name, id, { Tags: tags }));
  e.access_keys.push({
    UserName: name,
    AccessKeyId: keyId,
    Status: "Active",
    CreateDate: new Date(createdAt).toISOString(),
  });
  e.report_rows.push(
    reportRow(name, `arn:aws:iam::${ACCOUNT}:user/${name}`, {
      access_key_1_active: "true",
      access_key_1_last_used_date: new Date(createdAt + DAY).toISOString(),
    }),
  );
}

export const technique: Technique = {
  rule: "V-035",
  attck: [],
  variants: [
    {
      id: "V-035.untagged-user-with-key",
      what: "A user with no tags appears with an Active access key that nobody has claimed",
      attck: [],
      act(e, at) {
        addUserWithKey(e, "batch-sync", "AIDASELFPLAY35000001", "AKIASELFPLAYUNOWNED1", at - 2 * DAY, []);
      },
      expect: [{ rule: "V-035", title: TITLE, min: "high" }],
    },
    {
      id: "V-035.environment-tag-only",
      what: "A user tagged only with an environment, which says where it runs and not whose it is, holds a new Active key",
      attck: [],
      act(e, at) {
        addUserWithKey(e, "report-export", "AIDASELFPLAY35000002", "AKIASELFPLAYUNOWNED2", at - 1 * DAY, [
          { Key: "env", Value: "prod" },
        ]);
      },
      expect: [{ rule: "V-035", title: TITLE, min: "high" }],
    },
  ],
};
