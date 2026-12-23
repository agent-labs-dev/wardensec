import { describe, expect, it } from "vitest";
import { s3Client } from "../../awslite/s3.js";
import { Bucket, s3Error } from "../../testing/__fixtures__/awslite-bucket.js";
import { HEARTBEAT_REL, heartbeatBytes } from "../heartbeat.js";
import { s3IntakeStore } from "../intake/index.js";
import { DefendStore } from "../store.js";
import { hashOf, makePlan } from "../testing/plan-world.js";
import { planAtRest } from "./at-rest.js";

// A signed plan that expired with no plan_accepted entry gets one notice saying why it was not started. It blames
// Defend's absence only when the verifier's own check-in, as S3 dated its versions, was stale or missing at the
// plan's expiry; a verifier that was checking in is said to have not started the plan in time.

const EXPIRES = "2026-10-21T12:13:00Z";
const AT = Date.parse(EXPIRES);
const BUCKET = "wardensec-state-111122223333-a2b3c4d5";
const CREDS = { accessKeyId: "AKIDEXAMPLE00000", secretAccessKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY" };
const DOWN = "Defend had not checked in, so it could not start the plan before it expired";
const LATE = "Defend did not start the plan before it expired";

/** The state bucket with a check-in at each instant, and the one mail planAtRest sends for an expired signed plan. */
async function noticeWith(checkIns: readonly number[], refuse = false): Promise<string> {
  const bucket = new Bucket(BUCKET);
  for (const t of checkIns) {
    bucket.clock = () => t;
    bucket.put(`wardensec/a2b3c4d5/${HEARTBEAT_REL}`, heartbeatBytes("v1.0.0").toString("utf8"));
  }
  if (refuse)
    bucket.override = (req) =>
      new URLSearchParams(req.queryString).has("versions") && req.queryString.includes("heartbeat")
        ? s3Error(403, "AccessDenied")
        : null;
  const s3 = s3Client({ region: "eu-west-1", credentials: () => CREDS, transport: bucket.transport });
  const store = new DefendStore({ s3, bucket: BUCKET, instance: "a2b3c4d5" });
  const mails: string[] = [];
  const plan = makePlan([{}], { expires_at: EXPIRES });
  const ports = {
    store,
    intake: s3IntakeStore(s3, BUCKET, store.root),
    pager: {
      publish: (_subject: string, message: string) => {
        mails.push(message);
        return Promise.resolve();
      },
    },
    now: () => AT + 90_000,
  };
  expect(await planAtRest(ports, plan, hashOf(plan), [])).toBe(true);
  expect(mails).toHaveLength(1);
  return mails[0] as string;
}

describe("the notice for a signed plan that expired unstarted", () => {
  it("does not blame Defend when it checked in 30 s before the expiry", async () => {
    // The check-in after the expiry is a later sweep's: it says nothing of the expiry.
    const mail = await noticeWith([AT - 600_000, AT - 30_000, AT + 30_000]);
    expect(mail).toContain(LATE);
    expect(mail).not.toContain(DOWN);
  });

  it("says Defend had not checked in when its last check-in was ten minutes before the expiry", async () => {
    expect(await noticeWith([AT - 600_000, AT + 30_000])).toContain(DOWN);
  });

  it("says Defend had not checked in when it never had by the expiry", async () => {
    expect(await noticeWith([AT + 30_000])).toContain(DOWN);
    expect(await noticeWith([])).toContain(DOWN);
  });

  it("holds the signer's bound: three minutes before the expiry is checked in, a second more is not", async () => {
    expect(await noticeWith([AT - 180_000])).toContain(LATE);
    expect(await noticeWith([AT - 181_000])).toContain(DOWN);
  });

  it("says Defend had not checked in when its check-ins cannot be listed", async () => {
    expect(await noticeWith([AT - 30_000], true)).toContain(DOWN);
  });
});
