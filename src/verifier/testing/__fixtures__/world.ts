import { VerifierWorld as Estate } from "../../../testing/verifier-world.js";

/** Include the session issuer's account as returned by CloudTrail for an assumed role. */
export class VerifierWorld extends Estate {
  override trail(attribute: Parameters<Estate["trail"]>[0]) {
    return super.trail(attribute).map((event) => {
      const record = JSON.parse(event.cloudTrailEvent);
      const issuer = record.userIdentity?.sessionContext?.sessionIssuer;
      if (!issuer) return event;
      issuer.accountId = issuer.arn.split(":")[4];
      return { ...event, cloudTrailEvent: JSON.stringify(record) };
    });
  }
}
