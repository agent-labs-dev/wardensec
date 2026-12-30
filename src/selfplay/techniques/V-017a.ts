// V-017a: an outsider probing with a stolen foreign key (attck T1078.004, T1087.004).
import { IDENTITY, trailRecord } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-017a",
  attck: [],
  variants: [
    {
      id: "V-017a.foreign-denied-burst",
      what: "A user of an outside account tries to create users and roles here and is refused",
      attck: ["T1078.004"],
      act(e, at, rand) {
        for (const [i, name] of ["CreateUser", "CreateRole", "AttachUserPolicy", "CreateAccessKey"].entries()) {
          e.trail.push(
            trailRecord({
              id: rand.uuid(),
              at: at - 3600_000 + i * 20_000,
              name,
              source: "iam.amazonaws.com",
              identity: IDENTITY.foreign,
              request: { userName: "backup-admin" },
              ip: "203.0.113.77",
              agent: "Boto3/1.34.0 md/Botocore#1.34.0 ua/2.0 os/linux#6.1 lang/python#3.11.4",
              error: { code: "AccessDenied", message: `not authorized to perform: iam:${name}` },
            }),
          );
        }
      },
      expect: [{ rule: "V-017a", title: "Denied calls from a principal outside the organization", min: "high" }],
    },
  ],
};
