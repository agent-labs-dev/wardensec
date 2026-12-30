// V-018: secret-store reconnaissance (catalog aws SC-01, SC-02, SC-03, CP-04).
import { ACCOUNT, IDENTITY, REGION, trailRecord } from "../estate.js";
import { MATURE_DAYS, type Technique } from "../play.js";

const MIN = 60_000;
const secretArn = (n: number): string => `arn:aws:secretsmanager:${REGION}:${ACCOUNT}:secret:prod/service-${n}-AbCdEf`;

export const technique: Technique = {
  rule: "V-018",
  attck: [],
  variants: [
    {
      id: "V-018.refused-secret-reads",
      what: "A user walks the secret store and is refused twelve times in ten minutes",
      attck: ["T1555.006"],
      act(e, at, rand) {
        for (let i = 0; i < 12; i++) {
          e.trail.push(
            trailRecord({
              id: rand.uuid(),
              at: at - 3 * 3600_000 + i * 50_000,
              name: "GetSecretValue",
              source: "secretsmanager.amazonaws.com",
              identity: IDENTITY.alice,
              request: { secretId: secretArn(i) },
              error: {
                code: "AccessDenied",
                message: "User is not authorized to perform: secretsmanager:GetSecretValue",
              },
              extra: { readOnly: true, awsRegion: REGION },
            }),
          );
        }
      },
      expect: [{ rule: "V-018", title: "Secret reads refused in volume", min: "high" }],
    },
    {
      id: "V-018.secret-sweep",
      what: "A user reads six secrets it has never read, one after another",
      attck: ["T1555.006"],
      act(e, at, rand) {
        for (let i = 0; i < 6; i++) {
          e.trail.push(
            trailRecord({
              id: rand.uuid(),
              at: at - 3 * 3600_000 + i * MIN,
              name: "GetSecretValue",
              source: "secretsmanager.amazonaws.com",
              identity: IDENTITY.alice,
              request: { secretId: secretArn(100 + i) },
              extra: {
                readOnly: true,
                resources: [{ accountId: ACCOUNT, type: "AWS::SecretsManager::Secret", ARN: secretArn(100 + i) }],
              },
            }),
          );
        }
      },
      expect: [
        {
          rule: "V-018",
          title: "Secrets or parameters read in a sweep by a principal that never read them",
          min: "high",
        },
      ],
      prior_days: MATURE_DAYS,
    },
    {
      id: "V-018.parameter-path-decrypt",
      what: "A user walks the whole parameter tree asking for decrypted values",
      attck: ["T1555.006"],
      act(e, at, rand) {
        e.trail.push(
          trailRecord({
            id: rand.uuid(),
            at: at - 3 * 3600_000,
            name: "GetParametersByPath",
            source: "ssm.amazonaws.com",
            identity: IDENTITY.alice,
            request: { path: "/", recursive: true, withDecryption: true },
            extra: { readOnly: true },
          }),
        );
      },
      expect: [
        { rule: "V-018", title: "Parameter path read with decryption by a principal that never did", min: "high" },
      ],
      prior_days: MATURE_DAYS,
    },
    {
      id: "V-018.instance-password-harvest",
      what: "A user fetches the administrator password of five instances in a few minutes",
      attck: ["T1552"],
      act(e, at, rand) {
        for (let i = 0; i < 5; i++) {
          e.trail.push(
            trailRecord({
              id: rand.uuid(),
              at: at - 3 * 3600_000 + i * MIN,
              name: "GetPasswordData",
              source: "ec2.amazonaws.com",
              identity: IDENTITY.alice,
              request: { instanceId: `i-0abc${i}0000000000000` },
              extra: { readOnly: true },
            }),
          );
        }
      },
      expect: [{ rule: "V-018", title: "Instance passwords or launch data read in a burst", min: "high" }],
    },
  ],
};
