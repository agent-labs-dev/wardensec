// V-019: an attacker trips GuardDuty, and the finding is triaged (catalog aws LG-08).
import { ACCOUNT, GUARDDUTY_DETECTOR_ID, REGION } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-019",
  attck: [],
  variants: [
    {
      id: "V-019.instance-credentials-off-host",
      what: "Credentials stolen from an instance are used from outside AWS, and GuardDuty raises a high finding",
      attck: [],
      act(e, at, rand) {
        const id = rand.uuid().replace(/-/g, "");
        e.guardduty_findings.push({
          Id: id,
          Arn: `arn:aws:guardduty:${REGION}:${ACCOUNT}:detector/${GUARDDUTY_DETECTOR_ID}/finding/${id}`,
          Type: "UnauthorizedAccess:IAMUser/InstanceCredentialExfiltration.OutsideAWS",
          Severity: 8,
          Confidence: 5,
          Region: REGION,
          AccountId: ACCOUNT,
          CreatedAt: new Date(at - 50 * 60_000).toISOString(),
          UpdatedAt: new Date(at - 20 * 60_000).toISOString(),
          Title: "Credentials created exclusively for an EC2 instance were used from an external IP address.",
          Description: "Instance credentials were used from outside AWS.",
          Resource: { ResourceType: "AccessKey" },
          Service: {
            ServiceName: "guardduty",
            DetectorId: GUARDDUTY_DETECTOR_ID,
            Archived: false,
            Count: 4,
            Action: { ActionType: "AWS_API_CALL" },
          },
        });
      },
      expect: [{ rule: "V-019", title: "GuardDuty finding of high or critical severity to triage", min: "high" }],
    },
  ],
};
