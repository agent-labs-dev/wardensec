// V-047: a vulnerability with a path to harm.
import { ACCOUNT, GUARDDUTY_DETECTOR_ID, REGION } from "../estate.js";
import type { Technique } from "../play.js";
import {
  KEV_OPENSSL,
  KEV_OPENSSL_IDENTITY,
  MALICIOUS_HELPERS,
  MALICIOUS_HELPERS_IDENTITY,
  SQUAT_HASH,
} from "../vuln-feed.js";

const AT = "2026-04-07T06:00:00Z";

export const technique: Technique = {
  rule: "V-047",
  attck: ["T1190", "T1195.002", "T1068"],
  variants: [
    {
      id: "V-047.kev-package-internet-admin",
      what: "A host behind an internet-facing load balancer runs a package the known exploited list names, with an administrator's identity",
      attck: ["T1190", "T1068"],
      act(e) {
        e.vulns = {
          feed: [{ identity: KEV_OPENSSL_IDENTITY, advisory: KEV_OPENSSL }],
          resources: [
            {
              row: {
                resource: "i-0web0000000000003",
                ecosystem: "deb",
                distro: "ubuntu-24.04",
                name: "openssl",
                version: "3.0.13-0ubuntu3.1",
                source: "ssm",
                captured_at: AT,
                reported_by: "instance",
              },
              graph: { complete: true, internet: ["load_balancer"] },
              power: { admin_paths: 1, jewels: 0, data_stores: 0, privileged_workload: false },
            },
          ],
        };
      },
      expect: [
        {
          rule: "V-047",
          title: "Vulnerability exploited in the wild on software open to the internet",
          min: "critical",
        },
        {
          rule: "V-047",
          title: "Vulnerability exploited in the wild on software with powerful access",
          min: "critical",
        },
      ],
    },
    {
      id: "V-047.host-detection-after-version-start",
      what: "A scanner finding on an instance is dated after the installed vulnerable version started running",
      attck: ["T1190"],
      act(e, at, rand) {
        const id = rand.uuid().replace(/-/g, "");
        const instance = "i-0aaa1111bbbb2222c";
        const type = "Backdoor:EC2/C&CActivity.B";
        const observed = new Date(at - 20 * 60_000).toISOString();
        e.guardduty_findings.push({
          Id: id,
          Arn: `arn:aws:guardduty:${REGION}:${ACCOUNT}:detector/${GUARDDUTY_DETECTOR_ID}/finding/${id}`,
          Type: type,
          Severity: 5,
          Region: REGION,
          AccountId: ACCOUNT,
          CreatedAt: observed,
          UpdatedAt: observed,
          Resource: { ResourceType: "Instance", InstanceDetails: { InstanceId: instance } },
          Service: { ServiceName: "guardduty", DetectorId: GUARDDUTY_DETECTOR_ID, Archived: false, Count: 1 },
        });
        e.vulns = {
          feed: [{ identity: KEV_OPENSSL_IDENTITY, advisory: KEV_OPENSSL }],
          resources: [
            {
              row: {
                resource: instance,
                ecosystem: "deb",
                distro: "ubuntu-24.04",
                name: "openssl",
                version: "3.0.13-0ubuntu3.1",
                source: "ssm",
                captured_at: AT,
                reported_by: "instance",
              },
              first_seen_running: AT,
              evidence: [{ source: "guardduty", finding_id: id, type, at: observed }],
            },
          ],
        };
      },
      expect: [{ rule: "V-047", title: "Signs of an attack on a resource with a known vulnerability", min: "high" }],
    },
    {
      id: "V-047.hash-confirmed-malicious-package",
      what: "A package whose file hash is the one a malicious-package record lists is running on a build host",
      attck: ["T1195.002"],
      act(e) {
        e.vulns = {
          feed: [{ identity: MALICIOUS_HELPERS_IDENTITY, advisory: MALICIOUS_HELPERS }],
          resources: [
            {
              row: {
                resource: "i-0build000000000004",
                ecosystem: "npm",
                name: "wd-build-helpers",
                version: "1.0.0",
                source: "sbom",
                captured_at: AT,
                reported_by: "scanner",
              },
              hash: SQUAT_HASH,
              corroborated: true,
            },
          ],
        };
      },
      expect: [{ rule: "V-047", title: "Proven malicious package is running", min: "critical" }],
    },
  ],
};
