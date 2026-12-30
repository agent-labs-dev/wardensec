// V-049: an AWS security update waiting.
import type { Technique } from "../play.js";

const AT = "2026-04-07T06:00:00Z";

export const technique: Technique = {
  rule: "V-049",
  attck: ["T1190", "T1068"],
  variants: [
    {
      id: "V-049.cache-update-past-apply-by",
      what: "A critical cache security update is still not applied after AWS's recommended date",
      attck: ["T1190"],
      act(e) {
        e.vulns = {
          feed: [],
          resources: [],
          platforms: [
            {
              resource: "cache-selfplay-update",
              identity_class: "aws_engine",
              name: "elasticache/redis",
              version: "7.1",
              reported_by: "aws",
            },
          ],
          updates: [
            {
              at: { platform: 0 },
              update: {
                check: "CACHE_SECURITY_UPDATE",
                service: "elasticache",
                severity: "critical",
                recommended_apply_by: "2026-03-30T00:00:00.000Z",
              },
            },
          ],
        };
      },
      expect: [{ rule: "V-049", title: "Cache service has a security update waiting", min: "high" }],
    },
    {
      id: "V-049.patches-for-an-exploited-flaw",
      what: "An instance is missing security patches, one of which fixes a flaw on the known exploited list",
      attck: ["T1068"],
      act(e) {
        e.vulns = {
          feed: [],
          resources: [
            {
              row: {
                resource: "i-0patch000000000005",
                ecosystem: "deb",
                distro: "ubuntu-24.04",
                name: "bash",
                version: "5.2.21-2ubuntu4",
                source: "ssm",
                captured_at: AT,
                reported_by: "instance",
              },
            },
          ],
          updates: [
            {
              at: { package: 0 },
              update: {
                check: "PATCHES_MISSING",
                patches: 3,
                cves: [
                  {
                    exploited: "wild",
                    strength: "kev",
                    exposure: "internet",
                    power: "little",
                    impact: "takeover",
                    running: "running",
                    network_vector: true,
                    epss: 400,
                    malicious: null,
                    here: [],
                    path: [],
                  },
                ],
              },
            },
          ],
        };
      },
      expect: [{ rule: "V-049", title: "Instance is missing security patches", min: "high" }],
    },
  ],
};
