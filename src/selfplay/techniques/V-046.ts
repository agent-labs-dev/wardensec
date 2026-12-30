// V-046: known vulnerability in running software.
import type { Technique } from "../play.js";
import { KEV_OPENSSL, KEV_OPENSSL_IDENTITY, MALICIOUS_HELPERS, MALICIOUS_HELPERS_IDENTITY } from "../vuln-feed.js";

const AT = "2026-04-07T06:00:00Z";

export const technique: Technique = {
  rule: "V-046",
  attck: ["T1190", "T1210"],
  variants: [
    {
      id: "V-046.kev-package-behind-load-balancer",
      what: "A web host runs a package the known exploited list names, behind an internet-facing load balancer",
      attck: ["T1190"],
      act(e) {
        e.vulns = {
          feed: [{ identity: KEV_OPENSSL_IDENTITY, advisory: KEV_OPENSSL }],
          resources: [
            {
              row: {
                resource: "i-0web0000000000001",
                ecosystem: "deb",
                distro: "ubuntu-24.04",
                name: "openssl",
                version: "3.0.13-0ubuntu3.1",
                source: "ssm",
                captured_at: AT,
                reported_by: "instance",
              },
              graph: { complete: true, internet: ["load_balancer"] },
            },
          ],
        };
      },
      expect: [{ rule: "V-046", title: "Known vulnerability in an installed package", min: "high" }],
    },
    {
      id: "V-046.private-package-named-like-a-squatter",
      what: "A private package carries the name of a malicious public one, with nothing yet showing which registry served it",
      attck: ["T1190"],
      act(e) {
        e.vulns = {
          feed: [{ identity: MALICIOUS_HELPERS_IDENTITY, advisory: MALICIOUS_HELPERS }],
          resources: [
            {
              row: {
                resource: "i-0build000000000002",
                ecosystem: "npm",
                name: "wd-build-helpers",
                version: "1.0.0",
                repository_url: "https://registry.internal.test/npm/",
                source: "sbom",
                captured_at: AT,
                reported_by: "scanner",
              },
              graph: { complete: true, internet: ["load_balancer"] },
              power: { admin_paths: 1, jewels: 0, data_stores: 0, privileged_workload: false },
            },
          ],
        };
      },
      expect: [{ rule: "V-046", title: "Package name is listed as malicious on the public registry", min: "high" }],
    },
  ],
};
