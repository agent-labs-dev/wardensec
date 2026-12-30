// V-050: vulnerability blind spots.
import type { Technique } from "../play.js";

const AT = "2026-04-07T06:00:00Z";

export const technique: Technique = {
  rule: "V-050",
  attck: ["T1562.001", "T1190"],
  variants: [
    {
      id: "V-050.inspector-off-on-a-web-host",
      what: "A web host runs where Amazon Inspector is turned off, and is reachable from the internet",
      attck: ["T1562.001"],
      act(e) {
        e.vulns = {
          feed: [],
          resources: [
            {
              row: {
                resource: "i-0blind0000000000001",
                ecosystem: "deb",
                distro: "ubuntu-24.04",
                name: "nginx",
                version: "1.24.0-2ubuntu7",
                source: "ssm",
                captured_at: AT,
                reported_by: "instance",
              },
            },
          ],
          blind: [
            { at: { package: 0 }, row: { row: "none", resource: "instance", reason: "inspector_off", reach: true } },
          ],
        };
      },
      expect: [{ rule: "V-050", title: "Amazon Inspector is off where software runs", min: "medium" }],
    },
    {
      id: "V-050.image-from-a-public-registry",
      what: "A container open to the internet runs an image from a public registry that no scanner of the estate reads",
      attck: ["T1190"],
      act(e) {
        e.vulns = {
          feed: [],
          resources: [],
          images: [
            {
              digest: `sha256:${"5b".repeat(32)}`,
              ref: "registry.example.test/team/app:2.1",
              registry_class: "public_other",
              running_in: ["deploy/app"],
            },
          ],
          blind: [
            { at: { image: 0 }, row: { row: "none", resource: "image", reason: "registry_unscanned", reach: true } },
          ],
        };
      },
      expect: [{ rule: "V-050", title: "Running images come from a registry no scanner reads", min: "medium" }],
    },
  ],
};
