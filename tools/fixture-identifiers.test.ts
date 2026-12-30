import { createHash } from "node:crypto";
import { readdirSync, readFileSync } from "node:fs";
import { join, sep } from "node:path";
import { expect, it } from "vitest";

const accessKey = /(?<![A-Z0-9])(?:AKIA|ASIA|ABIA|ACCA)[A-Z0-9]{16}(?![A-Z0-9])/g;

// Pin only the existing matches in each frozen fixture. A new match in the same file also fails.
const existing = {
  "src/console/__fixtures__/demo-install.ts": "jW31uCFA1e6QuVXVbImcOQ7CLKn4XPWL-uwboVuSBz8",
  "src/console/__fixtures__/demo-single.ts": "jW31uCFA1e6QuVXVbImcOQ7CLKn4XPWL-uwboVuSBz8",
  "src/console/__fixtures__/scenarios.ts": "JKuULcpT7N4i2sNraRMDYCDobu_wKIrxToPMsrrCTcY",
  "src/rules/__fixtures__/V-010.ts": "ix3i3w3sXRWCEqFV3wpHL46qRM3NSQz5Nktzx05cEw8",
  "src/rules/__fixtures__/V-017a.ts": "tn-tsWKVn0Lig2RII9mYeRStZEY5OZpb-oDo6qE0MxY",
  "src/rules/__fixtures__/V-041.ts": "PcrHDeTIKD0btwxIQi-IcfhwZx2omsfySnRXHl3AFpY",
  "src/rules/__fixtures__/V-043.ts": "gssiP3NskEAsPYIS8PloHMRN150oPgAEXvO7571KJ0I",
  "src/rules/__fixtures__/V-045.ts": "G6akn4SvxRdjEXf9j7gY2LQgyaBE_53yr_2uFXR303Q",
  "src/rules/clauses/__fixtures__/trail.ts": "lhA0UZxE6dFv1GV9a-sYQ3I5Lwf2ct3FPahi-uTELpM",
  "src/setup/bootstrap/__fixtures__/approved-estate.ts": "qv1OyIz5LJmuH37LGdPbBFPD8e0OzgfaDnOFXwlqeu0",
  "src/setup/bootstrap/__fixtures__/serial-install.ts": "MVU3WQvZQUu8d2g0rybaZD56IZfiYdtXg6vE-gyKplc",
  "src/trial/__fixtures__/wire.ts": "yVFuRTAa8TlX_Dx1H0M2zZQuHz3DgYYnMIMCUtx-DK0",
  "src/verifier/standing/__fixtures__/template-cases.ts": "vAISpmDlCyMpzCjJWuxITpuIa8rWyllDmE8LFQFf3n4",
  "src/verifier/standing/__fixtures__/templates.ts": "kD33KLq7ZNmapsgqFjr1uSLBbXS1MiiR0ihJusVAlog",
  "src/verifier/testing/__fixtures__/act-ledger.ts": "MVU3WQvZQUu8d2g0rybaZD56IZfiYdtXg6vE-gyKplc",
  // Two transport inputs and one detector control are pinned by repository hygiene.
  "tools/adoption-asks.ts": "MVU3WQvZQUu8d2g0rybaZD56IZfiYdtXg6vE-gyKplc",
  "tools/demo-export.test.ts": "-eByY8w1H0HQm31mFhh4IT82wjbBlXo1keyU8QIH1ZI",
  "tools/lambda-requests.ts": "MVU3WQvZQUu8d2g0rybaZD56IZfiYdtXg6vE-gyKplc",
};

it("checks access key literals in every source fixture, tool and benchmark", () => {
  for (const prefix of ["AKIA", "ASIA", "ABIA", "ACCA"])
    expect((prefix + "A".repeat(16)).match(accessKey)).toHaveLength(1);
  const hits: Record<string, string> = {};
  for (const root of ["src", "tools", "fixtures"]) {
    for (const entry of readdirSync(root, { recursive: true, withFileTypes: true })) {
      if (!entry.isFile()) continue;
      const file = join(entry.parentPath, entry.name).split(sep).join("/");
      if (root === "src" && !file.includes("/__fixtures__/")) continue;
      const matches = readFileSync(file, "utf8").match(accessKey);
      if (matches) hits[file] = createHash("sha256").update(matches.join("\n")).digest("base64url");
    }
  }
  expect(hits).toEqual(existing);
});
