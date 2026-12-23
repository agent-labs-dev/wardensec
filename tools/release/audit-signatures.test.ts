// biome-ignore lint/style/noRestrictedImports: test only. Runs the build's audit script under sh with a stand-in npm
import { spawnSync } from "node:child_process";
import { chmodSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { afterAll, describe, expect, it } from "vitest";
import { makeTempDir } from "../../src/testing/__fixtures__/temp.js";

// The image build's signature audit passes only on two runs that both pass and agree; a refusal twice reads as
// tampering, and two different answers read as an inconsistent registry or Sigstore answer. Every case stops the build
// but the first, and both runs' output is in the log.

const SCRIPT = fileURLToPath(new URL("./audit-signatures.sh", import.meta.url));
const dirs: string[] = [];
afterAll(() => {
  for (const d of dirs) rmSync(d, { recursive: true, force: true });
});

const PASS =
  "audited 54 packages in 2s\n\n54 packages have verified registry signatures\n\n12 packages have verified attestations";
const PASS_FEWER = PASS.replace("12 packages have verified attestations", "11 packages have verified attestations");
const REFUSE =
  "audited 54 packages in 1s\n\n54 packages have verified registry signatures\n\n1 package has an invalid attestation:\n\n@smithy/types@4.18.0 (https://registry.npmjs.org/)";

/** Runs the script with an npm that answers RUNS in order: each its output and exit code. */
function audit(runs: [string, number][]) {
  const dir = makeTempDir("wd-audit-");
  dirs.push(dir);
  runs.forEach(([out, code], i) => {
    writeFileSync(join(dir, `out${i + 1}`), `${out}\n`);
    writeFileSync(join(dir, `rc${i + 1}`), `${code}\n`);
  });
  writeFileSync(
    join(dir, "npm"),
    [
      "#!/bin/sh",
      '[ "$*" = "audit signatures" ] || exit 9',
      'n=$(($(cat "$D/n" 2>/dev/null || echo 0) + 1)); echo "$n" >"$D/n"',
      'cat "$D/out$n"; exit "$(cat "$D/rc$n")"',
      "",
    ].join("\n"),
  );
  chmodSync(join(dir, "npm"), 0o755);
  const r = spawnSync("sh", [SCRIPT], { env: { PATH: `${dir}:/usr/bin:/bin`, D: dir }, encoding: "utf8" });
  return { status: r.status, stdout: r.stdout, stderr: r.stderr };
}

describe("the build's signature audit", () => {
  it("passes on two equal passes, the timing line aside, and logs both", () => {
    const r = audit([
      [PASS, 0],
      [PASS.replace("in 2s", "in 3s"), 0],
    ]);
    expect(r.status).toBe(0);
    expect(r.stdout).toContain("---- npm audit signatures, run 1 (exit 0)");
    expect(r.stdout).toContain("---- npm audit signatures, run 2 (exit 0)");
    expect(r.stderr).toBe("");
  });

  it("stops on the same refusal twice, as tampering", () => {
    const r = audit([
      [REFUSE, 1],
      [REFUSE, 1],
    ]);
    expect(r.status).toBe(1);
    expect(r.stdout).toContain("@smithy/types@4.18.0");
    expect(r.stderr).toContain("refused the same packages twice");
  });

  it("stops on two answers, whichever came first, and on two passes that verified different counts", () => {
    for (const runs of [
      [
        [REFUSE, 1],
        [PASS, 0],
      ],
      [
        [PASS, 0],
        [REFUSE, 1],
      ],
      [
        [PASS, 0],
        [PASS_FEWER, 0],
      ],
    ] as [string, number][][]) {
      const r = audit(runs);
      expect(r.status).toBe(1);
      expect(r.stderr).toContain("gave two answers");
      expect(r.stderr).toContain("Nothing is built");
    }
  });
});
