import { describe, expect, it } from "vitest";
import { rootText } from "../release/__fixtures__/roots.js";
import { signer } from "../release/__fixtures__/sshsig/sign.js";
import { CLASS_WORDS, keyLines, rootLine, signerLines } from "../release/posture.js";
import { parseRoot, ROOT_APPLICATION, type RootRecord } from "../release/root.js";
import { ED25519 } from "../release/sshsig.js";
import { releaseTrustOf, trustCardLines } from "./trust-card.js";

// the card A01, the Release page and /health show the class and custody of every key behind the running release, the
// require line, and each pending release with the time it becomes adoptable. The words are the launcher's, so the
// terminal and the card agree.

const SR = [0, 1].map((i) => signer(`card soft root ${i}`, ED25519));
const SL = [0, 1, 2].map((i) => signer(`card soft rel ${i}`, ED25519));
const SK = [0, 1].map((i) => signer(`card sk rel ${i}`));
const SKR = [0, 1].map((i) => signer(`card sk root ${i}`, undefined, ROOT_APPLICATION));

function root(o: Partial<Parameters<typeof rootText>[0]> = {}): RootRecord {
  const p = parseRoot(
    rootText({ serial: 2, root: SR, release: SL, witnesses: [], thresholds: [2, 2, 0], test: false, ...o }),
  );
  if (!p.ok) throw new Error(p.code);
  return p.root;
}

const counted = (kid: string) => ({ kid, counter: null, class: "software" as const, custody: null });

describe("the release-trust card (B4.2)", () => {
  it("names each signer's class and custody, the root's posture and every key's class in the design's words", () => {
    const custody = {
      [SR[0]?.kid ?? ""]: "vault-a",
      [SR[1]?.kid ?? ""]: "kms-1",
      [SL[0]?.kid ?? ""]: "vault-a",
      [SL[1]?.kid ?? ""]: "kms-1",
      [SL[2]?.kid ?? ""]: "vault-a",
    };
    const t = releaseTrustOf(
      root({ distinctCustody: true, custody, delay: 24 }),
      [counted(SL[0]?.kid ?? ""), counted(SL[1]?.kid ?? "")],
      [{ name: "v1.1.0", seq: 2, adoptableFrom: "2027-03-02T00:00:00Z" }],
    );
    expect(t).not.toBeNull();
    if (t === null) return;
    // a custody is what the signer reported, said as such.
    expect(signerLines(t)).toEqual([
      `release signed by ${SL[0]?.kid}, software key, self-reported custody label: vault-a, 2 of 2 needed`,
      `release signed by ${SL[1]?.kid}, software key, self-reported custody label: kms-1, 2 of 2 needed`,
    ]);
    // The same sentence the launcher prints for this root.
    expect(rootLine(t)).toBe(
      "root 2: 2 software keys, 2 needed; release keys: 3 software keys, 2 needed, with distinct self-reported custody labels; this root does not require security keys; a new release waits 24 hours after it is first seen",
    );
    expect(keyLines(t)).toContain(
      `release key ${SL[2]?.kid}: ${CLASS_WORDS.software}; self-reported custody label: vault-a`,
    );
    expect(trustCardLines(t)).toContain("release v1.1.0 seq 2 pending: adoptable from 2027-03-02T00:00:00Z");
  });

  it("says what a root requires, and counts security keys apart from software keys", () => {
    const t = releaseTrustOf(root({ release: SK, require: undefined, test: false }), [], []);
    expect(t && rootLine(t)).toBe(
      "root 2: 2 software keys, 2 needed; release keys: 2 security keys, 2 needed; this root does not require security keys",
    );
    const sk = releaseTrustOf(root({ root: SKR, release: SK, require: "security-key" }), [], []);
    expect(sk && rootLine(sk)).toContain(
      "root 2: 2 security keys, 2 needed; release keys: 2 security keys, 2 needed; this root requires security keys",
    );
    expect(sk && keyLines(sk)[0]).toContain(CLASS_WORDS.security_key);
  });

  it("refuses to show a signer the root does not list, or a pending line outside its shape", () => {
    const r = root();
    expect(releaseTrustOf(r, [counted("wdr-0000000000000000")], [])).toBeNull();
    expect(releaseTrustOf(r, [], [{ name: "<b>v1</b>", seq: 1, adoptableFrom: "2027-03-02T00:00:00Z" }])).toBeNull();
    expect(releaseTrustOf(r, [], [{ name: "v1.0.0", seq: 1, adoptableFrom: "soon" }])).toBeNull();
  });
});
