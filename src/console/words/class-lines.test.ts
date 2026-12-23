import { describe, expect, it } from "vitest";
import type { DefendClass } from "../../authority/kernel/genesiscarry.js";
import { familySwitchedOff } from "../../verifier/actions/family.js";
import { BUILT_ACTS } from "../../verifier/judge/actor-acts.js";
import { DEFEND_CONTROL_WORDS } from "./settings.js";

// The consent screen (setup screen 5, Settings › Defend) offers only what Defend can do: every action family a class
// line names maps to acts a hand executes (BUILT_ACTS). A family with no built act fails here.
const FAMILIES: readonly {
  readonly words: RegExp;
  readonly acts: readonly string[];
}[] = [
  {
    words: /\broles?\b/i,
    acts: ["aws.iam.role.quarantine", "aws.iam.role.fence", "aws.iam.role.perimeter"],
  },
  {
    words: /\busers?\b/i,
    acts: ["aws.iam.user.quarantine", "aws.iam.user.fence"],
  },
  {
    words: /\bEC2 instances?\b|\binstances?\b/i,
    acts: ["aws.ec2.instance.isolate"],
  },
  { words: /\bECS tasks?\b/i, acts: ["aws.ecs.task.isolate"] },
  {
    words: /\baccess keys?\b|\bkeys?\b/i,
    acts: ["aws.iam.access_key.deactivate"],
  },
  { words: /\b(?:EBS )?snapshots?\b/i, acts: ["aws.ec2.snapshot.unshare"] },
  { words: /\bAMIs?\b|\bimages?\b/i, acts: ["aws.ec2.image.unshare"] },
  { words: /\bWAF\b|\bIP sets?\b/i, acts: ["aws.wafv2.ipset.block"] },
  { words: /\blistener TLS policy\b/i, acts: ["aws.elbv2.listener.set_tls_policy"] },
  { words: /\bbuckets?\b/i, acts: ["aws.s3.bucket.block_public"] },
  { words: /\bworkloads?\b|\bpods?\b/i, acts: ["k8s.pod.isolate"] },
  { words: /\bnodes?\b/i, acts: ["k8s.node.cordon"] },
  {
    words: /\bcron ?jobs?\b|\bscheduled jobs?\b/i,
    acts: ["k8s.cronjob.suspend"],
  },
  {
    words: /\bclusters?\b|\bKubernetes\b|\bEKS\b/i,
    acts: ["aws.eks.access_entry.suspend"],
  },
  { words: /\bports?\b|\bsecurity groups?\b/i, acts: [] },
];

function familiesIn(line: string) {
  return FAMILIES.filter((f) => f.words.test(line.replace(/^[^:]*:/, "")));
}

describe("Defend's class lines name built acts only", () => {
  it("covers the three classes", () => {
    expect(Object.keys(DEFEND_CONTROL_WORDS.class_lines).sort()).toEqual(["contain", "exposure", "identity"]);
  });

  for (const [cls, line] of Object.entries(DEFEND_CONTROL_WORDS.class_lines)) {
    it(`${cls}: every family it names is built`, () => {
      const fams = familiesIn(line);
      expect(fams.length, line).toBeGreaterThan(0);
      for (const f of fams) {
        expect(f.acts.length, `${line}: ${f.words}`).toBeGreaterThan(0);
        for (const a of f.acts) {
          expect(BUILT_ACTS.has(a as never), `${line}: ${a}`).toBe(true);
          expect(familySwitchedOff([cls as DefendClass], [{ action: a }])).toBe(false);
          expect(familySwitchedOff([], [{ action: a }])).toBe(true);
        }
      }
    });
  }

  it("fails on a family with no built act", () => {
    const bad = familiesIn("Exposure: close a public bucket, a key or an open port.");
    expect(bad.some((f) => f.acts.length === 0 || f.acts.some((a) => !BUILT_ACTS.has(a as never)))).toBe(true);
  });

  it("every built act is offered by some class line", () => {
    const offered = new Set(
      Object.values(DEFEND_CONTROL_WORDS.class_lines).flatMap((l) => familiesIn(l).flatMap((f) => f.acts)),
    );
    for (const a of BUILT_ACTS) expect(offered.has(a), a).toBe(true);
  });
});
