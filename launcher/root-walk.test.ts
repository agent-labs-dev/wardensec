import { mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { expect, it } from "vitest";
import { rootText, WITNESSES } from "../src/release/__fixtures__/roots.js";
import { signer } from "../src/release/__fixtures__/sshsig/sign.js";
import { ROOT_APPLICATION, ROOT_NAMESPACE } from "../src/release/root.js";
import { ED25519 } from "../src/release/sshsig.js";
import {
  launcherText,
  ROOT1,
  ROOT1_REL,
  ROOT1_ROOT,
  ROOT2,
  ROOT2_REL,
  ROOT2_ROOT,
  run,
  SHELLS,
  tree,
  world,
} from "./fixture.js";

const before = readFileSync(new URL("./root-walk.before.sh", import.meta.url), "utf8");
const base = { serial: 2, root: ROOT2_ROOT, release: ROOT2_REL, witnesses: [] };
const root3 = rootText({ ...base, serial: 3 });
const root1Spec = { ...base, serial: 1, root: ROOT1_ROOT, release: ROOT1_REL };
const unrelated = "wdr-1234567890abcdef";
const custody = (root: typeof ROOT1_ROOT, release: typeof ROOT1_REL, splitRelease: boolean) =>
  Object.fromEntries([
    ...root.map(({ kid }, i) => [kid, i === 2 ? "second" : "first"]),
    ...release.map(({ kid }, i) => [kid, splitRelease && i === 1 ? "second" : "first"]),
  ]);

const CASES = [
  { label: "empty walk", end: 1 },
  { label: "two rotations", end: 3 },
  { label: "resume from stored root 2", start: 2, end: 3 },
  { label: "root fetch", missingSite: 2, code: "ROOT_FETCH" },
  { label: "later root fetch", end: 3, missingSite: 3, code: "ROOT_FETCH" },
  { label: "root grammar", root2: rootText({ ...base, serial: 3 }), code: "ROOT_GRAMMAR" },
  {
    label: "future release key",
    root2: rootText({
      ...base,
      distinctCustody: true,
      custody: custody(ROOT2_ROOT, ROOT2_REL, true),
      extraKeys: ["key wdr-1234567890abcdef release ssh-mldsa87 YQ=="],
    }),
    code: "LAUNCHER_TOO_OLD",
  },
  {
    label: "future root keyword",
    root2: Buffer.from(rootText(base).toString("latin1").replace("end\n", "trust-epoch 1\nend\n"), "latin1"),
    code: "LAUNCHER_TOO_OLD",
  },
  { label: "test root", root2: rootText({ ...base, test: true }), code: "ROOT_TEST" },
  { label: "witness required", root2: rootText({ ...base, witnesses: WITNESSES }), code: "WITNESS_REQUIRED" },
  {
    label: "unattested",
    root2: rootText({ ...base, require: "attested-security-key", attest: [] }),
    code: "ROOT_KEY_UNATTESTED",
  },
  {
    label: "below key class",
    root2: rootText({
      ...base,
      test: false,
      require: "security-key",
      root: [signer("software root", ED25519, ROOT_APPLICATION), ...ROOT2_ROOT.slice(1)],
    }),
    code: "ROOT_KEY_CLASS_BELOW_REQUIRED",
  },
  {
    label: "unreachable custody threshold",
    root2: rootText({ ...base, distinctCustody: true, custody: custody(ROOT2_ROOT, ROOT2_REL, false) }),
    code: "ROOT_THRESHOLD",
  },
  {
    label: "dropped distrust",
    root1: rootText({ ...root1Spec, distrust: [unrelated] }),
    code: "ROOT_DISTRUST_DROPPED",
  },
  {
    label: "dropped retirement",
    root1: rootText({ ...root1Spec, retire: [[unrelated, 5]] }),
    code: "ROOT_DISTRUST_DROPPED",
  },
  {
    label: "retains prior distrust and retirement",
    root1: rootText({ ...root1Spec, distrust: [unrelated], retire: [[unrelated, 5]] }),
    root2: rootText({ ...base, distrust: [unrelated], retire: [[unrelated, 5]] }),
  },
  { label: "no previous quorum", previous: [], code: "ROOT_UNSIGNED_BY_PREVIOUS" },
  { label: "no own quorum", own: [], code: "ROOT_UNSIGNED_BY_ITSELF" },
  { label: "later no previous quorum", end: 3, last: [], code: "ROOT_UNSIGNED_BY_PREVIOUS" },
  {
    label: "previous counted keys share custody",
    root1: rootText({ ...root1Spec, distinctCustody: true, custody: custody(ROOT1_ROOT, ROOT1_REL, true) }),
    previous: ROOT1_ROOT.slice(0, 2),
    code: "ROOT_CUSTODY_DUPLICATE",
  },
  {
    label: "own counted keys share custody",
    root2: rootText({ ...base, distinctCustody: true, custody: custody(ROOT2_ROOT, ROOT2_REL, true) }),
    own: ROOT2_ROOT.slice(0, 2),
    code: "ROOT_CUSTODY_DUPLICATE",
  },
] satisfies Case[];

type Case = {
  label: string;
  start?: number;
  end?: number;
  code?: string;
  root1?: Buffer;
  root2?: Buffer;
  missingSite?: number;
  missingCache?: number;
  previous?: typeof ROOT1_ROOT;
  own?: typeof ROOT2_ROOT;
  last?: typeof ROOT2_ROOT;
};

function snapshot(shell: (typeof SHELLS)[number], test: Case, pack: boolean, legacy: boolean) {
  const { start = 1, end = 2, root1 = ROOT1, root2 = ROOT2, previous = ROOT1_ROOT, own = ROOT2_ROOT } = test;
  const w = world();
  try {
    if (test.missingSite !== 2) w.put("root/2.txt", root2);
    if (test.missingSite !== 3) w.put("root/3.txt", root3);
    w.sign("root/2.txt", root2, [...previous, ...own], ROOT_NAMESPACE);
    w.sign("root/3.txt", root3, test.last ?? ROOT2_ROOT, ROOT_NAMESPACE);
    if (test.missingCache !== 1) writeFileSync(join(w.tmp, "root-1.txt"), root1);
    if ((pack || start === 2) && test.missingCache !== 2) writeFileSync(join(w.tmp, "root-2.txt"), root2);
    if (pack && end === 3) writeFileSync(join(w.tmp, "root-3.txt"), root3);
    if (!legacy && pack) mkdirSync(join(w.tmp, "rk", "root"), { recursive: true });
    // Start at the walk boundary. Both walkers use the current launcher helpers, shell options, real signatures,
    // and identical inputs. The shipped entry points are separately covered by trust-fetch.test.ts.
    const script = launcherText().replace(/\nmain "\$@"\n$/, "\n");
    expect(script).not.toBe(launcherText());
    const call = legacy
      ? pack
        ? "wd_keep_roots"
        : `wd_chain ${end}`
      : pack
        ? `wd_chain 1 ${end} "$wd_w/rk/root"`
        : `wd_chain ${start} ${end}`;
    writeFileSync(
      w.launcher,
      [script, legacy ? before : "", `wd_rs=${start} wd_x_root=${end}`, "wd_src= wd_keep= wd_w=$TMPDIR", call, ""].join(
        "\n",
      ),
    );
    const result = run(w, shell, []);
    const files = Array.from(tree(w.tmp).entries())
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([path, meta]) => [path, meta, meta.startsWith("d ") ? null : readFileSync(join(w.tmp, path))]);
    return { ...result, files, requests: w.requests().map((line) => line.replaceAll(w.tmp, "<work>")) };
  } finally {
    rmSync(w.dir, { recursive: true, force: true });
  }
}

function expectedRootExit(code: Case["code"]): number {
  if (code === undefined) return 0;
  if (code === "ROOT_FETCH") return 75;
  if (code === "LAUNCHER_TOO_OLD") return 65;
  return 1;
}

for (const shell of SHELLS) {
  it(`fetches the same root chain and refuses on the same step under ${shell.name}`, {
    timeout: 120_000,
  }, () => {
    for (const test of CASES) {
      const actual = snapshot(shell, test, false, false);
      expect(actual, test.label).toEqual(snapshot(shell, test, false, true));
      expect(actual.status, test.label).toBe(expectedRootExit(test.code));
      if (test.code === undefined) expect(actual.stderr, test.label).toBe("");
      else expect(actual.stderr, test.label).toMatch(new RegExp(`^${test.code}: `));
      if (test.code === "LAUNCHER_TOO_OLD") expect(actual.stderr).toContain("https://wardensec.ai/install");
    }
  });

  it(`packs exactly the same roots and signatures under ${shell.name}`, { timeout: 120_000 }, () => {
    const cases: Case[] = [
      { label: "empty pack", end: 1 },
      { label: "two rotations", end: 3 },
      { label: "missing previous root", missingCache: 1, code: "TRUST_DAMAGED" },
      { label: "missing next root", missingCache: 2, code: "TRUST_DAMAGED" },
      ...CASES.filter(({ code }) => code === "ROOT_CUSTODY_DUPLICATE" || code?.startsWith("ROOT_UNSIGNED_")),
    ];
    for (const test of cases) {
      const actual = snapshot(shell, test, true, false);
      expect(actual, test.label).toEqual(snapshot(shell, test, true, true));
      expect(actual.status, test.label).toBe(expectedRootExit(test.code));
      if (test.code === undefined) expect(actual.stderr, test.label).toBe("");
      else expect(actual.stderr, test.label).toMatch(new RegExp(`^${test.code}: `));
    }
  });
}
