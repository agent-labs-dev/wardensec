import { readFileSync, writeFileSync } from "node:fs";
import { resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { parseRoot, ROOT_APPLICATION } from "../root.js";
import { ED25519 } from "../sshsig.js";
import { curator, feedKey, type RootSpec, rootText } from "./roots.js";
import { signer } from "./sshsig/sign.js";

// The root grammar parity vectors (wiring audit 2, E3): one set of root files, each with the verdict the product's
// parser (src/release/root.ts) implies, that the launcher's wd_root_check and the website installer's in_root_check
// must both give. They centre on the lines production root 1 carries beyond the release keys: curator keys, feed SPKI
// keys, their custody lines, and the feed-key distrust and retire forms. The shells check shape only; what they cannot
// compute (a kid's hash, a DER key's validity) the image's parser checks, so no vector turns on it.
//
// root-grammar-vectors.json is this file's output (src/release/root-parity.test.ts holds it so); the website copies
// it byte for byte. Regenerate with: tsx src/release/__fixtures__/root-vectors.ts --write

export type Verdict = "ok" | "test" | "below" | "witness" | "bad";
export type RootVector = { name: string; root: string; verdict: Verdict };

export const VECTORS_PATH = fileURLToPath(new URL("./root-grammar-vectors.json", import.meta.url));

/** The verdict parseRoot implies, in the shells' words (the installer's mapping, tests/install-script.test.ts). */
export function rootVerdict(text: string): Verdict {
  const p = parseRoot(Buffer.from(text, "latin1"));
  if (!p.ok) {
    return p.code === "ROOT_KEY_CLASS_BELOW_REQUIRED" || p.code === "ROOT_KEY_UNATTESTED" ? "below" : "bad";
  }
  return p.root.test ? "test" : p.root.thresholds.witness > 0 ? "witness" : "ok";
}

const R = [0, 1].map((i) => signer(`parity root ${i}`, ED25519, ROOT_APPLICATION));
const L = [0, 1, 2].map((i) => signer(`parity release ${i}`, ED25519));
const C = [0, 1, 2, 3, 4].map((i) => curator(`parity ${i}`, i % 2 === 0 ? ED25519 : undefined));
const F = [
  feedKey("parity builder", "p256"),
  feedKey("parity co-signer"),
  feedKey("parity third"),
  feedKey("parity fourth", "p256"),
  feedKey("parity fifth"),
];
const LABELS = ["vault-a", "kms-1", "vault-b", "kms-2", "file-c"];
const custody: Record<string, string> = {};
for (const [i, k] of [...R, ...L].entries()) custody[k.kid] = LABELS[i % 3] as string;
for (const [i, k] of C.entries()) custody[k.ckid] = `curator-${i}`;
for (const [i, k] of F.entries()) custody[k.kid] = LABELS[i] as string;

const root = (o: Partial<RootSpec> = {}): string =>
  rootText({
    serial: 1,
    root: R,
    release: L,
    witnesses: [],
    thresholds: [2, 2, 0],
    test: false,
    distinctCustody: true,
    custody,
    log: [],
    ...o,
  }).toString("latin1");
const prod = (o: Partial<RootSpec> = {}) => root({ curators: C.slice(0, 2), feed: F.slice(0, 2), ...o });
/** `text` with the one line starting `from` moved to just before the one line starting `before`. */
function move(text: string, from: string, before: string): string {
  const lines = text.split("\n");
  const at = lines.findIndex((l) => l.startsWith(from));
  const [line] = lines.splice(at, 1);
  lines.splice(
    lines.findIndex((l) => l.startsWith(before)),
    0,
    line as string,
  );
  return lines.join("\n");
}
const without = (text: string, start: string) =>
  text
    .split("\n")
    .filter((l) => !l.startsWith(start))
    .join("\n");
const unlisted = (p: string) => `${p}${"1".repeat(16)}`;
const T = "2027-01-01T00:00:00Z";

export function rootGrammarVectors(): RootVector[] {
  const cases: [string, string][] = [
    ["root and release keys only", root()],
    ["the production shape: curators and feed keys, each under its own custody", prod()],
    ["two curators and no feed key", root({ curators: C.slice(0, 2) })],
    ["four curators", root({ curators: C.slice(0, 4) })],
    ["five curators", root({ curators: C })],
    ["two feed keys and no curator", root({ feed: F.slice(0, 2) })],
    ["four feed keys", root({ feed: F.slice(0, 4) })],
    ["five feed keys", root({ feed: F })],
    ["one feed key", root({ feed: F.slice(0, 1) })],
    ["a curator without a custody line", without(prod(), `custody ${C[0]?.ckid}`)],
    ["a feed key without a custody line", without(prod(), `custody ${F[1]?.kid}`)],
    [
      "two feed keys of one custody",
      prod({ custody: { ...custody, [F[1]?.kid as string]: custody[F[0]?.kid as string] as string } }),
    ],
    ["a curator key before a release key", move(prod(), `key ${C[0]?.ckid}`, `key ${L[0]?.kid}`)],
    ["a feed key before a curator key", move(prod(), `spki ${F[0]?.kid}`, `key ${C[0]?.ckid}`)],
    ["a feed key after the custody lines", move(prod(), `spki ${F[1]?.kid}`, "end")],
    ["a feed key's custody before a curator's", move(prod(), `custody ${F[0]?.kid}`, `custody ${C[0]?.ckid}`)],
    ["a curator's custody before a release key's", move(prod(), `custody ${C[0]?.ckid}`, `custody ${L[0]?.kid}`)],
    [
      "custody for a feed kid the root does not list",
      prod().replace("end\n", `custody ${unlisted("wdf-")} kms-9\nend\n`),
    ],
    ["a curator listed with a wdr- kid", prod({ extraKeys: [`key ${unlisted("wdr-")} curator ${C[2]?.line}`] })],
    [
      "a curator listed with a wdf- kid",
      prod().replace(`key ${C[0]?.ckid} curator`, `key ${unlisted("wdf-")} curator`),
    ],
    ["a curator with an unknown key type", prod().replace(`curator ${C[0]?.type}`, "curator ssh-rsa")],
    ["a feed line with another role word", prod().replace(`spki ${F[0]?.kid} feed`, `spki ${F[0]?.kid} curator`)],
    ["a feed line with a missing field", prod().replace(`spki ${F[0]?.kid} feed `, `spki ${F[0]?.kid} `)],
    ["a feed line with a wdr- kid", prod().replace(new RegExp(`${F[0]?.kid}`, "g"), unlisted("wdr-"))],
    [
      "the same key as a release key and a curator",
      prod({ extraKeys: [`key wdc-${L[0]?.kid.slice(4)} curator ${L[0]?.line}`] }),
    ],
    ["distrust of a feed key and a curator key", prod({ distrust: [unlisted("wdf-"), unlisted("wdc-")] })],
    ["distrust of a witness key", prod({ distrust: [unlisted("wdw-")] })],
    ["distrust with a malformed time", prod().replace("end\n", `distrust ${unlisted("wdf-")} 2027-01-01\nend\n`)],
    ["distrust of one kid twice", prod({ distrust: [unlisted("wdc-"), unlisted("wdc-")] })],
    ["distrust of an unknown kid form", prod().replace("end\n", `distrust wdx-${"1".repeat(16)} ${T}\nend\n`)],
    ["retire of a feed key by feed seq", prod({ retireFeed: [[unlisted("wdf-"), 7]] })],
    ["retire of a feed key at feed seq 0", prod({ retireFeed: [[unlisted("wdf-"), 0]] })],
    ["retire of a feed key by counter", prod({ retire: [[unlisted("wdf-"), 7]] })],
    ["retire of a listed feed key", prod({ retireFeed: [[F[0]?.kid as string, 7]] })],
    ["retire of a curator key", prod({ retire: [[unlisted("wdc-"), 7]] })],
    [
      "retire of a feed key and a release key",
      prod({ retireFeed: [[unlisted("wdf-"), 3]], retire: [[unlisted("wdr-"), 5]] }),
    ],
    ["a test root with curator and feed lines", prod({ test: true })],
    ["release threshold 1 over three keys", prod({ thresholds: [2, 1, 0] })],
  ];
  const out = cases.map(([name, text]) => ({ name, root: text, verdict: rootVerdict(text) }));
  const names = new Set(out.map((v) => v.name));
  if (names.size !== out.length) throw new Error("two vectors share a name");
  return out;
}

export function vectorsJson(): string {
  return `${JSON.stringify(rootGrammarVectors(), null, 2)}\n`;
}

if (process.argv[1] !== undefined && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv[2] === "--write") writeFileSync(VECTORS_PATH, vectorsJson());
  else process.exitCode = readFileSync(VECTORS_PATH, "utf8") === vectorsJson() ? 0 : 1;
}
