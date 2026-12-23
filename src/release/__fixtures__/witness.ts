import { createHash } from "node:crypto";
import { INDEX_NAMESPACE } from "../index.js";
import { sha256Hex } from "../root.js";
import { ED25519 } from "../sshsig.js";
import { RELEASE_NAMESPACE } from "../verify.js";
import { CHAIN_ROOT1, CHAIN_ROOT2, distinctPair, G1, G2, rootSigs } from "./chain.js";
import { sampleRelease } from "./release.js";
import { testKey } from "./sshsig/keys.js";
import { signer } from "./sshsig/sign.js";

const log = testKey("witness journal operator");
export const witnessNamespace = "wardensec-witness-v1";
const witnesses = [signer("release auditor", ED25519), signer("customer custodian", ED25519)].map((key) => ({
  ...key,
  kid: key.kid.replace("wdr-", "wdw-"),
}));
const der = Buffer.concat([Buffer.from("302a300506032b6570032100", "hex"), log.raw]);
const logId = sha256Hex(der);
export const witnessRoot = Buffer.from(
  CHAIN_ROOT2.toString("ascii")
    .replace("threshold witness 0", "threshold witness 2")
    .replace(/^custody /m, `${witnesses.map((key) => `key ${key.kid} witness ${key.line}\n`).join("")}custody `)
    .replace("end\n", `log ${logId} ${der.toString("base64")}\nend\n`),
);
export const anchorRow = "anchor 0738a5244a651946b3d66ab0fd179c09f6f96037700bf641124dfbf750eacb1a";
export const observed = "2027-04-04T00:01:00Z";
export const aged = Date.parse(observed) + 72 * 3_600_000;
export const release = sampleRelease();

export function checkpoint(rows: readonly string[]) {
  let head = Buffer.alloc(32).toString("hex");
  for (const row of rows) head = createHash("sha256").update(head, "hex").update(`${row}\n`).digest("hex");
  return { size: rows.length, head };
}

function releaseLine(date: string) {
  return `release ${release.manifest.release} ${release.manifest.seq} ${sha256Hex(release.text)} ${date} stable`;
}

export function companionRoot(der: Buffer) {
  const kid = `wdw-${sha256Hex(der).slice(0, 16)}`;
  const root = Buffer.from(
    witnessRoot.toString("ascii").replace(/^custody /m, `spki ${kid} witness ${der.toString("base64")}\ncustody `),
  );
  return { kid, root };
}

export function witnessFixture({
  root = witnessRoot,
  signedDate = release.manifest.created,
  witnessedDate = signedDate,
}: {
  root?: Buffer;
  signedDate?: string;
  witnessedDate?: string;
} = {}) {
  const line = releaseLine(signedDate);
  const index = Buffer.from(
    `wardensec-index 1\nserial 1\nprev genesis\nroot 2\nissued 2027-04-04T00:00:00Z\nexpires 2027-06-01T00:00:00Z\n` +
      `${line}\nminimum 1\ninstaller ${"e".repeat(64)}\nend\n`,
  );
  const rows = [
    anchorRow,
    `release ${observed} ${release.manifest.release} ${release.manifest.seq} ${sha256Hex(Buffer.from(`${releaseLine(witnessedDate)}\n`))}`,
    `index ${observed} 1 ${sha256Hex(index)}`,
  ];
  const rootSha256 = sha256Hex(root);
  const pin = { rootSha256, checkpoint: checkpoint(rows.slice(0, 1)) };
  const files = new Map<string, Uint8Array>([
    ["release.txt", release.text],
    ["index.txt", index],
    ["root/2.txt", root],
  ]);
  for (const { kid, bytes } of rootSigs(root, [...distinctPair(G1), ...distinctPair(G2)]))
    files.set(`root/2.txt.${kid}.sig`, bytes);
  for (const key of G2.release.slice(0, 2)) {
    files.set(`index.txt.${key.kid}.sig`, Buffer.from(key.sign(index, INDEX_NAMESPACE)));
    files.set(`release.txt.${key.kid}.sig`, Buffer.from(key.sign(release.text, RELEASE_NAMESPACE)));
  }
  const proof = (journal: readonly string[]) => {
    const { size, head } = checkpoint(journal);
    const message = Buffer.from(
      `wardensec-witness-checkpoint 1\nlog ${logId}\nroot ${rootSha256}\nsize ${size}\nhead ${head}\nend\n`,
    );
    return new Map([
      ["witness/journal.txt", Buffer.from(`wardensec-witness-journal 1\n${journal.join("\n")}\nend\n`)],
      ["witness/log.sig", log.signRaw(message)],
      ...witnesses.map((key) => [`witness/${key.kid}.sig`, Buffer.from(key.sign(message, witnessNamespace))] as const),
    ]);
  };
  return { pin, rows, files, proof, builtInRoot: CHAIN_ROOT1, witnesses, index, manifest: release.json };
}
