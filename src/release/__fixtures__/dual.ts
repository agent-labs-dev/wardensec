import { CHAIN_ROOT1, CHAIN_ROOT2 } from "./chain.js";
import keys from "./dual-signatures.json" with { type: "json" };

// Only the public keys and detached signatures from the ephemeral test signers.
function dual(bytes: Buffer): Buffer {
  const spki = keys.map((k) => `spki ${k.kid} ${k.role} ${k.der}\n`).join("");
  const custody = keys.map((k, i) => `custody ${k.kid} vault-${i}\n`).join("");
  return Buffer.from(
    bytes
      .toString()
      .replace(/^custody /m, `${spki}custody `)
      .replace("end\n", `${custody}end\n`),
  );
}
export const dualOne = dual(CHAIN_ROOT1);
export const dualTwo = dual(CHAIN_ROOT2);

export function signatures(launcher = false) {
  const files = new Map<string, Buffer>();
  for (const k of keys) {
    const put = (path: string, value?: string) => {
      if (value) files.set(`${path}.${k.kid}.sig`, Buffer.from(`wardensec-ml-dsa-87 1 ${k.kid} ${value}\n`));
    };
    put("root/2.txt", k.root);
    put("index.txt", launcher ? k.launcher_index : k.index);
    put("release.txt", launcher ? k.launcher_release : k.release);
  }
  return files;
}
