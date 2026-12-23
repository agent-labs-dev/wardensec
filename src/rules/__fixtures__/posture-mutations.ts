import { createHash } from "node:crypto";

export function outputCorpus() {
  const digest = createHash("sha256");
  return {
    row(observe: () => unknown) {
      digest.update(JSON.stringify(observe())).update("\n");
    },
    finish() {
      return digest.digest("base64url");
    },
  };
}
