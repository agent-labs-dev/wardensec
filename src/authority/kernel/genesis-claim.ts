export const GENESIS_CLAIM_KEY = "uninstall/genesis-claim.json";

// Both write-once choices are nine bytes. This bucket uses SSE-S3 and a single PutObject,
// so S3 lists the quoted MD5 of the body. Readers need no permission to fetch this key.
export function isGenesisClaim(v: { size: number; etag: string; version_id: string }, positionZero: boolean): boolean {
  if (v.size !== 9 || !v.version_id || v.version_id === "null") return false;
  if (v.etag === '"bb3d9523b34ec2247a4dbeecf5f72d04"') return true; // "genesis"
  return !positionZero && v.etag === '"0f842fe0dcc61aca2b3e4906d9600104"'; // "stopped"
}
