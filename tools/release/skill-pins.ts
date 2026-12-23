import { INSTALL_SKILL_FILE } from "../../src/release/files.js";

export function skillPinError(skill: Uint8Array, release: string, root: string): string | null {
  const text = Buffer.from(skill).toString("utf8");
  const roots = [...text.matchAll(/--root-sha256=([^\s`]+)/g)].map((m) => m[1]);
  const targets = [...text.matchAll(/--to(?:=| )([^\s`]+)/g)].map((m) => m[1]);
  if (!roots.length || roots.some((pin) => pin !== root))
    return `${INSTALL_SKILL_FILE}: root pin does not match root 1`;
  if (!targets.length || targets.some((pin) => pin !== release))
    return `${INSTALL_SKILL_FILE}: version pin does not match ${release}`;
  return null;
}
