import { canon } from "../canon.js";
import { sha256, utf8 } from "../intrinsics.js";
import type { Json } from "../strictjson.js";

export type RemovalStack = readonly [name: string, region: string, phase: "gate" | "administrator", arn: string | null];

export function removalStackDigest(stacks: readonly RemovalStack[]): string {
  return Array.from(sha256(utf8(canon(["wardensec/removal-stacks", 1, stacks]))), (byte) =>
    byte.toString(16).padStart(2, "0"),
  ).join("");
}

const namePattern = /^wardensec-(?:[a-z0-9-]{1,120}|defend-cluster-[A-Za-z0-9][A-Za-z0-9-]{0,99})$/;
const regionPattern = /^[a-z]{2}(?:-[a-z]+)+-[0-9]$/;
const arnPattern =
  /^arn:[a-z0-9-]+:cloudformation:([a-z0-9-]+):[0-9]{12}:stack\/(wardensec-[A-Za-z0-9-]+)\/[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;

export function readRemovalStacks(value: Json | undefined): readonly RemovalStack[] | null {
  if (!Array.isArray(value) || value.length === 0 || value.length > 84) return null;
  const stacks: RemovalStack[] = [];
  let previous = "";
  for (const row of value) {
    if (!Array.isArray(row) || row.length !== 4) return null;
    const [name, region, phase, arn] = row;
    if (
      typeof name !== "string" ||
      !namePattern.test(name) ||
      name <= previous ||
      typeof region !== "string" ||
      !regionPattern.test(region) ||
      (phase !== "gate" && phase !== "administrator")
    )
      return null;
    if (arn !== null) {
      const match = typeof arn === "string" && arnPattern.exec(arn);
      if (!match || match[1] !== region || match[2] !== name || typeof arn !== "string") return null;
    }
    stacks.push(Object.freeze([name, region, phase, arn]));
    previous = name;
  }
  return Object.freeze(stacks);
}
