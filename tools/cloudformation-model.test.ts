import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { changeFieldEvidence } from "../src/setup/change-row-evidence.js";
import {
  CLOUDFORMATION_CHANGE_MEMBERS,
  CLOUDFORMATION_CHANGE_SDK_VERSION,
} from "../src/setup/cloudformation-change-members.gen.js";
import { generatedMembers, lockedCloudFormationModel } from "./cloudformation-model.js";

it("records the exact version and integrity of the CloudFormation SDK locked for setup", () => {
  const { name, version, integrity } = lockedCloudFormationModel();
  expect(CLOUDFORMATION_CHANGE_SDK_VERSION).toBe(version);
  expect(readFileSync(generatedMembers, "utf8").split("\n")).toContain(
    `// Setup lock: ${name}@${version} ${integrity}`,
  );
});

it("writes only generated public change-row member names", () => {
  const members = [...CLOUDFORMATION_CHANGE_MEMBERS];
  expect(changeFieldEvidence(members)).toEqual({ names: members, count: 0, digests: [] });

  const unknown = ["moduleInfo", " ModuleInfo", "ModuleInfo ", "ProviderPrivate"];
  const notices = changeFieldEvidence(unknown);
  expect(notices.names).toEqual([]);
  expect(notices.count).toBe(unknown.length);
  expect(notices.digests).toHaveLength(unknown.length);
  expect(notices.digests.every((digest) => /^[0-9a-f]{16}$/.test(digest))).toBe(true);
});
