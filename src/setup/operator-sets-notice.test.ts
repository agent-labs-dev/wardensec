import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { operatorSetsNotice } from "./operator-sets-notice.js";

const SET = "warden setup answers";

describe("operatorPermissionSets at setup answers", () => {
  it.each([
    ["an IAM role session", {}, "arn:aws:sts::111122223333:assumed-role/Admin/me", true],
    ["a role on a path", {}, "arn:aws:sts::111122223333:assumed-role/ops-admin/me@example.com", true],
    [
      "an Identity Center session",
      {},
      "arn:aws:sts::111122223333:assumed-role/AWSReservedSSO_Admin_0123456789abcdef/me",
      false,
    ],
    ["an IAM user", {}, "arn:aws:iam::111122223333:user/me", false],
    ["named sets", { operatorPermissionSets: "Admin" }, "arn:aws:sts::111122223333:assumed-role/Admin/me", false],
    ["the explicit *", { operatorPermissionSets: "*" }, "arn:aws:sts::111122223333:assumed-role/Admin/me", false],
    ["existing roles", { operatorRoles: "existing" }, "arn:aws:sts::111122223333:assumed-role/Admin/me", false],
    ["a session setup go refuses first", {}, "arn:aws:iam::111122223333:root", false],
  ])("for %s", (_, answers, arn, said) => {
    const lines = operatorSetsNotice(answers, arn, SET);
    expect(lines.length > 0).toBe(said);
    if (said) {
      expect(lines.join(" ")).toContain(SET);
      expect(lines.join(" ")).toContain("one to four Identity Center permission-set names");
      expect(lines.join(" ")).toContain(`${SET} --expert --operator-permission-sets <names>`);
      expect(lines.join(" ")).toContain(`${SET} --expert --operator-roles existing`);
      expect(lines.join(" ")).toContain("wardensec-analyst, wardensec-iac-deploy and wardensec-operator at path /");
    }
  });

  it("says what decides it when the caller is unknown", () => {
    expect(operatorSetsNotice({}, undefined, SET).join(" ")).toMatch(/Identity Center permission set of the session/);
  });

  it("is said after every write of the answers in setup", () => {
    const source = readFileSync("src/setup/dispatch.ts", "utf8").split("\n");
    const writes = source.flatMap((line, n) => (/\bwriteAnswers\(/.test(line) ? [n] : []));
    expect(writes.length).toBeGreaterThan(0);
    const silent = writes.filter((n) => !source.slice(n, n + 14).some((line) => line.includes("noticeOperatorSets(")));
    expect(silent.map((n) => `dispatch.ts:${n + 1}`)).toEqual([]);
  });
});
