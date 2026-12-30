import { expect, it } from "vitest";
import { defendLeftovers } from "../../footprint/uninstall-words.js";
import { ISOLATION_GROUP_NAME, ISOLATION_KEY } from "./ec2.js";

it("leaves a group the uninstall names and finds by the name, VPC and tag value these hands write", () => {
  const [what = "", find = ""] = defendLeftovers();
  expect(what).toContain(`a security group named ${ISOLATION_GROUP_NAME} can still be`);
  expect(find).toMatch(
    new RegExp(
      `--filters Name=vpc-id,Values=<vpc-id> Name=group-name,Values=${ISOLATION_GROUP_NAME} Name=tag:${ISOLATION_KEY},Values=<vpc-id>$`,
    ),
  );
});
