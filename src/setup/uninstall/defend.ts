import { type AwsCaller, callAllListed } from "../../install/aws-call.js";
import { STACK_NAMES } from "../../install/contract.js";
import type { RemovalScope } from "../../install/removal-target.js";
import { readRemovalStack, removalResources } from "../../install/stack-removal.js";
import { GroupInventory, referencedRules } from "../network/security-groups.js";
import { PASSED, type SharedCheck, unreadCheck } from "./private-dns.js";

/** Check the exact stack being removed, including a prepared stack that never enabled cluster access. */
export async function defendReferences(admin: AwsCaller, scope: RemovalScope, id: string): Promise<SharedCheck> {
  try {
    const live = await readRemovalStack(admin, scope, STACK_NAMES.defend, id);
    if (!live) throw new Error();
    if (["DELETE_COMPLETE", "DELETE_IN_PROGRESS"].includes(live.StackStatus)) return PASSED;
    const param = (key: string) =>
      live.Parameters?.filter((p) => p.ParameterKey === key)
        .map((p) => p.ParameterValue)
        .join(",");
    if (param("Hosting") === "ecs" && !param("HubVpcId")) return PASSED;
    const vpc = param("HubVpcId");
    if (param("Hosting") !== "eks" || !vpc || !/^vpc-(?:[0-9a-f]{8}|[0-9a-f]{17})$/.test(vpc)) throw new Error();
    const { StackResourceSummaries: rows } = await removalResources(admin, scope, id);
    const verifier = rows?.filter((row) => row.LogicalResourceId === "VerifierSecurityGroup");
    if (!verifier || verifier.length > 1) throw new Error();
    const row = verifier[0];
    if ((!row || row.ResourceStatus === "DELETE_COMPLETE") && /FAILED|ROLLBACK/.test(live.StackStatus)) return PASSED;
    const source = row?.PhysicalResourceId;
    if (!source || !/^sg-(?:[0-9a-f]{8}|[0-9a-f]{17})$/.test(source) || row?.ResourceType !== "AWS::EC2::SecurityGroup")
      throw new Error();
    // Match references even if the peer is already down, the rule has drifted or the cluster stack is gone.
    const { SecurityGroups } = await callAllListed(
      admin,
      "ec2",
      "DescribeSecurityGroups",
      {
        Filters: [
          { Name: "vpc-id", Values: [vpc] },
          { Name: "ip-permission.group-id", Values: [source] },
        ],
      },
      GroupInventory,
      "SecurityGroups",
      { region: scope.region },
    );
    const lines = SecurityGroups.flatMap((g) => {
      const refs = referencedRules(g, source);
      if (g.VpcId !== vpc || g.OwnerId !== scope.account || !refs.length) throw new Error();
      return refs.map((r) =>
        r.exact
          ? `In ${scope.region}, remove the inbound TCP 443 rule on ${g.GroupId} from verifier group ${source}.`
          : `In ${scope.region}, review the changed inbound rule on ${g.GroupId} that refers to verifier group ${source}.`,
      );
    });
    if (!lines.length) return PASSED;
    return {
      ok: false,
      code: "DefendGroupReferenced",
      lines: [
        "Your security group still refers to the Defend network. Finish any Defend undo before removing the rule.",
        ...lines,
        "Warden cannot edit your rules. After removing the references, run `warden uninstall` again.",
      ],
    };
  } catch (e) {
    return unreadCheck("DefendNetworkUnread", "the Defend verifier group and its cluster security group references", e);
  }
}
