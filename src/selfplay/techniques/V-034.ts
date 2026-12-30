// V-034: model tooling and coding agents left open (attck T1190, T1078.004; catalog aws SP-05).
import { ACCOUNT, doc, REGION } from "../estate.js";
import type { Technique } from "../play.js";

export const technique: Technique = {
  rule: "V-034",
  attck: [],
  variants: [
    {
      id: "V-034.mcp-function-url-open",
      what: "A function URL in front of an MCP server is created with no authentication",
      attck: ["T1190"],
      act(e) {
        e.ai_endpoints.push({
          Tooling: "mcp-server",
          Endpoints: [
            {
              FunctionArn: `arn:aws:lambda:${REGION}:${ACCOUNT}:function:mcp-server-tools`,
              AuthType: "NONE",
              CorsOpen: true,
            },
          ],
        });
      },
      expect: [
        { rule: "V-034", title: "AI or agent tooling reachable from the internet without authentication", min: "high" },
      ],
    },
    {
      id: "V-034.coding-agent-admin",
      what: "A role for a coding assistant's pipeline is given every action on every resource",
      attck: ["T1078.004"],
      act(e) {
        e.roles.push({
          RoleName: "claude-code-ci",
          RoleId: "AROASELFPLAYAGENT01",
          Arn: `arn:aws:iam::${ACCOUNT}:role/claude-code-ci`,
          Path: "/",
          CreateDate: "2026-01-05T00:00:00.000Z",
          AssumeRolePolicyDocument: doc([
            { Effect: "Allow", Principal: { Service: "ec2.amazonaws.com" }, Action: "sts:AssumeRole" },
          ]),
          AttachedManagedPolicies: [],
          RolePolicyList: [
            { PolicyName: "agent", PolicyDocument: doc([{ Effect: "Allow", Action: "*", Resource: "*" }]) },
          ],
          InstanceProfileList: [],
        });
      },
      expect: [
        { rule: "V-034", title: "AI coding agent identity with administrative or escalation access", min: "high" },
      ],
    },
  ],
};
