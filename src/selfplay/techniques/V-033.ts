// V-033: CI/CD identity and project surface (catalog aws SP-01).
import { ACCOUNT, doc, REGION } from "../estate.js";
import type { Technique } from "../play.js";

const buildRole = (name: string, id: string, policy: Record<string, unknown>[]) => ({
  RoleName: name,
  RoleId: id,
  Arn: `arn:aws:iam::${ACCOUNT}:role/${name}`,
  Path: "/",
  CreateDate: "2024-06-01T00:00:00.000Z",
  AssumeRolePolicyDocument: doc([
    { Effect: "Allow", Principal: { Service: "codebuild.amazonaws.com" }, Action: "sts:AssumeRole" },
  ]),
  AttachedManagedPolicies: [],
  RolePolicyList: [{ PolicyName: "build", PolicyDocument: doc(policy) }],
  InstanceProfileList: [],
});

const project = (name: string, role: string, over: Record<string, unknown> = {}) => ({
  name,
  arn: `arn:aws:codebuild:${REGION}:${ACCOUNT}:project/${name}`,
  serviceRole: `arn:aws:iam::${ACCOUNT}:role/${role}`,
  source: { type: "GITHUB", location: "https://github.com/example/repo.git", auth: { type: "OAUTH" } },
  environment: { type: "LINUX_CONTAINER", image: "aws/codebuild/standard:7.0", privilegedMode: false },
  projectVisibility: "PRIVATE",
  ...over,
});

export const technique: Technique = {
  rule: "V-033",
  attck: [],
  variants: [
    {
      id: "V-033.fork-pr-builds-as-admin",
      what: "A project's webhook builds every pull request, including forks, and the project runs as an administrator role",
      attck: [],
      act(e) {
        e.roles.push(buildRole("ci-deploy", "AROASELFPLAYCIDEPLO1", [{ Effect: "Allow", Action: "*", Resource: "*" }]));
        e.codebuild_projects.push(
          project("web-deploy", "ci-deploy", {
            webhook: {
              buildType: "BUILD",
              filterGroups: [[{ type: "EVENT", pattern: "PULL_REQUEST_CREATED, PULL_REQUEST_UPDATED" }]],
            },
          }),
        );
      },
      expect: [
        { rule: "V-033", title: "Build project starts from pull requests anyone can open", min: "high" },
        { rule: "V-033", title: "Build project runs as an administrator role", min: "high" },
      ],
    },
    {
      id: "V-033.public-project-with-token",
      what: "A project is made publicly readable while its environment holds an access token as plain text",
      attck: [],
      act(e) {
        e.roles.push(
          buildRole("ci-docs", "AROASELFPLAYCIDOCS01", [{ Effect: "Allow", Action: "s3:GetObject", Resource: "*" }]),
        );
        e.codebuild_projects.push(
          project("docs-site", "ci-docs", {
            projectVisibility: "PUBLIC_READ",
            environment: {
              type: "LINUX_CONTAINER",
              image: "aws/codebuild/standard:7.0",
              environmentVariables: [{ name: "REGISTRY_TOKEN", type: "PLAINTEXT", value: "not-a-real-token" }],
            },
          }),
        );
      },
      expect: [
        { rule: "V-033", title: "Build project is readable by anyone", min: "high" },
        { rule: "V-033", title: "Build project holds secret-named variables in plaintext", min: "medium" },
      ],
    },
    {
      id: "V-033.personal-access-token-stored",
      what: "A personal access token is stored as the account's source credential for fetching code",
      attck: [],
      act(e) {
        e.codebuild_credentials.push({
          arn: `arn:aws:codebuild:${REGION}:${ACCOUNT}:token/github`,
          serverType: "GITHUB",
          authType: "PERSONAL_ACCESS_TOKEN",
        });
      },
      expect: [{ rule: "V-033", title: "Source-provider credential is a long-lived token", min: "medium" }],
    },
  ],
};
