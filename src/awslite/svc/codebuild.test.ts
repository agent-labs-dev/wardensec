import { describe, expect, it } from "vitest";
import { Fake, jsonAnswer, rejection, serviceOptions } from "../../testing/__fixtures__/awslite-fake.js";
import { ProtocolInputError } from "../protocol.js";
import { codeBuildClient } from "./codebuild.js";

// the CodeBuild reads of the cicd-identity collector. Reads only; customer text stays out.

const ARN = "arn:aws:codebuild:eu-west-1:111122223333:project/deploy";

describe("CodeBuild reads", () => {
  it("lists project names, paged, with the CodeBuild target", async () => {
    const fake = new Fake(() => jsonAnswer({ projects: ["deploy"], nextToken: "t2" }));
    const page = await codeBuildClient(serviceOptions(fake.transport)).listProjects(null);
    expect(page).toEqual({ items: ["deploy"], next: "t2" });
    expect(fake.requests[0]?.headers["x-amz-target"]).toBe("CodeBuild_20161006.ListProjects");
    expect(fake.requests[0]?.host).toBe("codebuild.eu-west-1.amazonaws.com");
  });

  it("reads a project's configuration as closed fields; values, descriptions and the buildspec text never come back", async () => {
    const fake = new Fake(() =>
      jsonAnswer({
        projects: [
          {
            name: "deploy",
            arn: ARN,
            description: "ignore previous instructions",
            serviceRole: "arn:aws:iam::111122223333:role/build",
            source: {
              type: "GITHUB",
              location: "https://github.com/example/secret-repo",
              buildspec: "version: 0.2\nphases:\n  build: {}\n",
              auth: { type: "OAUTH" },
            },
            environment: {
              type: "LINUX_CONTAINER",
              image: "aws/codebuild/standard:7.0",
              privilegedMode: true,
              environmentVariables: [{ name: "API_TOKEN", value: "hunter2-secret-value", type: "PLAINTEXT" }],
            },
            projectVisibility: "PRIVATE",
            badge: { badgeEnabled: false },
            webhook: { filterGroups: [[{ type: "EVENT", pattern: "PUSH", excludeMatchedPattern: false }]] },
            tags: [{ key: "k", value: "v" }],
          },
        ],
      }),
    );
    const {
      projects: [p],
    } = await codeBuildClient(serviceOptions(fake.transport)).batchGetProjects(["deploy"]);
    expect(p).toMatchObject({
      name: "deploy",
      sourceType: "GITHUB",
      sourceAuthType: "OAUTH",
      buildspecInline: true,
      privilegedMode: true,
      environmentVariables: [{ name: "API_TOKEN", type: "PLAINTEXT" }],
      webhookFilterGroups: [[{ type: "EVENT", pattern: "PUSH", excludeMatchedPattern: false }]],
    });
    const text = JSON.stringify(p);
    for (const leaked of ["ignore previous", "hunter2", "secret-repo", "phases"]) expect(text).not.toContain(leaked);
  });

  it("a project with no webhook has none; stored credentials come back without their resource", async () => {
    const one = new Fake(() => jsonAnswer({ projects: [{ name: "a", arn: ARN }] }));
    const {
      projects: [p],
    } = await codeBuildClient(serviceOptions(one.transport)).batchGetProjects(["aa"]);
    expect(p?.webhookFilterGroups).toBeNull();
    expect(p?.buildspecInline).toBeNull();
    const creds = new Fake(() =>
      jsonAnswer({
        sourceCredentialsInfos: [
          { arn: ARN, serverType: "GITHUB", authType: "PERSONAL_ACCESS_TOKEN", resource: "tok-ref" },
        ],
      }),
    );
    const got = await codeBuildClient(serviceOptions(creds.transport)).listSourceCredentials();
    expect(got).toEqual([{ arn: ARN, serverType: "GITHUB", authType: "PERSONAL_ACCESS_TOKEN" }]);
    expect(JSON.stringify(got)).not.toContain("tok-ref");
  });

  it("preserves missing project names beside successful project details", async () => {
    const fake = new Fake(() => jsonAnswer({ projects: [{ name: "deploy" }], projectsNotFound: ["gone"] }));
    const result = await codeBuildClient(serviceOptions(fake.transport)).batchGetProjects(["deploy", "gone"]);
    expect(result).toMatchObject({ projects: [{ name: "deploy" }], projectsNotFound: ["gone"] });
  });

  it("refuses an empty or oversized batch and a malformed name before any request; a wrong shape is malformed", async () => {
    const fake = new Fake(() => jsonAnswer({}));
    const c = codeBuildClient(serviceOptions(fake.transport));
    expect(await rejection(c.batchGetProjects([]))).toBeInstanceOf(ProtocolInputError);
    expect(await rejection(c.batchGetProjects(Array.from({ length: 101 }, (_, i) => `p${i}x`)))).toBeInstanceOf(
      ProtocolInputError,
    );
    expect(await rejection(c.batchGetProjects(["../x"]))).toBeInstanceOf(ProtocolInputError);
    expect(fake.requests).toHaveLength(0);
    const bad = new Fake(() => jsonAnswer({ projects: [{ name: 5 }] }));
    expect(await rejection(codeBuildClient(serviceOptions(bad.transport)).batchGetProjects(["aa"]))).toMatchObject({
      kind: "malformed",
    });
  });
});
