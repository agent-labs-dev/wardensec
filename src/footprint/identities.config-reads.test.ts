import { expect, it } from "vitest";
import { projectionOfProjects } from "../collectors/aws/cicd-identity.js";
import { projectTasks } from "../collectors/aws/ecs-images.js";
import { IDENTITY_ROWS } from "./identities.js";

// The read role's disclosure names each call that answers with configuration values, and each named projection keeps
// what the disclosure says and drops the values.
it("names every configuration-returning read and what Warden keeps of it, as the collectors project it", () => {
  const hub = IDENTITY_ROWS.find((r) => r.names.includes("Wardensec-Hub-ReadOnly"));
  for (const call of ["ListFunctions", "BatchGetProjects", "DescribeTasks"]) expect(hub?.read).toContain(call);
  const secret = "s3cr3t-Value-Never-Stored";
  const project = {
    name: "build",
    arn: "arn:aws:codebuild:us-east-1:111122223333:project/build",
    source: { type: "GITHUB", buildspec: `version: 0.2\nenv:\n  variables:\n    TOKEN: ${secret}` },
    environment: {
      type: "LINUX_CONTAINER",
      environmentVariables: [{ name: "TOKEN", value: secret, type: "PLAINTEXT" }],
    },
  };
  const kept = JSON.stringify(projectionOfProjects([project]));
  expect(kept).not.toContain(secret);
  expect(kept).toContain('"envPlaintext":1');
  const task = {
    tasks: [
      {
        taskArn: "arn:aws:ecs:us-east-1:111122223333:task/c/t1",
        clusterArn: "arn:aws:ecs:us-east-1:111122223333:cluster/c",
        lastStatus: "RUNNING",
        containers: [{ image: "registry.example/app:1", imageDigest: `sha256:${"a".repeat(64)}` }],
        overrides: { containerOverrides: [{ name: "app", environment: [{ name: "TOKEN", value: secret }] }] },
      },
    ],
  };
  const tasks = JSON.stringify(projectTasks(task));
  expect(tasks).not.toContain(secret);
  expect(tasks).toContain("registry.example/app:1");
});
