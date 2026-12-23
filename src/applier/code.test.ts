import { describe, expect, it, vi } from "vitest";
import type { DeploymentIntent } from "../install/deployment-intent.js";
import type { Json } from "../release/canon.js";
import type { VerifiedRelease } from "../release/verify.js";
import { stackCode } from "./code.js";

const hash = "1".repeat(64);
const intent: DeploymentIntent = {
  v: 2,
  account: "111122223333",
  install_id: "abcd2345",
  region: "us-east-1",
  target: { kind: "stack", name: "wardensec-ecs" },
  code: {},
  parameters: { ImageDigest: `sha256:${hash}` },
  before_sha256: hash,
  release_sha256: hash,
  template_sha256: hash,
  nonce: hash,
};
const release = { text: { files: [], image: { index: `sha256:${hash}` } } } as unknown as VerifiedRelease;
const image = `${intent.account}.dkr.ecr.${intent.region}.amazonaws.com/wardensec/${intent.install_id}/wardensec@${intent.parameters.ImageDigest}`;
const deployment = (ref: Json): Json => ({
  Parameters: { ImageDigest: { Type: "String" } },
  Resources: {
    Task: {
      Type: "AWS::ECS::TaskDefinition",
      Properties: { ContainerDefinitions: [{ Name: "container", Image: ref }] },
    },
  },
});

describe("hosting deployment code selection", () => {
  const store = { getObject: vi.fn() };
  it("accepts only the signed OCI index in this install's exact repository", async () => {
    expect(await stackCode(store, "bucket", intent, deployment(image), release)).toEqual({ Task: hash });
    expect(
      await stackCode(store, "bucket", intent, deployment(image.replace(intent.account, "222233334444")), release),
    ).toBeNull();
    expect(
      await stackCode(store, "bucket", intent, deployment(image.replace(hash, "2".repeat(64))), release),
    ).toBeNull();
    expect(store.getObject).not.toHaveBeenCalled();
  });

  it("does not allow an AWS task definition in the EKS hosting template", async () => {
    const eks: DeploymentIntent = { ...intent, target: { kind: "stack", name: "wardensec-cluster" } };
    expect(await stackCode(store, "bucket", eks, deployment(image), release)).toBeNull();
    expect(await stackCode(store, "bucket", eks, { Resources: {} }, release)).toEqual({});
  });
});
