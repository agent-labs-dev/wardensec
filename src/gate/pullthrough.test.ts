import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { parseTemplateStrict } from "../release/canon.js";
import {
  CACHE_PREFIX,
  CACHE_REPOSITORY,
  cachedImageRef,
  cacheRepositoryOf,
  cacheRepositoryUri,
  isCachedRef,
  PullThroughError,
} from "./pullthrough.js";

type Res = { Type: string; Properties?: Record<string, unknown>; Condition?: string };
const gate = parseTemplateStrict(
  readFileSync(new URL("../../infra/cloudformation/wardensec-gate.yaml", import.meta.url)),
) as {
  Resources: Record<string, Res>;
  Outputs: Record<string, { Value: unknown }>;
  Parameters: Record<string, unknown>;
};
const D = `sha256:${"b".repeat(64)}`;

describe("the names", () => {
  it("derive the repository, URI and reference from the account and Region", () => {
    expect(CACHE_PREFIX).toBe("wardensec-cache");
    expect(CACHE_REPOSITORY).toBe("wardensec-cache/wardensec/wardensec");
    const uri = cacheRepositoryUri("111122223333", "eu-west-1");
    expect(uri).toBe("111122223333.dkr.ecr.eu-west-1.amazonaws.com/wardensec-cache/wardensec/wardensec");
    expect(cachedImageRef(uri, D)).toBe(`${uri}@${D}`);
    expect(isCachedRef(`${uri}@${D}`, uri)).toBe(true);
    expect(isCachedRef(`${uri}:latest`, uri)).toBe(false);
    expect(isCachedRef(`registry.invalid/wardensec@${D}`, uri)).toBe(false);
    expect(isCachedRef(`${uri}x@${D}`, uri)).toBe(false);
  });

  it("refuses shapes that are not an account, a Region or a digest", () => {
    expect(() => cacheRepositoryUri("1111", "eu-west-1")).toThrow(PullThroughError);
    expect(() => cachedImageRef("x", "latest")).toThrow(PullThroughError);
  });

  it("gives the hands their repository from their own cluster's account and Region", () => {
    const arn = "arn:aws:eks:eu-west-1:111122223333:cluster/prod";
    expect(cacheRepositoryOf(arn)).toBe(cacheRepositoryUri("111122223333", "eu-west-1"));
    expect(cacheRepositoryOf("not-an-arn")).toBeNull();
  });
});

describe("the gate relies on installer image imports", () => {
  it("provisions neither a pull-through rule nor a cache repository", () => {
    const types = Object.values(gate.Resources).map((r) => r.Type);
    expect(types).not.toContain("AWS::ECR::PullThroughCacheRule");
    expect(types).not.toContain("AWS::ECR::Repository");
    expect(gate.Outputs.ImageCacheRepositoryUri).toBeUndefined();
  });
});
