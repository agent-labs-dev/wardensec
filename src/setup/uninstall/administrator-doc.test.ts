import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import { STACK_ROWS } from "../../footprint/where.js";
import { UNINSTALL_STACKS } from "./targets.js";

it("documents all in-account stacks in the supported removal order", () => {
  const guide = readFileSync(new URL("../../../docs/operations.md", import.meta.url), "utf8");
  const administrator = guide.split("### Administrator removal")[1] ?? "";
  expect([...administrator.matchAll(/^\| `(wardensec-[a-z-]+)` \|/gm)].map((match) => match[1])).toEqual(
    UNINSTALL_STACKS,
  );
});

it("explain release-store and load-balancer cleanup", () => {
  const release = STACK_ROWS.find((row) => row.template === "wardensec-release.yaml");
  const edge = STACK_ROWS.find((row) => row.template === "wardensec-edge.yaml");
  expect(release?.uninstall).toMatch(/Wardensec-Gate-Retire deletes the protected receipt versions.*Wardensec-Deploy/);
  expect(edge?.uninstall).toMatch(/turns off deletion protection on the load balancer.*before deleting the stack/);
});

it("documents release recovery when the uninstall function is unavailable", () => {
  const guide = readFileSync(new URL("../../../docs/operations.md", import.meta.url), "utf8");
  const release = guide.split("#### Release store when the uninstall function is unavailable")[1]?.split("#### ")[0];
  expect(release).toContain("AdministratorReleaseCleanupExpired");
  expect(release).toContain("create-change-set");
  expect(release).toContain(".StackId == $arn");
  expect(release).toContain("ReleaseBucketPolicy");
  expect(release).toContain("release_empty");
  expect(guide).not.toContain("iam put-role-policy");
});

it("provides provider freeze and readback commands before standalone deletion", () => {
  const guide = readFileSync(new URL("../../../docs/operations.md", import.meta.url), "utf8");
  const freeze = guide.split("#### Freeze the verified writers")[1]?.split("#### Read deploy authority")[0] ?? "";
  const fences = [...freeze.matchAll(/```bash\n([\s\S]*?)```/g)].map((m) => m[1]);
  expect(fences).toHaveLength(10);
  for (const action of [
    "scheduler update-schedule",
    "inspector2 get-sbom-export",
    "cloudwatch disable-alarm-actions",
    "sns publish",
    "events disable-rule",
    "lambda put-function-concurrency",
    "lambda list-versions-by-function",
    "ecs update-service",
    "ecs describe-tasks",
    "kubectl -n wardensec patch",
    "/metadata/uid",
    ".lastStatus",
    ".readyReplicas",
  ])
    expect(freeze).toContain(action);
  expect(freeze).not.toMatch(/\bdelete-(stack|object|service)\b/);
});

const removalGuide = () => readFileSync(new URL("../../../docs/operations.md", import.meta.url), "utf8");
const stackWords = (part: string) => STACK_ROWS.find((row) => row.stack === `wardensec-${part}`)?.uninstall;

it("describe the retained zone and the withdrawal condition", () => {
  const template = readFileSync(new URL("../../../infra/cloudformation/wardensec-base.yaml", import.meta.url), "utf8");
  expect(template).toMatch(/PublicZone:\n {4}Type: AWS::Route53::HostedZone\n[\s\S]*?DeletionPolicy: Retain/);
  expect(stackWords("address")).toContain("once the parent DNS owner has removed its delegation");
  expect(removalGuide()).toContain("The administrator base retains a Warden-created public zone");
});

it("explains which certificate validation records stay and how they are identified", () => {
  expect(stackWords("edge")).toContain("certificate validation records stay");
  expect(removalGuide()).toContain("certificate's validation CNAME names and values");
});

it("disclose the shared changes and restoration steps", () => {
  expect(stackWords("cluster")).toContain("stops first while a Warden node is a target of your load balancers");
  expect(stackWords("hub")).toContain("Your own endpoints are left as they are");
  expect(removalGuide()).toContain("full delay");
  expect(removalGuide()).toContain("--no-private-dns-enabled");
  expect(removalGuide()).toContain("parent DNS owner to remove that NS record set");
});

it("documents the exclusion label before draining customer traffic", () => {
  const guide = removalGuide();
  expect(guide.indexOf("node.kubernetes.io/exclude-from-external-load-balancers=true")).toBeGreaterThan(-1);
  expect(guide.indexOf("node.kubernetes.io/exclude-from-external-load-balancers=true")).toBeLessThan(
    guide.indexOf('kubectl drain "$node"'),
  );
});

it("keeps the administrator exit one-way for each delivery and workload control", () => {
  const guide =
    readFileSync(new URL("../../../docs/operations.md", import.meta.url), "utf8").split(
      "### Administrator removal",
    )[1] ?? "";
  expect(guide).toContain("install it again with fresh signatures");
  expect(guide).not.toMatch(/\b(?:enable-rule|enable-alarm-actions|delete-function-concurrency|--abandon)\b/);
  expect(guide).not.toMatch(/--desired-count [1-9]|--reserved-concurrent-executions [1-9]|\.State\s*=\s*"ENABLED"/);
});
