import { describe, expect, it } from "vitest";
import { runningRelease, type StockedRelease, statusNotices } from "./apply/status.js";

// The running release is computed from pod
// imageIDs: one release, a rollout (two), none (IMAGE_UNVERIFIED); a stack tag that disagrees is INSTALL_TAG_DRIFT and
// never halts a plan.

const D = (c: string) => `sha256:${c.repeat(64)}`;
const R = (c: string) => c.repeat(64);
const STOCKED: StockedRelease[] = [
  { release_sha256: R("a"), index: D("1"), platforms: [D("2"), D("3")] },
  { release_sha256: R("b"), index: D("4"), platforms: [D("5"), D("6")] },
  { release_sha256: R("c"), index: D("7"), platforms: [D("8"), D("9")] },
];
const pod = (d: string) => `registry.invalid/wardensec@${d}`;

describe("the running release", () => {
  it("is the one release the pods run, by index or platform manifest", () => {
    expect(runningRelease([pod(D("1")), `docker-pullable://${pod(D("2"))}`, D("3"), ""], STOCKED)).toEqual({
      state: "one",
      release_sha256: R("a"),
    });
  });

  it("is a rollout when two releases run", () => {
    expect(runningRelease([pod(D("2")), pod(D("5"))], STOCKED)).toEqual({
      state: "rollout",
      releases: [R("a"), R("b")],
    });
  });

  it("is unverified with no pod, a pod no verified release names, a malformed imageID, or three releases", () => {
    for (const ids of [
      [],
      [""],
      [pod(D("f"))],
      [pod(D("1")), pod(D("f"))],
      ["registry/x:latest"],
      [pod(D("1")), pod(D("4")), pod(D("7"))],
    ]) {
      expect(runningRelease(ids, STOCKED).state, JSON.stringify(ids)).toBe("unverified");
    }
    expect(statusNotices(runningRelease([pod(D("f"))], STOCKED), [])).toEqual([
      { code: "IMAGE_UNVERIFIED", detail: "1 pod image(s) no verified release names" },
    ]);
  });
});

describe("stack tags", () => {
  it("a tag that disagrees is INSTALL_TAG_DRIFT, naming the stack and never the tag's text", () => {
    const one = runningRelease([pod(D("1"))], STOCKED);
    const notices = statusNotices(one, [
      { name: "wardensec-hub", tags: { "wardensec:release": R("a") } },
      { name: "wardensec-edge", tags: { "wardensec:release": "v9 {{evil}}" } },
      { name: "wardensec-address", tags: {} },
    ]);
    expect(notices).toEqual([
      { code: "INSTALL_TAG_DRIFT", detail: "wardensec-edge: its release tag is not the running release" },
      { code: "INSTALL_TAG_DRIFT", detail: "wardensec-address: its release tag is not the running release" },
    ]);
    // During a rollout either release's tag agrees.
    const two = runningRelease([pod(D("1")), pod(D("4"))], STOCKED);
    expect(statusNotices(two, [{ name: "wardensec-hub", tags: { "wardensec:release": R("b") } }])).toEqual([]);
  });

  it("is a notice, not a refusal: the status codes are not gate refusal codes", async () => {
    const { GATE_CODES } = await import("./api.js");
    expect((GATE_CODES as readonly string[]).includes("INSTALL_TAG_DRIFT")).toBe(false);
  });
});
