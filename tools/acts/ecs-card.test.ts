import { describe, expect, it } from "vitest";
import { STACK_TEMPLATES } from "../../src/authority/kernel/kinds/install-params.js";
import { ECS_ONE_ACCOUNT_LINE } from "../../src/model/hosting-words.js";
import { A05e } from "./a05e.js";
import { ECS_DEFAULTED } from "./defaulted.js";

// What the ECS cards promise must be what this release can do. The signing kernel signs no change to wardensec-ecs
// (STACK_TEMPLATES has no runtime entry), so nothing about that stack can be signed after the first signature, and the
// organization guards do not cover ECS tasks, so ECS is one account.

describe("the ECS cards", () => {
  it("promise no signed change to the ECS stack after the first signature, while the kernel signs none", () => {
    expect(Object.values(STACK_TEMPLATES)).not.toContain("wardensec-ecs.yaml");
    const said = [...Object.values(ECS_DEFAULTED), ...(A05e.cardNotes ?? [])].join("\n");
    expect(said).not.toContain("install.params");
    expect(said).not.toContain("Install › Parameters");
    expect(ECS_DEFAULTED.FootprintSize).toContain("chosen before the first signature");
    expect(A05e.cardNotes).toContain(
      "After the first signature this release cannot change the ECS stack in place: the install service signs no change to it, so a different footprint or a repaired rollout needs `warden uninstall` and a fresh install.",
    );
  });

  it("say that ECS hosting covers one account", () => {
    expect(A05e.cardNotes).toContain(ECS_ONE_ACCOUNT_LINE);
  });
});
