import { expect, it } from "vitest";
import { memoryNamesIo } from "./__fixtures__/retained-estate.js";
import { GATE_TEMPLATE, GATE_ZIP } from "./bootstrap/index.js";
import type { LocalRelease } from "./gate-client.js";
import { ownReleaseRefusal, REMOVAL_CHOICE_ENV, recordNow, removalChoiceOf } from "./release-choice.js";

const release = (name: string, zip: string, template: string) =>
  ({
    verified: {
      text: {
        release: name,
        files: [
          { name: GATE_ZIP, sha256: zip },
          { name: GATE_TEMPLATE, sha256: template },
        ],
      },
    },
    read: () => null,
  }) as unknown as LocalRelease;

const own = release("v1.3.0", "a".repeat(64), "b".repeat(64));
const foreign = release("v1.4.0", "c".repeat(64), "d".repeat(64));
const stack = { InstallId: "abcd2345", GateZipSha256: "a".repeat(64), GateTemplateSha256: "b".repeat(64) };

it("accepts the install's own release only where its stacks name that release's install service", () => {
  expect(ownReleaseRefusal(own, [stack, { GateZipSha256: "a".repeat(64) }])).toBeNull();
  // An edited local record that names another release as the install's own is caught by the stacks in AWS.
  expect(ownReleaseRefusal(foreign, [stack, null])).toBe(
    "v1.4.0 did not make this install: its stacks name another release's install service. Nothing was removed. Run warden uninstall --to <release> --now with the release you approve for removal.",
  );
  expect(ownReleaseRefusal(own, [{ ...stack, GateTemplateSha256: "e".repeat(64) }])).not.toBeNull();
  expect(ownReleaseRefusal(null, [stack])).not.toBeNull();
  // No stack names a release: nothing in AWS can say more than the person's own record.
  expect(ownReleaseRefusal(foreign, [null, { InstallId: "abcd2345" }])).toBeNull();
});

it("reads the launcher's choice from one container variable, and nothing else from it", () => {
  expect(REMOVAL_CHOICE_ENV).toBe("WARDEN_REMOVAL_CHOICE");
  expect(removalChoiceOf({ WARDEN_REMOVAL_CHOICE: "own-release" }, false)).toBe("own");
  expect(removalChoiceOf({ WARDEN_REMOVAL_CHOICE: "now" }, false)).toBe("now");
  expect(removalChoiceOf({ WARDEN_REMOVAL_CHOICE: "toString" }, false)).toBeUndefined();
  expect(removalChoiceOf({}, false)).toBeUndefined();
  expect(removalChoiceOf({}, true)).toBe("now");
});

it("records --now in this removal's journal and says so", () => {
  const io = memoryNamesIo();
  const running = foreign.verified.text;
  expect(removalChoiceOf({ WARDEN_REMOVAL_CHOICE: "now" }, false)).toBe("now");
  const said = recordNow(
    { dir: "/journal", files: io },
    "abcd2345",
    running.release,
    Date.parse("2026-12-01T05:00:00Z"),
  );
  expect(said).toBe("This removal's journal records that you chose --now for v1.4.0.");
  expect(io.read("/journal/abcd2345/uninstall-now")).toBe('{"release":"v1.4.0","at":"2026-12-01T05:00:00.000Z"}\n');
});
