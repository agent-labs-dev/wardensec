import { describe, expect, it } from "vitest";
import { UNINSTALL_STACKS } from "../install/removal-target.js";
import { RETIRE_PREVIEW_MAX_AGE_MS, RETIRE_PREVIEW_REFRESH_MS, readRetirePreview } from "./retire-preview.js";

describe("independent removal evidence", () => {
  it("admits only a fresh complete set for the adopted release and exact account", () => {
    const scope = { account: "111111111111", region: "us-east-1", install: "abcdefgh", partition: "aws" };
    const at = 1_000_000;
    const release = "a".repeat(64);
    const hub = `arn:aws:cloudformation:${scope.region}:${scope.account}:stack/wardensec-hub/00000000-0000-0000-0000-000000000001`;
    const targets = Object.fromEntries(UNINSTALL_STACKS.map((name) => [name, name === "wardensec-hub" ? hub : null]));
    const encode = (fields = {}) =>
      new TextEncoder().encode(
        JSON.stringify({
          at,
          release,
          targets,
          singleAccount: true,
          statuses: { "wardensec-hub": "CREATE_COMPLETE" },
          ...fields,
        }),
      );
    const bytes = encode();
    expect(readRetirePreview(bytes, scope, release, at)?.targets).toEqual(targets);
    // The receipt carries its own issuance and expiry, so a page can show both instead of a button vanishing.
    const receipt = readRetirePreview(bytes, scope, release, at);
    expect(receipt?.issued_ms).toBe(at);
    expect(receipt?.expires_ms).toBe(at + RETIRE_PREVIEW_MAX_AGE_MS);
    // A caller checking with a stricter age (the refresh probe) does not move the receipt's own expiry.
    expect(readRetirePreview(bytes, scope, release, at, RETIRE_PREVIEW_REFRESH_MS - 1)?.expires_ms).toBe(
      at + RETIRE_PREVIEW_MAX_AGE_MS,
    );
    // The last usable moment itself: readable at expiry, gone one millisecond after.
    expect(readRetirePreview(bytes, scope, release, at + RETIRE_PREVIEW_MAX_AGE_MS)).not.toBeNull();
    expect(readRetirePreview(bytes, scope, release, at + RETIRE_PREVIEW_MAX_AGE_MS + 1)).toBeNull();
    const regional = "wardensec-member-audit-us-west-2";
    const regionalId = hub.replace("us-east-1", "us-west-2").replace("wardensec-hub", regional);
    const previewWith = (name: string, id: string) =>
      readRetirePreview(
        encode({
          targets: { ...targets, [name]: id },
          statuses: { "wardensec-hub": "CREATE_COMPLETE", [name]: "DELETE_FAILED" },
        }),
        scope,
        release,
        at,
      );
    expect(previewWith(regional, regionalId)?.targets).toEqual({ ...targets, [regional]: regionalId });
    expect(previewWith(regional, regionalId.replace("us-west-2:", "eu-west-1:"))).toBeNull();
    expect(previewWith("unknown-stack", regionalId)).toBeNull();
    const refreshAt = at + RETIRE_PREVIEW_REFRESH_MS;
    expect(readRetirePreview(bytes, scope, release, refreshAt)?.targets).toEqual(targets);
    expect(readRetirePreview(bytes, scope, release, refreshAt, RETIRE_PREVIEW_REFRESH_MS - 1)).toBeNull();
    expect(readRetirePreview(bytes, scope, release, at + 601_000)).toBeNull();
    expect(readRetirePreview(bytes, scope, "b".repeat(64), at)).toBeNull();
    expect(readRetirePreview(bytes, { ...scope, account: "222222222222" }, release, at)).toBeNull();
    const missing = encode({ targets: { "wardensec-hub": hub } });
    expect(readRetirePreview(missing, scope, release, at)).toBeNull();
    const extra = encode({ shown: true });
    expect(readRetirePreview(extra, scope, release, at)).toBeNull();
    const future = encode({ at: at + 1 });
    expect(readRetirePreview(future, scope, release, at)).toBeNull();
    expect(readRetirePreview(new Uint8Array([0xff, 0xfe]), scope, release, at)).toBeNull();
  });
});
