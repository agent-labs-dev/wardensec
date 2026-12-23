import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { BUILDKIT_IMAGE, EMULATOR_IMAGE } from "./release/build.js";

// The frontend that interprets every RUN and COPY is the one built into the pinned
// BuildKit, never one fetched by tag; BuildKit and the emulator are pinned by digest in tools/release/build.ts.

const DOCKERFILE = readFileSync(new URL("../Dockerfile", import.meta.url), "utf8");
const BY_DIGEST = /^[a-z0-9.-]+(?:\/[a-z0-9._-]+)+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$/;

/**
 * Every `# syntax=` parser directive (any spacing or case) that is not pinned by digest, and every `// syntax=` line,
 * a form BuildKit's frontend detection also reads. tools/release/build.ts refuses every other parser directive.
 */
function unpinnedSyntax(text: string): string[] {
  return text
    .split("\n")
    .filter((l) => /^\s*(#|\/\/)\s*syntax\s*=/i.test(l))
    .filter((l) => /^\s*\/\//.test(l) || !/@sha256:[0-9a-f]{64}\s*$/.test(l));
}

describe("Dockerfile frontend", () => {
  it("has no unpinned # syntax= line", () => {
    expect(unpinnedSyntax(DOCKERFILE)).toEqual([]);
  });

  it("the check catches the forms a directive can take", () => {
    expect(unpinnedSyntax("# syntax=docker/dockerfile:1.7\nFROM x")).toHaveLength(1);
    expect(unpinnedSyntax("#Syntax = docker/dockerfile:1\n")).toHaveLength(1);
    expect(unpinnedSyntax(`# syntax=docker/dockerfile:1.7@sha256:${"a".repeat(64)}\n`)).toEqual([]);
    expect(unpinnedSyntax(`// syntax=docker/dockerfile:1.7@sha256:${"a".repeat(64)}\n`)).toHaveLength(1);
  });

  it("uses no feature the built-in frontend may lack", () => {
    const instructions = DOCKERFILE.split("\n").filter((l) => !/^\s*#/.test(l));
    for (const l of instructions) {
      expect(l).not.toMatch(/--mount=|--link\b|--chmod=|--checksum=|--parents\b|--exclude=/);
      expect(l).not.toMatch(/^\s*(RUN|COPY|ADD)\b.*<<-?\s*["']?[A-Z]/);
    }
  });

  it("pins every base image by digest", () => {
    const images = [...DOCKERFILE.matchAll(/^ARG [A-Z_]+_IMAGE=(\S+)$/gm)].map((m) => m[1]);
    expect(images.length).toBeGreaterThanOrEqual(2);
    for (const i of images) expect(i).toMatch(BY_DIGEST);
  });

  it("pins BuildKit and the emulator by digest in build.ts", () => {
    expect(BUILDKIT_IMAGE).toMatch(BY_DIGEST);
    expect(BUILDKIT_IMAGE).toMatch(/^docker\.io\/moby\/buildkit:v\d+\.\d+\.\d+@/);
    expect(EMULATOR_IMAGE).toMatch(BY_DIGEST);
    expect(EMULATOR_IMAGE).toMatch(/^docker\.io\/tonistiigi\/binfmt:/);
  });
});
