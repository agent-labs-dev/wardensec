import type { BuilderId } from "./two-builders.js";

type BuilderPin = Readonly<{ identity_uri: string; spki_sha256: string }>;

// Only a reviewed source change can enroll a builder. Neither release facts nor receipts supply pins.
const pins: Readonly<Record<BuilderId, BuilderPin | null>> = Object.freeze({
  ci: Object.freeze({
    identity_uri: "https://wardensec.ai/builders/ci",
    spki_sha256: "cabd1a60fbf22d62d03787f7499f3ca822fb963491bad4790da681919c4d030b",
  }),
  "ceremony-a": Object.freeze({
    identity_uri: "https://wardensec.ai/builders/ceremony-a",
    spki_sha256: "14aa57aa4c9ff8b95a89f48c62972d43924b8f16739dd169678c2d540c152139",
  }),
});

export function pinnedBuilder(id: string): BuilderPin | null {
  return id === "ci" || id === "ceremony-a" ? pins[id] : null;
}

// The reviewed SSH allowed-signers file used for the annotated release tag.
export const TAG_SIGNERS_SHA256 = "672d878bf81710ed9deb3eb54e54b2e0760afb77b23f1a731b30228ec5617236";
