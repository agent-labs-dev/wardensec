import { BUILD_KIND } from "../awslite/build-kind.js";

export { BUILD_KIND };
export const TEST_BUILD = BUILD_KIND === "test";

export function statusBuildLabel(argv: readonly string[]): string {
  if (!argv.includes("status") || BUILD_KIND === "commercial") return "";
  return BUILD_KIND === "community" ? "Warden community\n" : "TEST BUILD\n";
}

export function proofBuildRefusal(): string | null {
  return BUILD_KIND === "commercial" ? null : `Proof is unavailable in a ${BUILD_KIND} build.`;
}

export function requireProofBuild(): void {
  const why = proofBuildRefusal();
  if (why) throw new Error(why);
}
