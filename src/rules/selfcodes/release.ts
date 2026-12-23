import type { DeclaredSelfCodeSpec } from "./index.js";

// The release area: adopting a signed release and the gate that applies it. The distribution design adds its codes
// here.
export const RELEASE_CODES = {} as const satisfies Record<string, DeclaredSelfCodeSpec>;
