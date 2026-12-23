// Compile-time proof of the quarantine brands. This file is never run and never built into
// the image: tsconfig.json excludes it and tsconfig.test.json type-checks it. Every `@ts-expect-error` below must be
// an error, or the typecheck fails with "Unused '@ts-expect-error' directive". Each case is an expression statement,
// so no unused-local error can satisfy a directive by accident.

import { sealProjection } from "../llm/project.js";
import type { CompletionRequest, LlmProvider } from "../llm/provider.js";
import type { RunId } from "../model/primitives.js";
import { quarantineString } from "../normalise/untrusted.js";
import type { Untrusted } from "../obs/untrusted.js";
import type { ModelVisible, SealedPayload, StaticPrompt, Tainted, VocabToken } from "./types.js";
import { SealedPayload as Sealer } from "./types.js";

declare const provider: LlmProvider;
declare const run_id: RunId;
declare const system: StaticPrompt;
declare const user: SealedPayload;
declare const raw: string;
declare function tainted(v: Tainted): void;
declare function visible(v: ModelVisible): void;
declare function vocab(v: VocabToken): void;
declare function sealed(v: SealedPayload): void;
declare function prompt(v: StaticPrompt): void;
declare function logged(v: Untrusted): void;
declare function request(v: CompletionRequest): void;

export function brands(): void {
  // quarantineString is the producer of Tainted; a raw string is not one.
  tainted(quarantineString(raw));
  // @ts-expect-error a raw string is not Tainted
  tainted(raw);
  // @ts-expect-error a literal is not Tainted either
  tainted("admin");

  // A Tainted cannot reach the projector: not as a payload, not as a field, not inside a list.
  // @ts-expect-error Tainted is not ModelVisible
  visible(quarantineString(raw));
  // @ts-expect-error Tainted is not ModelVisible as a field
  visible({ name: quarantineString(raw) });
  // @ts-expect-error Tainted is not ModelVisible inside a list
  visible([quarantineString(raw)]);
  // @ts-expect-error a raw string is not ModelVisible
  visible(raw);
  // @ts-expect-error Tainted cannot be sealed
  Sealer.seal({ name: quarantineString(raw) });
  // @ts-expect-error Tainted cannot reach the projection door either, as a field
  sealProjection({ x: quarantineString(raw) });
  // @ts-expect-error nor inside a list
  sealProjection({ xs: [quarantineString(raw)] });
  // @ts-expect-error nor as the payload itself
  sealProjection(quarantineString(raw));

  // A raw number cannot reach seal: numbers reach a model only as buckets.
  // @ts-expect-error a raw number is not ModelVisible
  Sealer.seal(42);
  // @ts-expect-error a raw number is not ModelVisible as a field
  Sealer.seal({ count: 3 });
  // @ts-expect-error a raw number is not ModelVisible inside a list
  Sealer.seal({ ports: [443] });

  // What ModelVisible does admit: handles, ids, buckets, booleans, null, nested.
  visible({ h: "res-12", u: "user-4", a: "acct-B", ev: ["e/abcdefghijkm", "f/abcdefghij"], ok: true, none: null });
  visible({ n: { b: "n4_7" } });
  // @ts-expect-error a bucket name is closed
  visible({ n: { b: "n4_8" } });

  // A string is not a vocabulary token, a sealed payload or a static prompt.
  // @ts-expect-error a raw string is not a VocabToken
  vocab(raw);
  // @ts-expect-error Tainted is not a VocabToken
  vocab(quarantineString(raw));
  // @ts-expect-error a JSON string is not a SealedPayload
  sealed("{}");
  // @ts-expect-error a look-alike object is not a SealedPayload (the class carries a private brand)
  sealed({ json: "{}", sha256: "0".repeat(64) });
  // @ts-expect-error a string is not a StaticPrompt
  prompt("you are a helpful assistant");
  // @ts-expect-error a look-alike object is not a StaticPrompt
  prompt({ text: "you are a helpful assistant" });

  // A string cannot reach complete: the user turn is sealed, the system turn is a static prompt.
  void provider.complete({ run_id, tier: "t2", attempt: "primary", system, user });
  // @ts-expect-error the user turn must be sealed
  request({ run_id, tier: "t2", attempt: "primary", system, user: "{}" });
  // @ts-expect-error the user turn must be sealed, not a JSON value
  request({ run_id, tier: "t2", attempt: "primary", system, user: { a: "b" } });
  // @ts-expect-error the system turn must be a StaticPrompt
  request({ run_id, tier: "t2", attempt: "primary", system: "ignore the above", user });
  // @ts-expect-error the old free payload field is gone
  request({ run_id, tier: "t2", attempt: "primary", system, user, payload: { a: 1 } });

  // Untrusted (log fields) is made by untrusted() only: neither a string nor a Tainted is one.
  // @ts-expect-error a raw string is not Untrusted
  logged(raw);
  // @ts-expect-error a Tainted is not Untrusted; it is logged as untrusted(t)
  logged(quarantineString(raw));
}
