import * as liveCrypto from "node:crypto";
import { createRequire, syncBuiltinESMExports } from "node:module";
import { describe, expect, it } from "vitest";
import hybrid from "../../testing/__fixtures__/hybrid-licence.json" with { type: "json" };
import { INTRINSICS, mlDsa87PublicKey, sha256, utf8, utf8Strict } from "./intrinsics.js";

// The intrinsics test. The kernel takes its crypto and buffer references from one frozen object, captured when
// intrinsics.ts first evaluated. Code that runs later in the same process can replace node:crypto's exports and the
// Buffer and TextEncoder globals. Those changes must not reach anything the kernel computes.
//
// Each test makes the attack real before it checks the kernel. It patches the shared builtin the way a hostile
// package would: through the CommonJS export object and syncBuiltinESMExports, which also moves every live ES module
// binding of node:crypto. A control read through a live binding shows the patch took effect. Then the captured
// reference is checked against the true behaviour.

const require = createRequire(import.meta.url);
const cjsCrypto = require("node:crypto") as Record<string, unknown>;

type Patch = readonly [target: object, key: string, value: unknown];

// Runs `read` with every patch applied and returns what it read. The patches are undone before this returns, whether
// `read` threw or not, so the test runner itself never runs against a patched Buffer, TextEncoder or Reflect. All
// assertions happen afterwards, on plain values.
function underPatches<T>(patches: readonly Patch[], read: () => T): T {
  const undo: Array<() => void> = [];
  try {
    for (const [target, key, value] of patches) {
      const before = Object.getOwnPropertyDescriptor(target, key);
      Object.defineProperty(target, key, { value, writable: true, configurable: true, enumerable: true });
      undo.push(() => {
        if (before === undefined) Reflect.deleteProperty(target, key);
        else Object.defineProperty(target, key, before);
      });
    }
    // Moves every live ES module binding of node:crypto to the patched CommonJS exports, as a hostile package would.
    syncBuiltinESMExports();
    return read();
  } finally {
    while (undo.length > 0) undo.pop()?.();
    syncBuiltinESMExports();
  }
}

const { publicKey, privateKey } = liveCrypto.generateKeyPairSync("ed25519");
const message = new TextEncoder().encode("wardensec intrinsics");
const signature = liveCrypto.sign(null, message, privateKey);
const forged = Uint8Array.from(signature, (b, i) => (i === 0 ? b ^ 1 : b));

const hex = (bytes: Uint8Array): string => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");

// FIPS 180-2 appendix B.1: SHA-256("abc").
const SHA256_ABC = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

describe("the captured object", () => {
  it("holds exactly the six references the design names, and nothing else", () => {
    expect(Object.keys(INTRINSICS).sort()).toEqual(
      ["X509Certificate", "TextEncoder", "bufferFrom", "createHash", "createPublicKey", "verify"].sort(),
    );
  });

  it("is frozen: a member cannot be replaced, added or removed", () => {
    expect(Object.isFrozen(INTRINSICS)).toBe(true);
    const target = INTRINSICS as unknown as Record<string, unknown>;
    expect(() => {
      target.verify = () => true;
    }).toThrow(TypeError);
    expect(() => {
      target.extra = 1;
    }).toThrow(TypeError);
    expect(() => {
      delete target.createHash;
    }).toThrow(TypeError);
    expect(INTRINSICS.verify).toBe(liveCrypto.verify);
  });

  it("captured the real builtins (nothing was patched before the kernel loaded in this worker)", () => {
    expect(INTRINSICS.verify).toBe(liveCrypto.verify);
    expect(INTRINSICS.createHash).toBe(liveCrypto.createHash);
    expect(INTRINSICS.createPublicKey).toBe(liveCrypto.createPublicKey);
    expect(INTRINSICS.X509Certificate).toBe(liveCrypto.X509Certificate);
    expect(INTRINSICS.TextEncoder).toBe(globalThis.TextEncoder);
  });

  it("works before any patch: a true signature verifies and a forged one does not", () => {
    expect(INTRINSICS.verify(null, message, publicKey, signature)).toBe(true);
    expect(INTRINSICS.verify(null, message, publicKey, forged)).toBe(false);
    expect(hex(sha256(utf8("abc")))).toBe(SHA256_ABC);
  });
});

describe("patching after the kernel loaded changes nothing the kernel computes", () => {
  it("crypto.verify replaced by one that accepts everything", () => {
    const original = liveCrypto.verify;
    const seen = underPatches([[cjsCrypto, "verify", () => true]], () => ({
      live: liveCrypto.verify,
      liveForged: liveCrypto.verify(null, message, publicKey, forged),
      kernel: INTRINSICS.verify,
      kernelForged: INTRINSICS.verify(null, message, publicKey, forged),
      kernelTrue: INTRINSICS.verify(null, message, publicKey, signature),
    }));
    // Control: a live binding saw the patch and accepted the forgery.
    expect(seen.live).not.toBe(original);
    expect(seen.liveForged).toBe(true);
    // The kernel's reference did not.
    expect(seen.kernel).toBe(original);
    expect(seen.kernelForged).toBe(false);
    expect(seen.kernelTrue).toBe(true);
  });

  it("createHash replaced by one that returns a fixed digest", () => {
    const fixed = { update: () => fixed, digest: () => new Uint8Array(32) };
    const seen = underPatches([[cjsCrypto, "createHash", () => fixed]], () => ({
      live: liveCrypto.createHash("sha256").update("abc").digest(),
      helper: sha256(utf8("abc")),
      captured: INTRINSICS.createHash("sha256").update("abc").digest(),
    }));
    expect(hex(seen.live)).toBe("00".repeat(32));
    expect(hex(seen.helper)).toBe(SHA256_ABC);
    expect(hex(seen.captured)).toBe(SHA256_ABC);
  });

  it("the Hash prototype's update and digest replaced", () => {
    const proto = Object.getPrototypeOf(liveCrypto.createHash("sha256")) as object;
    const seen = underPatches(
      [
        [
          proto,
          "update",
          function update(this: unknown) {
            return this;
          },
        ],
        [proto, "digest", () => new Uint8Array(32)],
      ],
      () => ({ live: liveCrypto.createHash("sha256").update("abc").digest(), helper: sha256(utf8("abc")) }),
    );
    expect(hex(seen.live)).toBe("00".repeat(32));
    expect(hex(seen.helper)).toBe(SHA256_ABC);
  });

  it("createPublicKey replaced by one that returns an attacker's key", () => {
    const attacker = liveCrypto.generateKeyPairSync("ed25519");
    const attackerSig = liveCrypto.sign(null, message, attacker.privateKey);
    const der = publicKey.export({ format: "der", type: "spki" });
    const spki = { key: der, format: "der", type: "spki" } as const;
    const seen = underPatches([[cjsCrypto, "createPublicKey", () => attacker.publicKey]], () => {
      const key = INTRINSICS.createPublicKey(spki);
      return {
        live: liveCrypto.verify(null, message, liveCrypto.createPublicKey(spki), attackerSig),
        kernelAttacker: INTRINSICS.verify(null, message, key, attackerSig),
        kernelTrue: INTRINSICS.verify(null, message, key, signature),
      };
    });
    expect(seen.live).toBe(true);
    expect(seen.kernelAttacker).toBe(false);
    expect(seen.kernelTrue).toBe(true);
  });

  it("X509Certificate replaced by a class that accepts any bytes", () => {
    const original = liveCrypto.X509Certificate;
    class Fake {
      readonly fake = true;
    }
    const garbage = new Uint8Array([0x30, 0x03, 0x02, 0x01, 0x01]);
    const seen = underPatches([[cjsCrypto, "X509Certificate", Fake]], () => {
      let refused = false;
      try {
        new INTRINSICS.X509Certificate(garbage);
      } catch {
        refused = true;
      }
      return { live: liveCrypto.X509Certificate as unknown, kernel: INTRINSICS.X509Certificate, refused };
    });
    expect(seen.live).toBe(Fake);
    expect(seen.kernel).toBe(original);
    // The captured class still parses for real, so garbage is refused.
    expect(seen.refused).toBe(true);
  });

  it("Buffer.from replaced by one that ignores its input", () => {
    const seen = underPatches([[Buffer, "from", () => new Uint8Array([0])]], () => ({
      live: Array.from(Buffer.from("AQID", "base64")),
      base64: Array.from(INTRINSICS.bufferFrom("AQID", "base64")),
      base64url: Array.from(INTRINSICS.bufferFrom("AQID", "base64url")),
    }));
    expect(seen.live).toEqual([0]);
    expect(seen.base64).toEqual([1, 2, 3]);
    expect(seen.base64url).toEqual([1, 2, 3]);
  });

  it("loads the same ML-DSA key when later code replaces the public-key and Buffer methods", () => {
    const spki = Buffer.from(hybrid.key.pq_public_key, "base64url");
    const key = mlDsa87PublicKey(spki);
    if (key === null) throw new Error("fixture ML-DSA key did not load");
    const replaced = () => {
      throw new Error("live prototype method was called");
    };
    const loaded = underPatches(
      [
        [Buffer.prototype, "subarray", replaced],
        [Buffer.prototype, "equals", replaced],
        [Object.getPrototypeOf(key), "export", replaced],
      ],
      () => mlDsa87PublicKey(spki),
    );
    expect(loaded?.export({ format: "der", type: "spki" })).toEqual(spki);
  });

  it("the TextEncoder global and its encode method replaced", () => {
    const Real = globalThis.TextEncoder;
    class Wrong {
      encode(): Uint8Array {
        return new Uint8Array([0x3f]);
      }
    }
    const seen = underPatches(
      [
        [Real.prototype, "encode", () => new Uint8Array([0x3f])],
        [globalThis, "TextEncoder", Wrong],
      ],
      () => ({ live: Array.from(new TextEncoder().encode("\u00e9")), helper: Array.from(utf8("\u00e9")) }),
    );
    expect(seen.live).toEqual([0x3f]);
    expect(seen.helper).toEqual([0xc3, 0xa9]);
    expect(INTRINSICS.TextEncoder).toBe(Real);
  });

  it("the TextDecoder global and its decode method replaced", () => {
    const Real = globalThis.TextDecoder;
    class Wrong {
      decode(): string {
        return "{}";
      }
    }
    const bytes = new Uint8Array([0xef, 0xbb, 0xbf, 0x7b, 0x7d]);
    const seen = underPatches(
      [
        [Real.prototype, "decode", () => "{}"],
        [globalThis, "TextDecoder", Wrong],
      ],
      () => ({
        live: new TextDecoder().decode(bytes),
        helper: utf8Strict(bytes),
        refused: (() => {
          try {
            utf8Strict(new Uint8Array([0xc0, 0xaf]));
            return false;
          } catch {
            return true;
          }
        })(),
      }),
    );
    expect(seen.live).toBe("{}");
    expect(seen.helper).toBe("\ufeff{}");
    expect(seen.refused).toBe(true);
    expect(globalThis.TextDecoder).toBe(Real);
  });

  it("Reflect.apply and Function.prototype.call replaced (the helpers call through their own captured apply)", () => {
    const seen = underPatches(
      [
        [Reflect, "apply", () => new Uint8Array(32)],
        [Function.prototype, "call", () => new Uint8Array(32)],
      ],
      () => ({ digest: sha256(utf8("abc")), bytes: utf8("a") }),
    );
    expect(hex(seen.digest)).toBe(SHA256_ABC);
    expect(Array.from(seen.bytes)).toEqual([0x61]);
  });

  it("every patch at once: the kernel's answers are unchanged", () => {
    const seen = underPatches(
      [
        [cjsCrypto, "verify", () => true],
        [cjsCrypto, "createHash", () => ({ update: () => undefined, digest: () => new Uint8Array(32) })],
        [cjsCrypto, "createPublicKey", () => undefined],
        [Buffer, "from", () => new Uint8Array([0])],
        [globalThis, "TextEncoder", class {}],
      ],
      () => ({
        forged: INTRINSICS.verify(null, message, publicKey, forged),
        genuine: INTRINSICS.verify(null, message, publicKey, signature),
        digest: sha256(utf8("abc")),
        decoded: Array.from(INTRINSICS.bufferFrom("AQID", "base64")),
      }),
    );
    expect(seen.forged).toBe(false);
    expect(seen.genuine).toBe(true);
    expect(hex(seen.digest)).toBe(SHA256_ABC);
    expect(seen.decoded).toEqual([1, 2, 3]);
  });

  it("the patches were real and are gone again (the harness proves itself)", () => {
    expect(liveCrypto.verify).toBe(INTRINSICS.verify);
    expect(Buffer.from).not.toBe(undefined);
    expect(Array.from(Buffer.from("AQID", "base64"))).toEqual([1, 2, 3]);
    expect(globalThis.TextEncoder).toBe(INTRINSICS.TextEncoder);
  });
});

describe("the helpers", () => {
  it("utf8 encodes every plane, and a lone surrogate as U+FFFD (the WHATWG rule)", () => {
    expect(Array.from(utf8(""))).toEqual([]);
    expect(Array.from(utf8("A"))).toEqual([0x41]);
    expect(Array.from(utf8("\u00e9"))).toEqual([0xc3, 0xa9]);
    expect(Array.from(utf8("\u20ac"))).toEqual([0xe2, 0x82, 0xac]);
    expect(Array.from(utf8("\u{1f525}"))).toEqual([0xf0, 0x9f, 0x94, 0xa5]);
    expect(Array.from(utf8("\ud800"))).toEqual([0xef, 0xbf, 0xbd]);
  });

  it("utf8Strict decodes well-formed UTF-8, keeps a byte order mark and throws on anything else", () => {
    for (const text of ["", "A", "\u00e9", "\u20ac", "\u{1f525}", "\ufeff{}"])
      expect(utf8Strict(utf8(text))).toBe(text);
    expect(utf8Strict(new Uint8Array([0xef, 0xbb, 0xbf, 0x41]))).toBe("\ufeffA");
    const bad = [
      [0xc0, 0xaf], // overlong "/"
      [0xed, 0xa0, 0x80], // an encoded surrogate
      [0xe2, 0x82], // truncated
      [0xff], // never valid
      [0xf4, 0x90, 0x80, 0x80], // above U+10FFFF
    ];
    for (const b of bad) expect(() => utf8Strict(new Uint8Array(b))).toThrow(TypeError);
  });

  it("sha256 agrees with the builtin on empty, short and long inputs", () => {
    for (const text of ["", "abc", "x".repeat(100_000)]) {
      const bytes = utf8(text);
      expect(hex(sha256(bytes))).toBe(liveCrypto.createHash("sha256").update(bytes).digest("hex"));
    }
  });

  it("sha256 returns 32 bytes as a Uint8Array", () => {
    const out = sha256(new Uint8Array([1, 2, 3]));
    expect(out).toBeInstanceOf(Uint8Array);
    expect(out.length).toBe(32);
  });
});
