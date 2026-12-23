import type { z } from "zod";
import {
  type ConfigMapValues,
  ExitCode,
  type FieldPath,
  Fingerprint,
  type LoadedConfig,
  SecretMissingError,
  WardenError,
} from "../model/index.js";
import { type Detector, type DetectorPack, detect, detectorsFor } from "./detectors.js";
import { type Keyring, keyringFromSecrets } from "./hmac.js";

// The code-level field policy (stage 3): a content-bearing value is processed in memory and only `{field, detector,
// hmac}` leaves this module — never the value, never the matched token, never a length.

export type ConfigMapValuesMode = z.infer<typeof ConfigMapValues>;

// ConfigMap data is capped at 1 MiB by the API server; scanning stops there for any value.
export const MAX_SCAN_CHARS = 1 << 20;

export class FieldPolicyError extends WardenError {
  readonly field: FieldPath;
  constructor(field: FieldPath, cause: unknown) {
    super("FIELD_POLICY", ExitCode.PARTIAL, `field policy failed at ${field}`, { cause });
    this.field = field;
  }
}

export interface FieldPolicyOptions {
  keyring: Keyring;
  packs?: readonly DetectorPack[];
  configmapValues?: ConfigMapValuesMode;
  // Test seam: overrides the enabled detector list.
  detectors?: readonly Detector[];
}

export interface ScanInput {
  field: FieldPath;
  value: unknown;
  hint?: string;
}

export interface ConfigMapReduction {
  mode: ConfigMapValuesMode;
  // Sorted keys; the index of a key is the `material.data[i]` / `material.binary_data[i]` path of its fingerprint.
  // Empty when off.
  keys: string[];
  binary_keys: string[];
  key_count: number;
  binary_key_count: number;
  fingerprints: Record<FieldPath, Fingerprint>;
}

export class FieldPolicy {
  readonly keyring: Keyring;
  readonly packs: readonly DetectorPack[];
  readonly configmapValues: ConfigMapValuesMode;
  readonly detectors: readonly Detector[];

  constructor(o: FieldPolicyOptions) {
    this.keyring = o.keyring;
    this.packs = o.packs ?? ["core"];
    this.configmapValues = o.configmapValues ?? "scan-values";
    this.detectors = o.detectors ?? detectorsFor(this.packs);
  }

  // Boot wiring: the persistent fingerprint key from the scanner secret files, packs and ConfigMap mode from policy.
  static fromLoaded(loaded: LoadedConfig): FieldPolicy {
    if (loaded.secrets === undefined) throw new SecretMissingError("fingerprint_hmac_key");
    return new FieldPolicy({
      keyring: keyringFromSecrets(loaded.secrets),
      packs: loaded.policy.detectors.packs,
      configmapValues: loaded.policy.kubernetes.configmap_values,
    });
  }

  // One field: the first matching detector and the keyed hash of what it matched, or nothing.
  scan(field: FieldPath, value: unknown, hint?: string): Fingerprint | undefined {
    if (typeof value !== "string" || value.length === 0) return undefined;
    const text = value.length > MAX_SCAN_CHARS ? value.slice(0, MAX_SCAN_CHARS) : value;
    let hit: ReturnType<typeof detect>;
    try {
      hit = detect(text, { hint }, this.detectors);
    } catch (e) {
      throw new FieldPolicyError(field, e);
    }
    if (hit === undefined) return undefined;
    return Fingerprint.parse({ detector: hit.detector, hmac: this.keyring.hash(hit.token) });
  }

  scanAll(inputs: Iterable<ScanInput>): Record<FieldPath, Fingerprint> {
    const out: Record<FieldPath, Fingerprint> = {};
    for (const i of inputs) {
      const fp = this.scan(i.field, i.value, i.hint);
      if (fp !== undefined) out[i.field] = fp;
    }
    return out;
  }

  // ConfigMap data under kubernetes.configmap_values: off = counts only; names-only = keys; scan-values = keys +
  // fingerprints. Keys are untrusted strings for the caller to hand to the side table; values never surface.
  configMap(data: Record<string, string> | undefined, binaryData?: Record<string, string>): ConfigMapReduction {
    const mode = this.configmapValues;
    const keys = Object.keys(data ?? {}).sort();
    const binaryKeys = Object.keys(binaryData ?? {}).sort();
    const out: ConfigMapReduction = {
      mode,
      keys: mode === "off" ? [] : keys,
      binary_keys: mode === "off" ? [] : binaryKeys,
      key_count: keys.length,
      binary_key_count: binaryKeys.length,
      fingerprints: {},
    };
    if (mode !== "scan-values") return out;
    keys.forEach((k, i) => {
      const fp = this.scan(`material.data[${i}]`, data?.[k], k);
      if (fp !== undefined) out.fingerprints[`material.data[${i}]`] = fp;
    });
    binaryKeys.forEach((k, i) => {
      const raw = binaryData?.[k];
      const decoded = raw === undefined ? undefined : Buffer.from(raw, "base64").toString("utf8");
      const fp = this.scan(`material.binary_data[${i}]`, decoded, k);
      if (fp !== undefined) out.fingerprints[`material.binary_data[${i}]`] = fp;
    });
    return out;
  }
}
