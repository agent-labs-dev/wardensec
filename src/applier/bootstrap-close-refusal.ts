export const bootstrapCloseRecovery = {
  APPLIER_BOOTSTRAP_CLOSE_INPUTS:
    "the AWS administrator must bring the gate stack parameters into line with the adopted release",
  APPLIER_BOOTSTRAP_CLOSE_HOSTING: "the AWS administrator must restore the deploy role hosting to match the base stack",
};

export interface BootstrapCloseRefusal {
  readonly ok: false;
  readonly code: keyof typeof bootstrapCloseRecovery;
  readonly since: number;
  readonly unchanged: boolean;
  readonly inputs?: string;
  readonly configured?: "eks" | "ecs";
  readonly installation?: "eks" | "ecs";
  readonly legacy?: true;
}

export function readBootstrapCloseRefusal(
  raw: Uint8Array | string | null,
  invoked = false,
): BootstrapCloseRefusal | null {
  if (raw === null) return null;
  try {
    const decoded: unknown = JSON.parse(typeof raw === "string" ? raw : Buffer.from(raw).toString("utf8"));
    const value =
      invoked && decoded !== null && typeof decoded === "object" && "data" in decoded ? decoded.data : decoded;
    if (value === null || typeof value !== "object") return null;
    const { ok, code, since, unchanged, inputs, configured, installation, legacy, ...other } =
      value as Partial<BootstrapCloseRefusal>;
    if (
      Object.keys(other).length ||
      (inputs !== undefined && (typeof inputs !== "string" || !/^[0-9a-f]{64}$/.test(inputs)))
    )
      return null;
    if (legacy !== undefined && (legacy !== true || code !== "APPLIER_BOOTSTRAP_CLOSE_HOSTING")) return null;
    const mismatch = configured !== undefined || installation !== undefined;
    if (
      mismatch &&
      ((configured !== "eks" && configured !== "ecs") ||
        (installation !== "eks" && installation !== "ecs") ||
        configured === installation ||
        code !== "APPLIER_BOOTSTRAP_CLOSE_HOSTING")
    )
      return null;
    return ok === false &&
      typeof code === "string" &&
      Object.hasOwn(bootstrapCloseRecovery, code) &&
      typeof since === "number" &&
      Number.isSafeInteger(since) &&
      since >= 0 &&
      since <= 8_640_000_000_000_000 &&
      typeof unchanged === "boolean"
      ? {
          ok,
          code,
          since,
          unchanged,
          ...(inputs === undefined ? {} : { inputs }),
          ...(legacy === undefined ? {} : { legacy }),
          ...(configured === undefined || installation === undefined ? {} : { configured, installation }),
        }
      : null;
  } catch {
    return null;
  }
}
