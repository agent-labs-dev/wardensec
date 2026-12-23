export const EKS_READER_PLAN_MAX_BYTES = 16_384;
const digest = /^[0-9a-f]{64}$/;
const uid = /^[0-9a-zA-Z][0-9a-zA-Z-]{0,127}$/;

export const readerFields = {
  installId: /^[a-z2-7]{8}$/,
  arn: /^arn:aws(?:-[a-z-]+)?:eks:[a-z0-9-]+:[0-9]{12}:cluster\/[A-Za-z0-9][A-Za-z0-9_-]{0,99}$/,
  endpoint: 300,
  caSha256: digest,
  accessPlan: digest,
  roleUid: uid,
  bindingUid: uid,
} as const;

export const maxReaderProofs = 20;
type ReaderProof = Record<keyof typeof readerFields, string>;

function isReaderProof(value: unknown): value is ReaderProof {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const row = value as Record<string, unknown>;
  return (
    Object.keys(row).length === Object.keys(readerFields).length &&
    Object.entries(readerFields).every(([key, rule]) => {
      const field = row[key];
      return (
        Object.hasOwn(row, key) &&
        typeof field === "string" &&
        (typeof rule === "number" ? field.length <= rule : rule.test(field))
      );
    })
  );
}

/** Validate the signed JSON without loading third-party code in the gate. */
export function readEksReaderProofs(value: unknown): ReaderProof[] {
  if (
    !Array.isArray(value) ||
    value.length > maxReaderProofs ||
    !value.every(isReaderProof) ||
    new Set(value.map((row) => row.arn)).size !== value.length
  )
    throw new Error("Invalid EKS reader receipts");
  return value;
}
