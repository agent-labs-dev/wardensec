import { z } from "zod";

import { maxReaderProofs, readerFields } from "./eks-reader-fields.js";

const Digest = z.string().regex(readerFields.caSha256);
const Uid = z.string().regex(readerFields.roleUid);
export const EksReaderProof = z.strictObject({
  installId: z.string().regex(readerFields.installId),
  arn: z.string().regex(readerFields.arn),
  endpoint: z.string().max(readerFields.endpoint),
  caSha256: Digest,
  accessPlan: Digest,
  roleUid: Uid,
  bindingUid: Uid,
});
export type EksReaderProof = z.infer<typeof EksReaderProof>;

export const EksReaderProofs = z
  .array(EksReaderProof)
  .max(maxReaderProofs)
  .refine(
    (rows) => new Set(rows.map(({ arn }) => arn)).size === rows.length,
    "Reader receipts must name distinct clusters",
  );
