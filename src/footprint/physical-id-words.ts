import { isWithheldId } from "../awslite/svc/physical-id.js";

export const withheldIdWords = (id: string): string | null =>
  isWithheldId(id) ? "id withheld (a presigned address)" : null;
