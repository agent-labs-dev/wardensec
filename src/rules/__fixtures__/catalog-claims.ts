import { sha256Hex } from "../../model/index.js";
import { type CatalogEntry, catalogClaimFields } from "../catalog.js";

const sentences = new Intl.Segmenter("en", { granularity: "sentence" });

export function catalogClaims(row: CatalogEntry): { id: string; field: string; text: string }[] {
  return Object.entries(catalogClaimFields(row)).flatMap(([field, prose]) =>
    prose.split(/\r?\n/).flatMap((line) =>
      Array.from(sentences.segment(line), ({ segment }) => {
        const text = segment.trim();
        const hash = Buffer.from(sha256Hex(text.toLowerCase().replace(/\s+/gu, " ")), "hex")
          .subarray(0, 12)
          .toString("base64url");
        return { field, text, id: `${field}@${hash}` };
      }),
    ),
  );
}
