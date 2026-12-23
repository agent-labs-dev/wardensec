import type { TokHandle, VocabToken } from "./types.js";
import { VOCAB, VOCAB_FIELDS, VOCAB_SHA256, type VocabField } from "./vocab.generated.js";

// Admission to a closed per-field vocabulary.

export { VOCAB_SHA256, type VocabField };

const SETS: ReadonlyMap<string, ReadonlySet<string>> = new Map(
  VOCAB_FIELDS.map((f) => [f, new Set(VOCAB[f])] as const),
);

export function isVocabField(field: string): field is VocabField {
  return SETS.has(field);
}

export function isVocab(field: string, s: string): boolean {
  return SETS.get(field)?.has(s) === true;
}

// The side table that numbers out-of-vocabulary words (normalise/handles.ts HandleTable).
export interface TokMinter {
  token(raw: string): TokHandle;
}

export function admit(field: VocabField, raw: string, table: TokMinter): VocabToken | TokHandle {
  return isVocab(field, raw) ? (raw as VocabToken) : table.token(raw);
}
