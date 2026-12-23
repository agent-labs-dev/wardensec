export type EvidenceClass =
  | "checkpoint"
  | "release text"
  | "parameters"
  | "rule pack"
  | "release stock"
  | "guard manifest"
  | "derived release"
  | "run history"
  | "record listing";

export interface EvidenceGap {
  readonly kind: EvidenceClass;
  readonly key: string;
}

/** Retry a read on failure without starting a new timer. The owning read keeps its existing deadline. */
export async function retryEvidence<T>(read: () => Promise<T>, retryWhen?: (result: T) => boolean): Promise<T> {
  let result: T;
  try {
    result = await read();
  } catch {
    return read();
  }
  return retryWhen?.(result) ? read() : result;
}
