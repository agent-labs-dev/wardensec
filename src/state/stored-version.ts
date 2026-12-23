/** Carry the version from the read that supplied the merge base. */
export async function readStoredVersion<H extends { etag: string }, T>(
  read: () => Promise<H | null | undefined>,
  decode: (held: H) => T,
): Promise<{ etag: string; value: Awaited<T> } | { etag: null; value: undefined }> {
  const held = await read();
  return held ? { etag: held.etag, value: await decode(held) } : { etag: null, value: undefined };
}

/** Supply the observed version to the conditional writer, including a proven absence. */
export function writeStoredVersion<T, U>(etag: string | null, create: () => T, replace: (etag: string) => U): T | U {
  return etag === null ? create() : replace(etag);
}

/** Use this only for a synchronous content decoder. Storage errors must propagate. */
export function storedValueOr<T>(decode: () => T, fallback: T): T {
  try {
    return decode();
  } catch {
    return fallback;
  }
}

export function writeStoredText<T, U>(
  store: { putIfAbsent(key: string, body: string): T; putIfMatch(key: string, body: string, etag: string): U },
  key: string,
  text: string,
  etag: string | null,
): T | U {
  return writeStoredVersion(
    etag,
    () => store.putIfAbsent(key, text),
    (version) => store.putIfMatch(key, text, version),
  );
}
