// What one estate read gave: a value, or `not read: <what>`.

export type NotRead = { readonly ok: false; readonly notRead: string };
export type Read<T> = { readonly ok: true; readonly value: T } | NotRead;

/** The one shape a missing read takes. */
export const NOT_READ = /^not read: [a-z0-9][ -~]{0,160}$/;

export function read<T>(value: T): Read<T> {
  return { ok: true, value };
}

export function notRead(what: string): NotRead {
  const text = `not read: ${what}`;
  if (!NOT_READ.test(text) || /["'`\\]/.test(what)) throw new Error("a not-read reason is closed text");
  return { ok: false, notRead: text };
}
