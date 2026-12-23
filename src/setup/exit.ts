// sockets the post-genesis reads leave open never hold a finished command; it exits once its output is written.

export interface ExitStream {
  readonly writableLength: number;
  readonly writableNeedDrain: boolean;
  once(event: "drain", listener: () => void): unknown;
  write(chunk: string, done: () => void): unknown;
}

/** How long a stream that will not drain may hold the exit. */
export const DRAIN_BOUND_MS = 10_000;

export async function exitWhenWritten(
  code: number,
  o: { streams: readonly ExitStream[]; exit: (code: number) => void; boundMs?: number },
): Promise<void> {
  const drained = o.streams.map((s) =>
    s.writableLength === 0
      ? Promise.resolve()
      : new Promise<void>((r) => (s.writableNeedDrain ? s.once("drain", r) : s.write("", r))),
  );
  await Promise.race([
    Promise.all(drained),
    new Promise<void>((r) => setTimeout(r, o.boundMs ?? DRAIN_BOUND_MS).unref()),
  ]);
  o.exit(code);
}
