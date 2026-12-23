import { stillWaiting } from "../uninstall-words.js";

export type Print = (lines: readonly string[]) => void;
export type Say = (line: string) => void;

const MINUTE_MS = 60_000;

/** Prints a waiting line at most once a minute by `now`, however many waits ask for one. */
export function oncePerMinute(print: Print | undefined, now: () => number): Say {
  let last = Number.NEGATIVE_INFINITY;
  return (line) => {
    if (print === undefined || now() - last < MINUTE_MS) return;
    last = now();
    print([line]);
  };
}

export function withReminder<T>(print: Print | undefined, subject: () => string, work: () => Promise<T>): Promise<T> {
  if (!print) return work();
  return remindWhile(
    work,
    () => stillWaiting(subject()),
    (line) => print([line]),
  );
}

/** Runs `work`, giving `say` its waiting line once a minute; a line read after `work` ended is dropped. */
export async function remindWhile<T>(
  work: () => Promise<T>,
  line: () => string | Promise<string>,
  say: Say,
): Promise<T> {
  let running = true;
  const timer = setInterval(() => {
    void Promise.resolve()
      .then(line)
      .then(
        (text) => {
          if (running) say(text);
        },
        () => undefined,
      );
  }, MINUTE_MS);
  try {
    return await work();
  } finally {
    running = false;
    clearInterval(timer);
  }
}
