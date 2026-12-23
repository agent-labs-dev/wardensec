import { dayInWords } from "../../notify/license.js";

// The console's one way to write a moment: "12 Sep 2026", "12 Sep 2026, 10:00 UTC", or "10:00 UTC" for today.

const DAY_MS = 86_400_000;

const clock = (ms: number): string => `${new Date(ms).toISOString().slice(11, 16)} UTC`;
const clockSeconds = (ms: number): string => `${new Date(ms).toISOString().slice(11, 19)} UTC`;

/** Format any duration once across console pages and mails: seconds under 90 s, minutes/hours above. */
export function durationWords(ms: number): string {
  if (!Number.isFinite(ms)) return "an unknown duration";
  const sec = Math.max(0, Math.round(ms / 1000));
  if (sec < 90) return `${sec} s`;
  const min = Math.round(sec / 60);
  if (min < 60) return `${min} min`;
  const hours = Math.floor(min / 60);
  const remMin = min % 60;
  if (hours < 48) return remMin === 0 ? `${hours} h` : `${hours} h ${remMin} min`;
  return `${Math.round(hours / 24)} days`;
}

export function dateWords(ms: number): string {
  return dayInWords(ms);
}

export function dateTimeWords(ms: number): string {
  if (!Number.isFinite(ms)) return "an unknown time";
  return `${dayInWords(ms)}, ${clock(ms)}`;
}

/** Text that is not a time comes back as it was, for the page to escape. */
export function isoDateTimeWords(iso: string): string {
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? dateTimeWords(ms) : iso;
}

/** Both ends of a measured interval are shown to the second. */
export function isoSecondWords(iso: string): string {
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? `${dayInWords(ms)}, ${new Date(ms).toISOString().slice(11, 19)} UTC` : iso;
}

export function isoDateWords(iso: string): string {
  const ms = Date.parse(iso);
  return Number.isFinite(ms) ? dayInWords(ms) : iso;
}

export function clockOrDateTimeWords(ms: number, nowMs: number): string {
  if (!Number.isFinite(ms)) return "an unknown time";
  const day = Math.floor(ms / DAY_MS) - Math.floor(nowMs / DAY_MS);
  if (day === 0) return `${clock(ms)} today`;
  if (day === 1) return `${clock(ms)} tomorrow`;
  return dateTimeWords(ms);
}

/** A span that has passed: "23:35 to 23:44 UTC" on the reader's day; sub-minute spans keep seconds and duration. */
export function trailWindow(from: string, to: string): string {
  const start = Date.parse(from),
    end = Date.parse(to);
  if (start === end && from === to && from.endsWith(" UTC")) return `${from} (the record gives no seconds)`;
  return end > start && end - start < 60000
    ? spanWords(start, end, null)
    : `${dateTimeWords(start)} to ${dateTimeWords(end)}`;
}

export function spanWords(fromMs: number, toMs: number, nowMs: number | null): string {
  const diff = toMs - fromMs;
  const today = (ms: number) => nowMs !== null && Math.floor(ms / DAY_MS) === Math.floor(nowMs / DAY_MS);
  const sameDay = Math.floor(fromMs / DAY_MS) === Math.floor(toMs / DAY_MS);
  if (diff > 0 && diff < 60_000) {
    const secs = Math.max(1, Math.round(diff / 1000));
    const from = today(fromMs)
      ? clockSeconds(fromMs).replace(/ UTC$/, "")
      : `${dayInWords(fromMs)}, ${clockSeconds(fromMs)}`;
    const to = sameDay ? clockSeconds(toMs) : `${dayInWords(toMs)}, ${clockSeconds(toMs)}`;
    return `${from} to ${to} (${secs} s)`;
  }
  const from = today(fromMs) ? clock(fromMs).replace(/ UTC$/, "") : dateTimeWords(fromMs);
  return `${from} to ${sameDay ? clock(toMs) : dateTimeWords(toMs)}`;
}
