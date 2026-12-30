import { z } from "zod";
import { normaliseName } from "../launch/dns.js";
import { CONSOLE_CERTIFICATE_LIMIT, CONSOLE_HOSTNAME_MAX_CHARS, consoleHostnameFor } from "../model/hostnames.js";

// The zone answer's own rule, read by every place that takes a typed zone.

const ZONE_MAX_CHARS = CONSOLE_HOSTNAME_MAX_CHARS - consoleHostnameFor("").length;
const ZONE_LENGTH_MESSAGE = `Use at most ${ZONE_MAX_CHARS} characters for the zone. ${CONSOLE_CERTIFICATE_LIMIT}`;
export const ZoneName = z
  .string()
  .regex(
    /^(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))+$/,
    "expected a DNS name like wardensec.example.com",
  )
  .max(ZONE_MAX_CHARS, ZONE_LENGTH_MESSAGE);

export function zoneLengthIssue(zone: unknown): string | undefined {
  return typeof zone === "string" && zone.length > ZONE_MAX_CHARS ? ZONE_LENGTH_MESSAGE : undefined;
}

/** Why a zone, already normalized, is not one Warden can use. */
export function zoneIssue(zone: string): string | undefined {
  return ZoneName.safeParse(zone).error?.issues[0]?.message;
}

/**
 * The value kept when an answer is typed again: the later one, except that a malformed zone stays, so the check that
 * follows refuses it. Both values are as typed, not yet normalized.
 */
export function laterAnswer(key: string, typed: unknown, next: string): string {
  return key === "zone" && typeof typed === "string" && zoneIssue(normaliseName(typed)) !== undefined ? typed : next;
}
