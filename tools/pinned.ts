/** A printed release command, pinned, as a pattern for any release. */
export const PINNED = (verb: string): string =>
  `warden --root-sha256=(?:[0-9a-f]{64}|<root-sha256>) ${verb} --to (?:v[0-9a-z.-]+|<release>)`;

const literal = (text: string): string => text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");

/** `verb` pinned, then exactly `rest`. */
export const pinned = (verb: string, rest = ""): RegExp => new RegExp(`${PINNED(verb)}${literal(rest)}`);

/** A line minus its pinned commands: the rest must fit the terminal; a command never breaks. */
export const outsideCommands = (line: string): string => line.replace(/warden --root-sha256=[^`]*/g, "");
