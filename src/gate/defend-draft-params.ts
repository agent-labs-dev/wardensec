import type { Json } from "../release/canon.js";
import type { defendDerive } from "./defend-estate.js";

type Pins = Awaited<ReturnType<typeof defendDerive>>;

/**
 * Fills `parameters` with every template parameter the Defend estate owns and the caller did not set. Returns the
 * first parameter that could not be derived, with why, and stops there: a draft is never prepared without it.
 */
export function pinParameters(
  parameters: Record<string, string>,
  template: { readonly Parameters?: Record<string, Json> },
  pins: Pins,
): string | null {
  for (const name of Object.keys(template.Parameters ?? {})) {
    if (Object.hasOwn(parameters, name) || !pins.owns(name)) continue;
    const value = pins.derive(name);
    if (!value.ok) return `${name}: ${value.notRead}`;
    parameters[name] = value.value;
  }
  return null;
}
