import type { NameForm } from "../normalise/nameform.js";

// What a reader is told beside a name whose form is not plain: the form, in words. A `url_like` name is never shown at
// all; WITHHELD_LINK stands in its fence instead (closes I17).
export const NAME_FORM_NOTES: Readonly<Record<NameForm, string | null>> = {
  plain: null,
  confusable: "look-alike characters",
  hidden_chars: "hidden characters",
  reserved_lookalike: "lookalike of a reserved name",
  mimics_existing: "lookalike of an existing name",
  random_shaped: "random-shaped name",
  url_like: "looks like a link",
};
export const WITHHELD_LINK = "name withheld: looks like a link";
