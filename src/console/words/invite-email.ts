import { DOOR_ADDRESS_MAX_CHARS } from "../../notary/door-address.js";

/** An invite's email field, for an approver and a viewer alike: its limit beside the field, and its refusal. */
export const INVITE_EMAIL_WORDS = Object.freeze({
  limit: `At most ${DOOR_ADDRESS_MAX_CHARS} characters.`,
  refused: `Check the email address: enter one plain address of at most ${DOOR_ADDRESS_MAX_CHARS} characters.`,
});
