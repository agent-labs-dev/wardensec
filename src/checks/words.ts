/** The one command that confirms AWS subscription mail from pasted links (setup's `alerts confirm`, src/setup/defend.ts). */
export const CONFIRM_COMMAND = "warden alerts confirm";

export const EMAIL_CONFIRMATION_WORDS = Object.freeze({
  confirmation: `Confirming from the mail starts delivery. For unsubscribe protection (required for Defend's confirmation address), copy the link without opening it and give it to ${CONFIRM_COMMAND} --url-file <file> with your AWS session; only an authenticated request can then unsubscribe.`,
  recovery:
    "Keep a separate, tested Notice inbox. Warden sends Pager subscription loss warnings to Notice. If its inbox gets no mail, open the scan or change check in Runs to read the warning.",
});
