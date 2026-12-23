export type SignInMilestone = "invitation_sent" | "invitation_mail" | "console_ready" | "pre_sign_in";

/**
 * The one verified milestone when console sign-in works: once setup prints that the console
 * is ready to open. Shared by setup output, the Cognito invitation e-mail, and console
 * pre-sign-in copy so none of those surfaces contradict each other.
 */
export const SIGN_IN_MILESTONE_CLAUSE = "once setup prints that the console is ready to open";

export function signInReadyWords(milestone: SignInMilestone): string {
  switch (milestone) {
    case "invitation_sent":
      return `Sign in with it ${SIGN_IN_MILESTONE_CLAUSE}.`;
    case "invitation_mail":
      return `Sign in at the console address above ${SIGN_IN_MILESTONE_CLAUSE}.`;
    case "console_ready":
      return "The console is ready to open. Sign in now.";
    case "pre_sign_in":
      return `Sign-in works ${SIGN_IN_MILESTONE_CLAUSE}.`;
  }
}
