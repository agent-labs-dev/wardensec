export const SIGN_IN_HELP_WORDS = Object.freeze({
  title: "Sign in to Warden",
  intro: "This page is the same for every Warden console install.",
  verify_heading: "Check you are in the right place",
  verify_body:
    "The invitation mail and setup's last screen give your console address and the sign-in address: check the address bar against them.",
  first_sign_in_heading: "First sign-in",
  first_sign_in_intro:
    "Look for “Warden console: your first sign-in”, sent by Amazon Cognito. Sign in with your e-mail address and the temporary password in that mail (valid for 7 days).",
  have_ready_heading: "Have ready",
  have_ready_items: [
    "Your temporary password from the invitation mail (valid for 7 days).",
    "A new password: at least 16 characters with uppercase, lowercase, a number, and a symbol.",
    "An authenticator app (TOTP) for multi-factor sign-in.",
    "The 27 setup words (13 setup words on earlier installs) and a passkey device for your first signature.",
  ] as const,
  locked_out_heading: "Locked out or expired temporary password",
  reissue_unused_before: "If your temporary password expired or never arrived, ask your AWS administrator to run",
  reissue_unused_cmd: "warden door reissue <your-email>",
  reissue_used_before:
    "If you already signed in and lost your password or authenticator app, ask your AWS administrator to verify your identity and run",
  reissue_used_cmd: "warden door reissue <your-email> --reset-used",
  reissue_used_after: "Your signing passkey stays separate.",
  open_console: "Open Warden console",
});
