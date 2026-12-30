wd_session_refusal() {
  case $(cat "$wd_run/why") in *ExpiredToken* | *RequestExpired* | *TokenRefreshRequired* | *expired*)
      wd_die SESSION_EXPIRED "The AWS session for $wd_pn expired." "" "For Identity Center, run $wd_sso; for a temporary profile, renew it with its issuer. Then repeat this command." ;; esac
  [ "$1" != INSTALLER_ASSUME ] || wd_die "$1" "$2" "$wd_run/why" "Repeat this command once the administrator has allowed the principal that aws sts get-caller-identity shows."
  wd_die "$1" "$2" "" "Check the selected AWS profile with aws sts get-caller-identity, then repeat this command."
}
