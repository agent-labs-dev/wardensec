import { cognitoRequestResources, cognitoResource, cognitoTitles } from "../rules/shared/request-titles.js";
import type { CheckCopy } from "./templates.js";

// V-020a's copy: every resource noun comes from the service-authorization map beside its titles.
export const cognitoCopy = (
  prOnly: (text: string) => string,
  incident: (text: string) => string,
): Readonly<Record<string, CheckCopy>> => ({
  [`V-020a::${cognitoTitles.ADMIN_CREATED}`]: {
    label: `customer accounts were created by hand in the ${cognitoResource("cognito-idp:AdminCreateUser")}`,
    what: `Accounts were created directly in the ${cognitoResource("cognito-idp:AdminCreateUser")} outside sign-up.`,
    why: "A permanent password makes an unexpected account usable.",
    fix: "Have the pool owner disable the accounts without deleting their authentication history. Confirm who created them; if nobody can explain the calls, treat the caller’s credentials as stolen.",
    agent: incident(
      "Do not change the live pool. List the cited creation calls in time order with the principal and the network they came from, say whether the deploy pipeline or a support tool could plausibly have made them, and open a pull request in the infrastructure code that owns the pool that records the created accounts for the owning team to disable and, if the principal cannot be accounted for, sets its access keys Inactive with a backup of its definition beside the change.",
    ),
  },
  [`V-020a::${cognitoTitles.POOL_LISTED}`]: {
    label: `one identity paged through the ${cognitoResource("cognito-idp:ListUsers")} at volume`,
    what: `One principal listed ${cognitoResource("cognito-idp:ListUsers")} users at volume.`,
    why: "A hundred listing calls from one source can expose the customer list.",
    fix: "Identify the caller and what happened to the returned pages. If nobody can account for them, follow the incident runbook for possible loss of customer data.",
    agent: incident(
      "Do not change the live pool. List the cited calls in time order with the principal and the network they came from, say whether a known support tool made them, and open a pull request in the infrastructure code that owns the principal that narrows its permissions on the pool to what the tool needs, with a body that names what listed the users and why.",
    ),
  },
  [`V-020a::${cognitoTitles.SIGNUP_BURST}`]: {
    label: `many sign-ups to the ${cognitoResource("cognito-idp:SignUp")} came from one network`,
    what: `The ${cognitoResource("cognito-idp:SignUp")} saw a burst of successful sign-ups from one network.`,
    why: "A script could be seeding accounts or guessing names.",
    fix: "Inspect sign-up protection and app client settings. In the owning code, add advanced security or a captcha to sign-up, then review accounts created in the burst.",
    agent: prOnly(
      "Open a pull request in the infrastructure code that owns the user pool that enables the pool's sign-up protection (advanced security in enforced mode, or a pre-sign-up trigger that rate limits by network), and say in the body how many sign-ups the burst made and how many were refused. Do not edit the live pool.",
    ),
  },
  [`V-020a::${cognitoTitles.POOL_CONFIG_CHANGED}`]: {
    label: `the ${cognitoResource("cognito-idp:UpdateUserPool")} or one of its ${cognitoRequestResources["cognito-idp:UpdateUserPoolClient"].target}s changed`,
    what: `A principal outside the deploy pipeline changed the ${cognitoResource("cognito-idp:UpdateUserPool")} or an ${cognitoRequestResources["cognito-idp:UpdateUserPoolClient"].target}.`,
    why: "The change can affect who can sign in.",
    fix: "Compare the live pool and clients with their owning code. Confirm the caller; revert an unauthorized change through that code and remove any unrecognized client there.",
    agent: prOnly(
      "Open a pull request in the infrastructure code that owns the user pool that restores the pool and app-client configuration the code declares, removing any app client the code does not define, and say in the body which cited call changed what. Do not edit the live pool.",
    ),
  },
  [`V-020a::${cognitoTitles.RULE}`]: {
    label: `activity was recorded on the ${cognitoResource("cognito-idp:AdminCreateUser")}`,
    why: "The user pool is the customers' console endpoint.",
    fix: "Read the cited events and decide pipeline, support tool or intruder before changing anything.",
    agent: incident("Do not change the live pool. List the cited events in time order and say what they did."),
  },
});
