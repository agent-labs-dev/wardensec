import {
  REFUSED_SIGN_IN_MANY,
  REFUSED_SIGN_IN_REPEATED,
  REFUSED_TITLES,
  requestTitles,
  SIGN_IN_OUTCOME_UNKNOWN,
} from "../rules/shared/request-titles.js";

const labels = {
  GPU_LAUNCH_NEW: "an accelerated instance request was refused",
  FLEET_REQUEST_NEW: "a fleet capacity request was refused",
  ML_COMPUTE_NEW: "a machine learning compute request was refused",
  MODEL_ACCESS_NEW: "a foundation model access request was refused",
  MAIL_SENDING_NEW: "a mail configuration request was refused",
  AI_CONTROLS_REMOVED: "a request to remove a model control was refused",
};

const why: Readonly<Record<string, string>> = {
  "V-022": `One refused sign-in for a user is graded low; ${REFUSED_SIGN_IN_REPEATED} to ${REFUSED_SIGN_IN_MANY - 1} refusals for the same user in the window are medium, and ${REFUSED_SIGN_IN_MANY} or more are high, because repeated refusals suggest password guessing.`,
};

export function requestCopy(prOnly: string) {
  const entries = [
    ...Object.entries(requestTitles).map(([id, title]) => [id, title, title.toLowerCase()]),
    ...Object.entries(labels).map(([code, label]) => ["V-026", REFUSED_TITLES[code as keyof typeof labels], label]),
  ];
  const unknown = {
    label: "the trail did not record an IAM user console sign-in outcome",
    what: "The cited sign-in records do not establish a successful sign-in.",
  };
  return Object.fromEntries([
    [`V-022::${SIGN_IN_OUTCOME_UNKNOWN}`, unknown],
    ...entries.map(([id, title, label]) => [
      `${id}::${title}`,
      {
        label,
        what: `${title}. See the cited calls for the service response to each request.`,
        why:
          why[id ?? ""] ??
          "A refused request can reveal unexpected use of a principal or a workload configured with the wrong permissions.",
        fix: "Identify the caller and confirm the requests were intended. Review successful calls from the same session.",
        agent: `Trace the cited calls to their principal and review the intended permissions before proposing any changes. ${prOnly}`,
      },
    ]),
  ]);
}
