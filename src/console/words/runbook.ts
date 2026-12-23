// The Runbooks pages' words (pages import words, they do not hold sentences).

export function findingRunbook(rule: string, template: string | undefined): string | undefined {
  if (rule === "V-018") return "R-secret-reads";
  if (rule === "V-023") return "R-registry-provenance";
  if (template === "R-14" && rule !== "V-025") return undefined;
  return template;
}

export const RUNBOOK_WORDS = Object.freeze({
  aws_reader: "Runs on the setup machine with read access to the named AWS resource.",
  kube_reader: "Runs on the setup machine with read access to the selected Kubernetes cluster.",
  kube_admin: "Runs on the setup machine as an administrator of the selected Kubernetes cluster.",
  local_reader: "Runs on the setup machine as the local operator.",
  write_warning: "Danger. Changes live resources. Confirm the target before running.",
  template: "Set the required inputs for this installation before running.",
  edge_group: "the console endpoint commands",
  analyst_session: "Runs on the setup machine with the installation’s analyst role.",
  management_session: "Runs on the setup machine as the management account administrator.",
  export_reader: "Runs on your machine with read access to the export. No AWS permissions needed.",
  title: "Runbooks",
  back: "All runbooks",
  no_finding_runbook: "No runbook yet",
  stopped_receipt: (started: string, cause: string) => `Scan started ${started}. ${cause}`,
  stopped_run: (id: string) => ({ text: "Read the stopped scan receipt", href: `/runs/${id}` }),
  stopped: { text: "Diagnose a stopped scan", href: "/runbooks/R-01#run-stopped" },
  defend_ledger: { text: "Check the Defend ledger", href: "/runbooks/defend-ledger" },
  missing_title: "No such runbook",
  missing: "This build holds no runbook with that name. The list shows every one it does.",
  absent_title: "Runbooks are not in this build",
  absent:
    "This image carries no runbooks file, so nothing can be shown here. The release notes name the runbook for each code; reinstall from the release to bring them back.",
  do_this_first: "Do this first",
  do_this_first_steps: Object.freeze([
    "Confirm the finding or self-check on the page that sent you here.",
    "Check whether the condition still holds on the latest completed run.",
    "Follow the matching section below, or take no action where it says nothing to do.",
  ] as const),
  ai_codes_summary: "Model and agent codes for signed investigation lanes",
});
