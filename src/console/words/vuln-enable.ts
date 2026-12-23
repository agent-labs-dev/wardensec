import { SBOM_WRITE_SCOPE } from "../../model/sbom-words.js";

// What to enable in AWS: the words of each option.

import type { EnableOption } from "../model/vulns.js";

const fmt = (n: number): string => Math.max(0, Math.trunc(n)).toLocaleString("en-US");
const plural = (n: number, one: string, many: string): string => `${fmt(n)} ${n === 1 ? one : many}`;

export interface OptionWords {
  /** "Turn on Inspector for ECR". */
  readonly verb: string;
  /** What `covers` counts. */
  readonly noun: readonly [string, string];
  /** What it adds for software the page could not read before. */
  readonly adds: string;
  /** AWS's own steps, as text. */
  readonly steps: string;
}

export const OPTION_WORDS: Readonly<Record<EnableOption, OptionWords>> = Object.freeze({
  inspector_ec2: {
    verb: "Turn on Inspector for EC2",
    noun: ["instance", "instances"],
    adds: "Lists the packages on instances that have no Systems Manager agent, with their fixed versions.",
    steps:
      "In the Amazon Inspector console, open Account management, choose the account, and activate scanning for Amazon EC2. In an organization, the Inspector administrator can activate it for members.",
  },
  inspector_ecr: {
    verb: "Turn on Inspector for ECR",
    noun: ["image", "images"],
    adds: "Scans the software inside container images, not only their operating system packages.",
    steps:
      "In the Amazon Inspector console, open Account management, choose the account, and activate scanning for Amazon ECR. Then, in Amazon ECR, set the registry's scanning configuration to enhanced scanning.",
  },
  inspector_lambda: {
    verb: "Turn on Inspector for Lambda",
    noun: ["function", "functions"],
    adds: "Lists the libraries inside Lambda packages and layers.",
    steps:
      "In the Amazon Inspector console, open Account management, choose the account, and activate scanning for AWS Lambda standard scanning.",
  },
  inspector_lambda_code: {
    verb: "Turn on Inspector code scanning for Lambda",
    noun: ["function", "functions"],
    adds: "Also reads your own function code for flaws such as injection. Warden never reads the code; Inspector reports the finding.",
    steps:
      "In the Amazon Inspector console, open Account management, choose the account, and activate AWS Lambda code scanning.",
  },
  ecr_basic: {
    verb: "Turn on basic scanning in ECR",
    noun: ["image", "images"],
    adds: "Finds operating system package flaws in images when Inspector is off. It runs when an image is pushed, or by hand.",
    steps:
      "In Amazon ECR, open the registry's private registry settings, choose scanning configuration, and select basic scanning with scan on push.",
  },
  ssm_dhmc: {
    verb: "Turn on Default Host Management Configuration",
    noun: ["instance", "instances"],
    adds: 'Lets Systems Manager manage every instance in the account, so Warden can read its package list and answer "not affected" for operating system packages.',
    steps:
      "In AWS Systems Manager, open Fleet Manager, then Account management, then Configure Default Host Management Configuration, and choose the default role.",
  },
  pull_through: {
    verb: "Add an ECR pull-through cache",
    noun: ["image", "images"],
    adds: "Images pulled from a public registry go through your ECR, where Inspector scans them. Today they are not scanned.",
    steps:
      "In Amazon ECR, open pull through cache settings, add a rule for the public registry, and change the workloads to pull through the cache's address.",
  },
  sbom_export: {
    verb: "Turn on the software list export",
    noun: ["image or function", "images and functions"],
    adds: "Gives same-day package matches and version answers for containers and Lambda, from Inspector's own software lists.",
    steps:
      "In Settings, Watching, turn on Software lists from Inspector. A passkey signs the change; Warden then installs the export function in the account that administers Inspector.",
  },
  fetch_mode: {
    verb: "Fetch advisories more often",
    noun: ["install", "installs"],
    adds: "Learns of new flaws within minutes instead of hours.",
    steps:
      "In Settings, Watching, choose Live, every 15 minutes, under Advisory knowledge. A passkey signs the change.",
  },
});

export const ENABLE_WORDS = Object.freeze({
  covers: (n: number, noun: readonly [string, string], running: number | null): string =>
    `covers ${plural(n, noun[0], noun[1])}${running === null ? "" : `, ${fmt(running)} of them running`}`,
  first_then: (first: string, then: string): string => `${first} for the first scans, then ${then} a month`,
  monthly_only: (m: string): string => `${m} a month`,
  no_charge: "no charge from AWS for this",
  volume: "priced by what is stored, which depends on the images you pull",
  verify: "AWS's price list is the measure; prices differ by region.",
  how: "AWS's steps",
  nothing_on: "Warden turns none of these on.",
  /** "about USD 21", or "under USD 1" where it rounds to nothing. */
  usd: (n: number): string => (n < 0.5 ? "under USD 1" : `about USD ${fmt(Math.round(n))}`),
});

export const SBOM_EXPORT_AWS_EFFECT = `When enabled, Inspector can export to any hub-account bucket whose bucket and key policies admit it. ${SBOM_WRITE_SCOPE}`;
