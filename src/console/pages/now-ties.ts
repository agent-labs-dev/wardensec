import { markerReason } from "../../fieldpolicy/finding-value.js";
import { accountCell, escHtml } from "../../render/dashboard.js";
import type { DashboardInput } from "../../render/dashboard-types.js";
import { projectAccount, projectScope, safeResourceName } from "../../rules/evidence-view.js";
import { estate, sentenceHtml } from "../model/cases.js";
import { resourceNameWords } from "../words/finding.js";
import { refWords } from "./findings.js";

// What tells two lines on Home apart when they read the same: the resource, the account or the Region.

export interface ProblemTie {
  resourceText: string;
  resourceHtml: string;
  accountText: string;
  accountHtml: string;
  scopeText: string;
  scopeHtml: string;
  fid: string;
}

export function problemTieOf(finding: DashboardInput["findings"][number]): ProblemTie {
  const first = finding.resources[0];
  const rawName = first?.name?.trim() ?? "";
  const safeName = rawName !== "" && markerReason(rawName) === undefined ? safeResourceName(rawName, first?.type) : "";
  const resourceText = safeName !== "" && safeName === rawName ? resourceNameWords(safeName) : "";
  const resourceHtml = resourceText === "" ? "" : sentenceHtml([estate(resourceText)]);
  const acct = projectAccount(finding);
  const accountText = acct.alias === undefined ? acct.id : `${acct.alias} ${acct.id}`;
  const accountHtml = accountCell(acct);
  const { region, cluster } = projectScope(finding);
  const scopeText = [region === "global" || !region ? "all Regions" : region, cluster].filter(Boolean).join(" / ");
  return {
    resourceText,
    resourceHtml,
    accountText,
    accountHtml,
    scopeText,
    scopeHtml: escHtml(scopeText),
    fid: finding.fid,
  };
}

export function problemTieHtml(self: ProblemTie, peers: readonly ProblemTie[]): string {
  const distinct = (pick: (p: ProblemTie) => string) => new Set(peers.map(pick)).size > 1;
  const keyOf = (p: ProblemTie) => {
    const parts: string[] = [];
    if (distinct((x) => x.resourceText) && p.resourceText !== "") parts.push(p.resourceText);
    if (distinct((x) => x.accountText)) parts.push(p.accountText);
    if (distinct((x) => x.scopeText)) parts.push(p.scopeText);
    return parts.join(" · ");
  };
  const parts: string[] = [];
  if (distinct((x) => x.resourceText) && self.resourceHtml !== "") parts.push(self.resourceHtml);
  if (distinct((x) => x.accountText)) parts.push(self.accountHtml);
  if (distinct((x) => x.scopeText)) parts.push(self.scopeHtml);
  const mine = keyOf(self);
  if (parts.length === 0 || peers.filter((p) => keyOf(p) === mine).length > 1) {
    parts.push(escHtml(refWords(self.fid)));
  }
  return parts.join(" · ");
}
