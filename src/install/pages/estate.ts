import { PRICES } from "../../footprint/list-prices.js";
import { LIMITS, withholdSecrets } from "../checks/index.js";
import { clip } from "../context.js";
import { ESTATE, money, ROWS } from "../copy.js";
import { CHECKS_NEEDING_AN_INSIDE_READER, type CostLine, type EstateView, NOT_A_WARDEN_DUPLICATE } from "../estate.js";
import { escapeHtml } from "./layout.js";

// The estate screen's markup (installer-v3 screen 1). Two properties are asserted by estate.test.ts rather than merely
// intended:

// A name or an identifier the estate supplied: bounded at the same size a row's evidence value is.
function name(value: string): string {
  return escapeHtml(clip(withholdSecrets(value), LIMITS.value));
}

// A sentence.
function prose(value: string): string {
  return escapeHtml(clip(withholdSecrets(value), LIMITS.copy));
}

function block(id: string, heading: string, body: string): string {
  return `<section class="estate" id="${escapeHtml(id)}"><h2>${escapeHtml(heading)}</h2>${body}</section>`;
}

function p(text: string, className?: string): string {
  return `<p${className === undefined ? "" : ` class="${escapeHtml(className)}"`}>${prose(text)}</p>`;
}

function costFigure(l: CostLine): string {
  if (l.monthlyCents === null) return escapeHtml(ESTATE.costNoFigure);
  return escapeHtml(money(l.monthlyCents));
}

function costArithmetic(l: CostLine): string {
  if (l.count === null || l.monthlyCents === null) return "";
  return `<dd class="sum">${prose(ESTATE.costArithmetic(l.unitCents, l.count, l.unit))}</dd>`;
}

// What stands behind a block's conclusion, one click away: nothing is dropped, and nothing is in the way.
function fold(label: string, parts: readonly string[]): string {
  const body = parts.join("");
  return body === "" ? "" : `<details><summary>${escapeHtml(label)}</summary>${body}</details>`;
}

function renderClusters(view: EstateView): string {
  const c = view.clusters;
  const watched = c.clusters.filter((x) => !x.home).length;
  const rows =
    c.clusters.length === 0
      ? ""
      : `<dl>${c.clusters
          .map(
            (x) =>
              `<dt>${name(x.name)}</dt><dd>${name(x.region)} · ${prose(
                x.home ? ESTATE.clusterHome : ESTATE.clusterWatched,
              )}</dd>`,
          )
          .join("")}</dl>`;
  const parts =
    c.regionsRead.length === 0 ? [] : [p(ESTATE.clustersCount(c.clusters.length, c.regionsRead.join(", "))), rows];
  if (c.regionsRead.length > 0 && c.homeName !== "" && !c.homeFound)
    parts.push(p(ESTATE.clustersHomeMissing(view.clusters.homeName, c.regionsRead[0] ?? "")));
  // A read that failed is said in the open: a shorter list must never pass for a complete one.
  if (c.failures.length > 0) parts.push(p(ESTATE.couldNotRead(c.failures)));
  const behind: string[] = [];
  if (watched > 0) behind.push(p(ESTATE.clustersInsideChecks(watched, CHECKS_NEEDING_AN_INSIDE_READER), "meta"));
  if (c.regionsRead.length > 0) behind.push(p(ESTATE.clustersCoverage(c.regionsRead, c.accountRead), "meta"));
  if (c.otherAccounts !== null) behind.push(p(ESTATE.clustersOtherAccounts(c.otherAccounts), "meta"));
  return block("estate-clusters", ESTATE.clustersHeading, parts.join("") + fold(ESTATE.clustersFold, behind));
}

function renderCost(view: EstateView): string {
  const figures = view.cost.lines
    .map((l) => {
      const tag = l.monthlyCents === null ? "" : l.measured ? ESTATE.costMeasured : ESTATE.costFromTemplates;
      return `<dt>${name(l.label)}</dt><dd class="figure">${costFigure(l)}${tag === "" ? "" : ` <span class="tag">${escapeHtml(tag)}</span>`}</dd>`;
    })
    .join("");
  const notes = view.cost.lines
    .map((l) => `<dt>${name(l.label)}</dt>${costArithmetic(l)}<dd class="why">${prose(l.note)}</dd>`)
    .join("");
  const parts = [
    `<dl class="cost">${figures}</dl>`,
    p(ESTATE.costTotal(view.cost.totalCents), "total"),
    p(ESTATE.costOmitted(view.cost.withoutFigure)),
  ];
  if (view.cost.failures.length > 0) parts.push(p(ESTATE.costUnreadable(view.cost.failures)));
  const behind = [
    `<dl>${notes}</dl>`,
    p(PRICES.source, "meta"),
    p(view.cost.endpoints.note, "meta"),
    p(ESTATE.costPlan, "meta"),
  ];
  return block("estate-cost", ESTATE.costHeading, parts.join("") + fold(ESTATE.costFold, behind));
}

function renderAuthority(view: EstateView): string {
  const counts = {
    total: view.authority.length,
    yours: view.authority.filter((a) => a.yours === true).length,
    notYours: view.authority.filter((a) => a.yours === false).length,
  };
  const rows = view.authority
    .map((a) => {
      const verdict =
        a.yours === null ? ESTATE.authorityUnknown : a.yours ? ESTATE.authorityYours : ESTATE.authorityNotYours;
      return `<dt>${name(a.who)}</dt><dd>${prose(a.forWhat)} · ${prose(verdict)}</dd>`;
    })
    .join("");
  const why = view.authority
    .map((a) => {
      const titles = a.rows.map((id) => ROWS[id].title);
      return `<dt>${name(a.who)}</dt><dd class="why">${prose(a.note)} ${prose(ESTATE.authorityFor(titles))}.</dd>`;
    })
    .join("");
  return block(
    "estate-authority",
    ESTATE.authorityHeading,
    `${p(ESTATE.authorityCount(counts))}<dl>${rows}</dl>${fold(ESTATE.authorityFold, [`<dl>${why}</dl>`])}`,
  );
}

function renderResidue(view: EstateView): string {
  const r = view.residue;
  const parts: string[] = [];
  if (r.items.length === 0) {
    parts.push(p(ESTATE.residueNone));
  } else {
    for (const item of r.items) {
      const endpoint = item.state === "duplicate" || item.state === NOT_A_WARDEN_DUPLICATE;
      const sentence = endpoint
        ? item.state === "duplicate"
          ? ESTATE.residueDuplicate(item.keeps ?? "")
          : ESTATE.residueNotDuplicate
        : ESTATE.residueState(item.state);
      parts.push(
        `<dl><dt>${name(item.what)}</dt><dd>${prose(sentence)}</dd>${
          // "leaves behind" is a stack's retained resources.
          endpoint ? "" : `<dd class="why">${prose(ESTATE.residueLeaves(item.leaves))}</dd>`
        }</dl>`,
      );
      // An item with no command is one Warden did not install: it is named and left alone, never handed a delete.
      if (item.command !== "") parts.push(`<pre>${prose(item.command)}</pre>`);
    }
    parts.push(p(ESTATE.residueWardenWillNot, "total"));
  }
  if (r.failures.length > 0) parts.push(p(ESTATE.couldNotRead(r.failures)));
  const behind = [p(ESTATE.residueLooked(r.looked), "meta"), `<pre>${prose(r.listCommand)}</pre>`];
  return block("estate-residue", ESTATE.residueHeading, parts.join("") + fold(ESTATE.residueFold, behind));
}

// Item 3 of this screen's job: say, where the person who is stuck can read it, exactly what the first sign-in trusts,
// which shorter routes were considered, and why each was refused.
function renderSignIn(view: EstateView): string {
  return block(
    "estate-sign-in",
    ESTATE.signInHeading,
    `${p(ESTATE.signInWhere(view.account))}${fold(ESTATE.signInFold, [
      p(ESTATE.signInTrusts),
      `<ul><li>${prose(ESTATE.signInRefusedOutput)}</li><li>${prose(
        ESTATE.signInRefusedEmail,
      )}</li><li>${prose(ESTATE.signInRefusedParameter)}</li></ul>`,
      p(ESTATE.signInWatched(view.edgeStackName)),
      p(ESTATE.signInFallback(view.edgeStackName)),
    ])}`,
  );
}

export function renderEstate(view: EstateView): string {
  return [
    `<section class="estate lead"><h2>${escapeHtml(ESTATE.heading)}</h2>${p(
      ESTATE.intro(view.account, view.region),
    )}</section>`,
    renderClusters(view),
    renderCost(view),
    renderAuthority(view),
    renderResidue(view),
    renderSignIn(view),
  ].join("");
}
