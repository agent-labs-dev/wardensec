import { escHtml } from "../../render/dashboard.js";
import type { SetupRow } from "../setup.js";
import { INSTALL_PAGE, SETUP_WORDS } from "../words/install.js";

// The console's own view of its setup, one row per fact setup.ts checks.

export function consoleSetupHtml(rows: readonly SetupRow[], hosting?: "ecs", signOutIntent?: string): string {
  const done = rows.filter((r) => r.ok).length;
  const waiting = rows.filter((r) => r.waiting === true).length;
  const cells = rows
    .map((r) => {
      const state = r.ok
        ? '<span class="pill ok">in place</span>'
        : r.waiting === true
          ? `<span class="pill">${escHtml(SETUP_WORDS.waiting)}</span>`
          : '<span class="pill warn">needs you</span>';
      const link =
        r.link === undefined
          ? ""
          : r.link.href === "/signout"
            ? ` <form class="signout-inline" method="post" action="/signout"><input type="hidden" name="intent" value="${escHtml(signOutIntent ?? "")}"><button type="submit">${escHtml(r.link.label)}</button></form>`
            : ` <a href="${escHtml(r.link.href)}">${escHtml(r.link.label)}</a>`;
      return `<tr data-row="${escHtml(r.id)}"><th scope="row">${escHtml(r.title)}</th><td>${state}</td><td>${escHtml(r.text)}${link}</td></tr>`;
    })
    .join("");
  // "from inside the cluster it runs in", not "from inside the cluster": this console checks one cluster's worth of its
  // own setup, and the estate has more clusters than that.
  return `<h3>This console</h3><p class="lede" data-console-setup>${escHtml(INSTALL_PAGE.console_lede(done, rows.length, waiting, hosting))} <a href="/settings#w-clusters">Settings › Watching › Clusters</a>.</p><div class="scroll"><table data-console-setup><thead><tr><th>Check</th><th>State</th><th>What the console found</th></tr></thead><tbody>${cells}</tbody></table></div>`;
}
