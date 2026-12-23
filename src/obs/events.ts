// The closed log event catalogue. A name is fixed text chosen here, so a message can never carry an estate string, a
// secret or a format directive.

export const LOG_EVENTS = Object.freeze([
  // The scheduler and the run.
  "run.tick.skipped",
  "run.tick.due",
  // no AWS answer carried a time at boot, so the run keeps the node's clock (src/run/self.ts readRunTime).
  "run.clock.local",
  // The cadence (src/run/tick.ts): each tick at its mark, and each TICK_SKIPPED or SWEEP_OVERRUN it raised.
  "cadence.tick",
  "cadence.signal",
  "run.step.finished",
  "run.step.breached",
  "run.step.degraded",
  "run.step.failed",
  "run.summary",
  "process.loop.drained",
  "process.unhandled",
  "process.failed",
  "config.invalid",
  "config.warning",

  // Sessions into the estate.
  "aws.session.hub",
  "aws.session.spoke",
  "aws.session.spoke_failed",

  // Scope and collection.
  "scope.planned",
  "scope.abandoned",
  "collect.state.read",
  "collect.budget.reserved",
  "collect.cells.unbuilt",
  "collect.deadline.in_flight",
  "collect.pages.unkinded",
  "collect.api.failed",
  "collect.item.rejected",
  "collect.totals",
  "collect.events.read",
  // A change check a tick started: its one read of the lane's objects, or that it could read none (collect.ts).
  "collect.lane.read",
  "collect.lane.unread",
  "collect.cluster.read",
  "collect.ec2.pin_refused",
  "collect.eks_audit.incomplete",
  "collect.eks_audit.narrowed",
  "collect.flowlogs.incomplete",
  "collect.flowlogs.over_share",
  "collect.orgs.mode_stale",
  "collect.s3.account_pab_unread",
  "cluster.preflight",

  // Normalise, diff, graph, rules, investigation and the model.
  "normalise.totals",
  "normalise.schema.rejected",
  "canary.lane",
  "diff.started",
  "diff.totals",
  "graph.finished",
  "rules.totals",
  // the principals' privilege tiers could not be worked out (the cases step then reads none).
  "rules.tiers_unread",
  "freeze.sealed",
  "freeze.breach",
  "checkpoint.written",
  "checkpoint.failed",
  // the per-run rule summary persist writes beside the manifest, and a write of it that failed.
  "rules.summary.written",
  "rules.summary.failed",
  // the first run under a field table upgraded the written rules, or could not read whether it had.
  "rules.custom.upgrade",
  "rules.custom.upgrade_unread",
  "rules.custom.lane_hits",
  // the adopted vendor pack was loaded or refused (a closed code), or its stocked source could not be read.
  "rules.pack",
  "rules.pack.unread",
  // the ticks' refreshed records a log run laid over the held snapshot, or could not read.
  "tick.overlay.read",
  "tick.overlay.unread",
  "learn.finished",
  "learn.failed",
  "investigate.finished",
  "investigate.store_refused",
  "cases.finished",
  "cases.plan_write_failed",
  "cases.failed",
  // the previous run's case index that could not be read, this run's index and the console's live snapshot.
  "cases.prior_unread",
  "cases.index_failed",
  // a run whose cases were not published after its ledger write, with the reason; and a later run that published
  // the case pointer such a run held.
  "cases.publication_held",
  "cases.publication_recovered",
  "cases.readback_failed",
  // a blast-radius simulator call or the sweep cache that could not be read or written.
  "cases.blast_unread",
  // an access-entry target a V-012 finding could not pin, by the closed check that refused it and its count.
  "cases.entry_refused",
  "live.snapshot.written",
  "live.snapshot.refused",
  "live.snapshot.failed",
  // a log run's cases written into the full snapshot, or why not (no full snapshot, unreadable, conflict).
  "live.snapshot.merged",
  "agents.finished",
  "agents.skipped",
  "agents.tripped",
  "agents.ledger.unread",
  "agents.grant.unread",
  "agents.no_access",
  "agents.write_failed",
  "agents.failed",
  "agents.prior.unread",
  "agents.route_proof",
  "agents.call_denied",
  "model.off",
  "model.ledger.unread",
  "model.prices.unread",
  "asn.table.unread",
  "model.finished",
  "model.failed",
  "model.cache.stale",
  "model.rung.recovered",
  "model.rung.refused",
  "model.answer.truncated",
  "model.answer.filtered",
  "model.batch.split",

  // Self check.
  "selfcheck.preflight",
  "selfcheck.finished",
  "selfcheck.egress.closed",
  "selfcheck.egress.open",
  "selfcheck.fingerprints.absent",

  // The baseline, the run chain and runs that died.
  "baseline.selected",
  "baseline.unparsed",
  "baseline.history.read",
  "baseline.log_boards.read",
  "baseline.image.unknown",
  "baseline.ledger.unreadable",
  "baseline.resident.unavailable",
  "chain.unverified",
  "died.found",
  "died.in_flight",
  "died.unledgered",
  "died.marker.unreadable",
  "died.markers.truncated",
  "died.listing.unreadable",
  "died.jobs.unreadable",
  "died.record.unwritten",
  "died.sweep.unavailable",
  "deadman.read",
  // Defend's proof every run (src/run/defend-checks.ts): counts and closed words only.
  "selfcheck.defend",
  "selfcheck.defend.unread",
  "selfcheck.defend.failed",
  // the sweep's lane checks (src/run/lane-checks.ts): counts and closed words only.
  "selfcheck.lane",
  "selfcheck.lane.unread",
  "selfcheck.lane.failed",
  // the sweep's install inventory (src/run/footprint-step.ts): counts and closed words only.
  "footprint.written",
  "footprint.unread",
  "footprint.failed",
  // the vulnerability chain (src/run/steps/vulns.ts): counts and closed words only.
  "vulns.matched",
  "vulns.knowledge.unread",
  "vulns.state.unread",
  "vulns.state.unwritten",
  // the scanner's sources in the sweep (src/run/vuln-sources.ts) and the tick's re-match (src/run/tick-vulns.ts).
  "vulns.sources.read",
  "vulns.sources.unread",
  "vulns.tick.matched",
  "vulns.tick.unread",
  "vulns.tick.filed",

  // Ledgers the scanner reads: console credentials, console decisions, the decision witness.
  "ledger.heads.read",
  "ledger.head.repair_failed",
  "ledger.credentials.read",
  "ledger.credentials.unreadable",
  "ledger.credentials.unverified",
  "ledger.decisions.read",
  "ledger.decisions.unreadable",
  "ledger.decisions.unverified",
  "ledger.witness.reconciled",
  "ledger.witness.unreadable",
  "ledger.witness.truncated",
  "policy.quorum.short",

  // The run-request gate.
  "gate.runs.unreadable",
  "gate.runs.truncated",
  "gate.credentials.unreadable",
  "gate.requests.unlisted",
  "gate.requests.truncated",
  "gate.requests.uncounted",
  "gate.requests.unverified",
  "gate.request.unreadable",
  "gate.request.untaken",
  "gate.verdict.unreadable",
  "gate.verdict.unwritten",
  "gate.marker.unwritten",
  "gate.schedule",
  "gate.schedule.unread",

  // Render, the dashboard, persist and push.
  "render.digest.built",
  "render.digest.refused",
  "render.failure.refused",
  "dashboard.rendered",
  "dashboard.unbuilt",
  "dashboard.account_reads.unbuilt",
  "dashboard.history.unreadable",
  "dashboard.sweep.elided",
  "persist.finished",
  "persist.step.failed",
  "persist.history.unreadable",
  "persist.dashboard.failed",
  "persist.dashboard.account_reads_failed",
  "persist.ledger.failed",
  "persist.post.failed",
  "push.unconfigured",
  "push.quiet",
  "push.notify.refused",
  "push.notify.undelivered",
  "push.mail",
  "push.slack",
  "push.webhook",
  "push.delivery",
  "state.object.written",
  "state.key.unexpected",
  "state.objects.checked",
  "state.objects.unreadable",
  "state.held.read",
  "state.trusted.read",
  "state.trusted.unversioned",

  // The sink.
  "sink.unassembled",
  "sink.preflight",
  "sink.preflight.unavailable",
  "sink.identity.mismatch",
  "sink.digest.refused",
  "sink.thread.posted",
  "sink.completion.sent",
  "sink.completion.refused",
  "sink.completion.walled",

  // The console.
  "console.listening",
  "console.request",
  "console.request.unverified",
  "console.request.crashed",
  "console.route.failed",
  "console.route.unformed",
  "console.read.failed",
  "console.download",
  "console.edge.read",
  "console.intent_key",
  "console.decision.recorded",
  "console.decision.unrecorded",
  "console.passkey.recorded",
  "console.passkey.unrecorded",
  "console.run_request.recorded",
  "console.run_request.unrecorded",
  "console.defend.plan_refused",
  "console.secret.pending",
  "console.secret.replaced",
  "console.secret.unwritten",
  "console.secret.value_unwritten",
  "suppress.drafted",
  "suppress.renewed",
  "genesis.draft.refused",
  "genesis.draft.unchecked",
  "authority.decide.unreached",
  "setup.request",
  "setup.request.cross_site",
  "setup.request.failed",

  // The egress proxy. The signer is a function that logs nothing.
  "egress.allowed",
  "egress.refused",
  "egress.listening",

  // Authority: the notary and the fold.
  "authority.record.landed",
  "authority.record.refused",
  // the door address that came with a landed record, stored or not (kind and outcome only, never the address).
  "authority.door.stored",
  "authority.fold",

  // The install gate's Lambda functions: one line per invocation, through obsLine, with the
  // function, the operation and the answer's code only.
  "install_gate.answered",
  "install_gate.refused",
  "install_gate.kube_ownership",
  // A reconcile reset a derived parameter someone else changed (GATE_DRIFT): the parameter's name, closed.
  "install_gate.drift",
  "install_gate.param_not_read",
  "install_gate.bootstrap_close_failed",
  "install_gate.bootstrap_expiry_notice_failed",
  "install_gate.bootstrap_expiry_notice_skipped",
  "install_gate.sweep_refused",
  // a reconcile still found signed wardensec-base values waiting on the administrator; fixed words only.
  "install_gate.base_admin_pending",
  // the deploy window stayed attached with no live lease past its hour: the marked stacks in progress or not read,
  // by name and Region, or that none is and the detach is failing.
  "install_gate.deploy_window_stale",
  // a bell ring could not read or set a deployed stack's stack policy: each such stack by its family and Region.
  "install_gate.stack_policy_failed",
  // a function's catch-all answered: the stage, the error's class and its AWS code and status, closed.
  "install_gate.fold_failed",
  // a GATE_FOLD_DEGRADED over a fold that answered: its closed cause and the commitment sha256 prints.
  "install_gate.fold_degraded",

  // The event lane worker: one replica holding the lease, a line per cycle, counts only.
  "lane.baseline.unreadable",
  "lane.started",
  "lane.lease.waiting",
  "lane.lease.held",
  "lane.lease.lost",
  "lane.cycle.prepare_failed",
  "lane.cycle.failing",
  "lane.cycle.recovered",
  "lane.cycle.startup",
  "lane.cycle.finished",
  "lane.window.lost",
  "lane.window.evicted",
  "lane.custom.skipped",
  "lane.custom.refused",
  "lane.custom.failed",
  "lane.custom.unreadable",
  "lane.custom.hits",
  "lane.custom.hits_unwritten",
  "lane.custom.noisy",
  "preview.idle",
  "preview.waiting",
  "preview.written",
  "preview.failed",
  "preview.request.refused",
  "preview.requests.incomplete",
  "lane.finding",
  "lane.handoff.finished",
  "lane.counted.result",
  "push.delivery.record",
  "console.check.record",
  "cases.blast.record",
  "lane.investigate.failed",
  "lane.memory.ceiling",
  "lane.stopped",

  // Defend: the verifier. One line per wake, through obsLine.
  "defend.sweep.finished",
  "defend.env.refused",
  // an act mail the pager topic refused (retried next sweep), and a ledger event that could not be worded.
  "defend.mail.failed",
  "defend.mail.unworded",
  // a fold that is not healthy (its closed health and fault words), and tamper found (a count, never a key).
  "defend.fold.unhealthy",
  "defend.tamper.found",
  // a held effect undone by someone Defend fights (DEFEND_HOLD_UNDONE; counts of findings, re-assertions and acts given
  // up as held_contested), and what a CloudTrail confirmation found (its closed code and a count).
  "defend.plan.answered",
  // one line per signed plan refused, and per held tranche that ended without running or raised an alarm.
  "defend.plan.judged",
  "defend.plan.held",
  // one line per sweep the follow clause judged anything (counts), and per firing contradicted (closed code).
  "defend.follow.swept",
  "defend.follow.contradicted",
  "defend.hold.undone",
  "defend.confirm.finding",
  // The verifier's intake: one line per run, counts and closed outcomes; `suppressed` when the lane never kept an event
  // AWS delivered (LANE_SUPPRESSED).
  "defend.intake.finished",
  "defend.intake.suppressed",
  // step 9's one line per sweep that received anything (counts and closed alarm codes), and a creator digest fold after
  // an intake run that did not complete (its closed outcome).
  "defend.standing.drained",
  "defend.intake.creators",
  "defend.night.page",
  "defend.night.alarm",

  // The launch helper and the setup responder: the two Lambda functions of a release (src/install/contract.ts
  // LAMBDA_ENTRIES).
  "launch.request.received",
  "launch.request.refused",
  "launch.aws.failed",
  "launch.edge.polled",
  "launch.response",
  "launch.response.unsent",
  "install.request.served",
  "install.request.refused",
  "install.request.failed",

  // Observability itself: telemetry, analytics, exports, the metrics pod, the relay, the guards.
  "telemetry.written",
  "telemetry.unwritten",
  "analytics.step",
  "export.rendered",
  "export.refused",
  "obs.scrape",
  "obs.read.failed",
  "obs.push.failed",
  "obs.push.refused",
  "relay.delivered",
  "relay.failed",
  "label.refused",
  "stdout.foreign",
  "log.event.refused",
] as const);

export type LogEvent = (typeof LOG_EVENTS)[number];

const MEMBERS: ReadonlySet<string> = new Set(LOG_EVENTS);

export const isLogEvent = (value: unknown): value is LogEvent => typeof value === "string" && MEMBERS.has(value);
