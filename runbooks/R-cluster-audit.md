<!-- hosting:eks -->
# R-cluster-audit — the cluster's audit log saw a change to Warden, or went quiet

Four alarms page here. Three are tamper detectors on the EKS audit log of the cluster Warden runs in, and they fire
on one event:

- `wardensec-admission-changed`: somebody other than the install service created, changed or deleted one of Warden's two
  admission objects, `wardensec-images` or `wardensec-guard`, and the API server accepted it.
- `wardensec-namespace-deleted`: somebody other than the uninstall identity deleted the `wardensec` namespace.
- `wardensec-namespace-entered`: somebody opened an `exec`, `attach` or `port-forward` into a pod in the `wardensec`
  namespace. Nobody is exempt from this one, the install service included.

The fourth, `wardensec-audit-silent`, fires when the audit log group received no event at all for fifteen minutes.
That is not "all quiet": audit logging was turned off, the log group was emptied or replaced, or the metric filter that
counts it was removed. Treat it as the same weight as the other three until you know which.

The exemption is a pair, never one field: an event is the install service's only when its username is `wardensec-gate` and its
IAM identity is the install service's role. A service account, a client certificate, an anonymous request or a second identity
named `wardensec-gate` always pages. The install service's own changes never do, so there is no "expected if someone ran
setup": a page here is a change that did not come through the install service.

Every command below is **read-only**. Set once per shell: `R=<home region>`, `C=<cluster name>`,
`G=/aws/eks/$C/cluster`.

## First read

```sh
aws logs tail /wardensec/gate --region $R --since 1h
```

It shows the install service's own change sets in the last hour: a change it made is one of them. Then find the event itself:

```sh
aws logs filter-log-events --region $R --log-group-name $G --start-time $(( ($(date +%s) - 3600) * 1000 )) \
  --filter-pattern '{ $.objectRef.namespace = "wardensec" || $.objectRef.name = "wardensec-*" }' \
  --query 'events[].message' --output text | head -50
```

Read `user.username`, `user.extra.canonicalArn`, `impersonatedUser`, `sourceIPs`, `verb` and `objectRef`.

## Decide

- **The user is somebody you know and the change was planned.** It still did not go through the install service. Put the
  admission objects back by re-applying the release through the install service, and file why the change was made by hand.
- **The user is a service account.** A controller in the cluster wrote to Warden's admission or namespace. Treat
  it as a compromised workload: read that controller's own RBAC and image before anything else.
- **The user is not one you know, or is named `wardensec-gate` without the install service's IAM identity.** Treat the cluster
  as entered. Go to [`SELF-revoke`](SELF-revoke.md) for the order of what to take away.
- **`wardensec-audit-silent`.** Read the cluster's logging configuration
  (`aws eks describe-cluster --region $R --name $C --query cluster.logging`) and the metric filters on `$G`
  (`aws logs describe-metric-filters --region $R --log-group-name $G`). `wardensec-watch-install` pages every change to
  either; if it did not page, the change predates the watcher or was made outside this region.

## Fix

The smallest reversible step is to re-apply the hub stack and the release through the install service: it restores the admission
objects, the metric filters and the audit log group's settings, and records that it did. Turning cluster audit logging
back on is a change to the cluster, made by whoever owns it; Warden does not do it for you.
<!-- /hosting:eks -->
