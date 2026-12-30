<!-- hosting:eks -->
# R-cluster-audit — the cluster's audit log saw a change to Warden, or went quiet

Four alarms page here. Three are tamper detectors on the EKS audit log of the cluster Warden runs in, and they fire
on one event:

- `wardensec-admission-changed`: somebody other than the install service created, changed or deleted one of Warden's
  admission policies or its binding, and the API server accepted it. The six are `wardensec-images`, `wardensec-guard`,
  `wardensec-guard-connect`, `wardensec-guard-shared`, `wardensec-namespace` and, with Defend on, `wardensec-defend-guard`.
- `wardensec-namespace-deleted`: somebody other than the uninstall identity sent a request to delete the `wardensec`
  namespace, whether or not the API server accepted it.
- `wardensec-namespace-entered`: somebody requested an `exec`, `attach` or `port-forward` into a pod in the `wardensec`
  namespace, whether or not the connection opened. Nobody is exempt from this one, the install service included.

The fourth, `wardensec-audit-silent`, fires when the audit log group received no event at all for fifteen minutes.
That is not "all quiet": audit logging was turned off, the log group was emptied or replaced, or the metric filter that
counts it was removed. Treat it as the same weight as the other three until you know which.

The exemption is a pair, never one field: an event is the install service's only when its username is `wardensec-gate` and its
IAM identity is the install service's role. A service account, a client certificate, an anonymous request or a second identity
named `wardensec-gate` always pages. The install service's own changes to the admission objects never do: a
`wardensec-admission-changed` page is a change that did not come through the install service.

One planned change does page `wardensec-admission-changed`: the cluster access setup step (`eks-access`), run by your
cluster administrator to apply the reviewed access update at an upgrade, or to add Defend's access after the first
install. The administrator is not exempt, so match every event's time and principal to that run before you close the
page.

Every command below is **read-only**. Set once per shell: `R=<home region>`, `C=<cluster name>`,
`G=/aws/eks/$C/cluster`.

## First read

```sh
aws logs tail /wardensec/gate --region $R --since 1h
```

It shows the install service's own change sets in the last hour: a change it made is one of them. Then find the events
themselves. Both searches start one hour ago: if the page is older than that, raise `3600` until the start is before it.

For `wardensec-admission-changed`, this prints every accepted write to the six policies and their bindings, one event per
line. Reads, refused requests and the API server's own status updates are left out, as they are in the alarm:

```sh
aws logs filter-log-events --region $R --log-group-name $G --start-time $(( ($(date +%s) - 3600) * 1000 )) \
  --filter-pattern '{ $.objectRef.apiGroup = "admissionregistration.k8s.io" && ($.objectRef.resource = "validatingadmissionpolicies" || $.objectRef.resource = "validatingadmissionpolicybindings") && ($.objectRef.subresource NOT EXISTS) && ($.verb = "deletecollection" || (($.verb = "create" || $.verb = "update" || $.verb = "patch" || $.verb = "delete") && ($.objectRef.name = "wardensec-images" || $.objectRef.name = "wardensec-guard" || $.objectRef.name = "wardensec-guard-connect" || $.objectRef.name = "wardensec-guard-shared" || $.objectRef.name = "wardensec-namespace" || $.objectRef.name = "wardensec-defend-guard"))) && $.stage = "ResponseComplete" && $.responseStatus.code < 300 }' \
  --query 'events[].[message]' --output text
```

For `wardensec-namespace-deleted` and `wardensec-namespace-entered`, this prints every matching request, the refused ones
and the connections still open included, as the alarms do:

```sh
aws logs filter-log-events --region $R --log-group-name $G --start-time $(( ($(date +%s) - 3600) * 1000 )) \
  --filter-pattern '{ ($.objectRef.resource = "namespaces" && $.objectRef.name = "wardensec" && $.verb = "delete") || ($.objectRef.namespace = "wardensec" && ($.objectRef.subresource = "exec" || $.objectRef.subresource = "attach" || $.objectRef.subresource = "portforward")) }' \
  --query 'events[].[message]' --output text
```

Let each search finish, and do not cut its output with `head` or `--max-items`: the event that matters can be the last one.
Audit events can arrive a few minutes late, so search again before you close the page.

Read `user.username`, `user.extra.canonicalArn`, `impersonatedUser`, `sourceIPs`, `verb` and `objectRef` of every event.

A namespace page is a request, not yet a deletion or an entry. Read `stage` and `responseStatus.code` beside those fields
to see what became of it. One request can leave several events with the same `auditID`, so read them together:

- **A code from 400 to 499, such as 403:** the API server refused the request. Somebody still tried, so find out who and
  why.
- **A delete with a code from 200 to 299:** the API server accepted the deletion, and the namespace's contents are removed
  after that. `kubectl get namespace wardensec` shows whether it is still there.
- **An `exec`, `attach` or `port-forward` with code 101 or from 200 to 299:** the connection opened. `ResponseStarted`
  with no later `ResponseComplete` means it may still be open.
- **`RequestReceived` only, `Panic`, no code, or a code of 500 or above:** the outcome is not certain. Treat the request
  as one that succeeded unless another event with the same `auditID` shows that it was refused.

## Decide

- **Your cluster administrator ran the cluster access setup step (`eks-access`).** Ask them when they ran it and as
  which principal, and inspect every write event the search printed against the change they reviewed. One matching event
  does not clear the others. Close the page only if, for each of them, the time and principal match that run, the verb
  is `update` (an upgrade) or `create` on `wardensec-defend-guard` (adding Defend), and the object written, in
  `requestObject`, matches
  the object of that kind and name in the reviewed manifest. That run never sends `patch`, `delete` or
  `deletecollection` while Warden is installed. If one event differs, or nobody ran it, use the entries below.
- **A write event carries no `requestObject`.** The cluster logged that request without its content, so the event does not
  say what was written. The live object cannot tell you either: it shows only the last write, and a later write can hide an
  earlier unauthorized one. A live object that matches the reviewed manifest does not clear any event. For each such
  write, find evidence that does not come from the live object: the reviewed change ticket or the CI deployment record
  that shows what was applied, and whose actor, verb, time and resource match the event. If one write has no such record,
  keep the page open and handle it as an incident.
- **The user is somebody you know and the change was planned another way.** It still did not go through a reviewed
  Warden command. Have your cluster administrator put the admission objects back (see Fix), and file why the change was
  made by hand.
- **The user is a service account.** A controller in the cluster acted on Warden's admission objects or namespace, or
  tried to. Treat it as a compromised workload: read that controller's own RBAC and image before anything else.
- **The user is not one you know, or is named `wardensec-gate` without the install service's IAM identity.** Treat the cluster
  as entered. Go to [`SELF-revoke`](SELF-revoke.md) for the order of what to take away.
- **`wardensec-audit-silent`.** Read the cluster's logging configuration
  (`aws eks describe-cluster --region $R --name $C --query cluster.logging`) and the metric filters on `$G`
  (`aws logs describe-metric-filters --region $R --log-group-name $G`). `wardensec-watch-install` pages every change to
  either; if it did not page, the change predates the watcher or was made outside this region.

## Fix

The install service can read Warden's admission policies and bindings but cannot write them. Your cluster administrator
restores them from the reviewed cluster access manifest for the installed release. That change pages here too.

First find out whether each object is still the one setup created. Setup recorded each object's Kubernetes UID, and an
object that was deleted and created again has a new UID under the same name. Compare the live UIDs with the recorded ones:

```sh
kubectl get validatingadmissionpolicies,validatingadmissionpolicybindings \
  -o custom-columns=KIND:.kind,NAME:.metadata.name,UID:.metadata.uid | grep wardensec-
aws cloudformation describe-stacks --region $R --stack-name wardensec-gate \
  --query "Stacks[0].Outputs[?OutputKey=='BootstrapObjectUIDs'].OutputValue" --output text
```

If Defend was added after the first install, `wardensec-defend-guard` is not in the recorded list. For that object, look for
a `delete` or `deletecollection` event instead.

- **Modified in place: the UID is the recorded one.** The administrator puts the reviewed copy of that object back over the
  live one with kubectl's replace command. The object keeps its UID, so later upgrades and the uninstall still accept it.
  Never pass `--force` to it, and never delete the object first: both create a new object with a new UID.
- **Deleted: the object is missing.** The administrator creates it again from the reviewed copy with kubectl's create
  command. That restores the protection under a new UID.
- **Replaced: the object is there, but its UID differs.** Somebody deleted it and created another under the same name, so
  creating it again fails with `AlreadyExists`. The administrator restores its content in place: the reviewed copy goes
  over the live object with kubectl's replace command, again without `--force` and without deleting the object first. Do
  not use kubectl's apply command here: it can leave fields that somebody else added. The object keeps its new UID.

In both cases do that first, because it restores the protection. It does not restore the original UID. From then on, the
cluster access setup step refuses the object at the next upgrade (`Cannot verify original UID`), and so does the removal of
cluster access at uninstall (`was replaced. Removal stopped.`). Writing the reviewed copy again or repeating the step
clears neither refusal. Keep the audit events, note the recorded UID and the new one, and have the UID reconciled with
Warden support before you start an upgrade or an uninstall.

For the metric filters and the audit log group's settings, re-apply the hub stack through the install service: it restores
them and records that it did. Turning cluster audit logging back on is a change to the cluster, made by whoever owns it;
Warden does not do it for you.
<!-- /hosting:eks -->
