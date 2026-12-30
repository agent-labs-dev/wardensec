# Rule catalog

Generated from the rule catalog; do not edit.

| Rule | Title | What it checks | Pack | Mode | Band | Sources | Template |
|---|---|---|---|---|---|---|---|
| V-025 | Coverage and self-integrity | Checks that every read Warden planned came back, that its own sensors are healthy, and that nothing has silenced it. | core | meta | info–critical | - | R-01 |
| V-001 | Credential-shaped inline value in workload configuration | Finds access keys, tokens and other secrets written in plain text into workload definitions and pod configuration. | core | state+diff | low–critical | attck T1552.001 | R-02 |
| V-002 | Audit-logging and detection posture and tamper | Checks that audit trails, their buckets and keys, cluster audit logs and GuardDuty are on, and catches anyone turning them off. | core | state+log | info–critical | CIS 3.3 | R-03 |
| V-003 | New or privileged principals | Finds IAM users and roles created outside your deployment pipeline, and new principals that gain power or keys within minutes. | core | diff+log | info–critical | attck T1136.003, attck T1098 | R-05 |
| V-004 | Access-key anomalies | Finds access keys minted in bursts or for other users, keys used after revocation, and users holding more than one active key. | core | log+state+diff | high–critical | attck T1098.001, CIS 1.12, CIS 1.13 | R-04 |
| V-008 | Snapshot and export exfiltration | Finds snapshots, images and databases made public or shared outside your organization, and unexpected copies or exports. | core | state+log | low–critical | attck T1537, attck T1530 | R-06 |
| V-009 | Trust surface | Finds cross-account role trust, wildcard principals, unbound web identities, and changes to who may assume a role. | core | state+diff+log | info–critical | - | R-07 |
| V-010 | Standing admin and privilege escalation | Flags standing admins, broad root trusts and escalation, assessing active key MFA limits for observed or unresolved admin grants, excluding known non-admins. | core | state | info–high | CIS 1.15 | R-08 |
| V-012 | Cluster-admin surface | Finds bindings, roles, access entries and aws-auth mappings that hand out cluster administrator rights. | core | state+diff+log | medium–critical | - | R-09 |
| V-022 | Root and console hygiene | Checks the root account for keys, MFA and recent use, and console users for MFA and unexpected sign-ins. | core | state+log | info–critical | CIS 1.3, CIS 1.4, CIS 1.5, CIS 4.2, CIS 4.3 | R-10 |
| V-011a | Organization guardrails | Checks the organization perimeter, root policy coverage of 13 tamper actions and workloads in the management account. | core | state | medium–high | - | R-12 |
| V-013a | Instance metadata defaults | Checks that instances and account defaults require the newer instance metadata service with a hop limit of one. | core | state+diff | low–high | attck T1552.005 | R-12 |
| V-014a | Public cluster API endpoints | Finds cluster API endpoints that are open to the internet. | core | state | high–high | - | R-13 |
| V-014b | Instances open to the internet | Finds public instances whose security groups open all ports, database ports or admin ports to the internet. | core | state | low–critical | - | R-19 |
| V-015a | S3 public-access blocks | Checks that the account and the trail buckets block public access. | core | state | info–high | CIS 2.1.4 | R-13 |
| V-041 | Idle and dangling identity | Finds roles, users, keys and identity providers that nobody has used for 90 days or that point at something gone. | core | state | low–critical | CIS 1.12, attck T1078.004 | R-16 |
| V-005 | KMS Sign behavior | Finds signing keys used in unusual volume, by unusual callers or outside their usual pattern. | crypto-signing | behavioral+log | high–critical | - | R-11 |
| V-006 | Key control plane | Finds signing keys, their policies, grants and aliases changed outside the deployment pipeline. | core | log+state+diff | high–critical | - | R-11 |
| V-007 | Wildcard signing grants | Finds key policies and grants that let any principal sign with a key. | crypto-signing | state | high–critical | - | R-08 |
| V-011 | Resource-policy and organization perimeter | Finds resource policies and shared documents that admit principals outside your organization. | core | state | medium–critical | - | R-12 |
| V-013 | IMDS posture | Finds launch templates and node groups that start instances on the older instance metadata service or with a high hop limit. | core | state+diff | medium–high | - | R-12 |
| V-014 | Edge bypass and exposure | Finds databases open to the internet, and origins that can be reached around the CDN meant to front them. | core | state+diff | high–critical | - | R-13 |
| V-015 | S3 public exposure | Finds buckets that anyone can read, lack a full public access block or trust a Referer header, reading up to 200 per account a day. | core | state | info–critical | - | R-13 |
| V-016 | Post-revocation success | Finds revoked credentials and identities that still succeed, or mint new credentials, after their revocation. | core | log | critical–critical | - | R-04 |
| V-017 | Probing, unused regions and credential-use anomalies | Finds outbound traffic to listed peers and rapid sweeps across regions, while the companion rule checks sign-ins and credential use. | core | log+behavioral | high–critical | - | R-18 |
| V-017a | Sign-in probing and stolen credential use | Checks sign-in probes, new networks and off-host credential use, while the companion rule checks outbound traffic and region sweeps. | core | log+behavioral | low–critical | - | R-18 |
| V-018 | Secret-store reconnaissance | Finds sweeps of secrets, parameters and key decryption that look like someone harvesting credentials. | core | log+behavioral | info–critical | - | R-14 |
| V-019 | GuardDuty triage | Triages open and archived severe GuardDuty findings while the companion rule checks sensor coverage. | core | state | high–critical | - | R-03 |
| V-019a | GuardDuty cross-check | Checks GuardDuty findings against Warden records for gaps in sensor coverage, while the companion rule triages severe findings. | core | state | info–medium | - | R-21 |
| V-020 | Cognito posture and abuse | Checks Cognito user pool settings and how app clients authenticate, while the companion rule checks activity in those pools. | cognito | state | low–high | attck T1078.004, attck T1136.003 | R-14 |
| V-020a | User pool abuse | Checks user pool activity for accounts created by hand, bulk listings, sign-ups and configuration changes made by hand, and excludes Cognito identity pools. | cognito | log | low–high | attck T1078.004, attck T1136.003 | R-20 |
| V-021 | Network-position trust | Flags own public egress address in security groups (high), load balancers or ingresses (medium only within declared egress) and undeclared outside address pins. | core | state+diff | medium–high | - | R-13 |
| V-023 | Registry exfiltration and provenance | Finds container images pulled or copied out of your registries, and images without provenance. | core | log+behavioral+state | low–high | - | R-14 |
| V-024 | Persistence and alert-cut | Finds changes that cut alerting or logging, a deployer role used by hand, and recorders or Inspector switched off. | core | log+state | info–critical | - | R-03 |
| V-026 | Compute and AI hijack | Finds GPU, fleet, ML and model access started by principals that never did so before, and AI or mail controls changed. | core | behavioral+log | high–critical | - | R-14 |
| V-027 | S3 impact and exfiltration | Finds bucket versioning, encryption or lifecycle changed, replication out, and bursts of reads, deletes or egress. | core | log | high–critical | - | R-14 |
| V-028 | Identity Center principals and assignments | Finds direct administrator assignments, administrator access in the management account, and administrator sessions longer than eight hours. | core | state | medium–high | - | R-05 |
| V-029 | EKS audit-log behaviors | Reads the cluster audit log for pod exec, secret listing, new cluster role bindings, anonymous requests and aws-auth edits. | core | log | high–critical | - | R-09 |
| V-030 | GitOps and IaC drift | Finds workloads, scheduled jobs and webhooks created or changed outside your GitOps identity. | core | log | medium–high | - | R-01 |
| V-031 | Privileged workload posture | Finds privileged pods, pods sharing the host's namespaces, sensitive host mounts and root pods outside the allowed system namespaces. | core | state | medium–high | - | R-09 |
| V-032 | Host execution through cloud APIs | Finds commands, shell sessions, user data and SSH keys pushed to hosts through cloud APIs, and serial console access turned on. | core | log | high–critical | - | R-14 |
| V-033 | CI/CD identity and project surface | Checks build and pipeline roles, source credentials, webhook filters and the subjects CI identities are trusted for. | core | state | medium–high | - | R-08 |
| V-034 | AI and agent surface | Checks Lambda tooling URLs and coding-agent identities for exposure or excessive access, with ECS and Bedrock agent inventories unobserved. | core | state | medium–high | - | R-13 |
| V-035 | Credential-consumer inventory | Maps every active access key to an owner and a consumer, and flags keys that are unmapped or shared. | core | state+diff | medium–high | - | R-04 |
| V-036 | Enclave-gated key posture | Checks that enclave-gated keys require current attestation, and that enclave hosts have not drifted. | crypto-signing | state+diff | high–critical | - | R-08 |
| V-037 | Frontend asset integrity | Finds writes to CDN origin buckets by principals other than CI, distribution and edge function changes, and missing origin access control. | edge | log+state | high–critical | - | R-14 |
| V-038 | CloudHSM control plane and audit | Finds hardware security module clusters, HSMs and backups deleted, copied out, restored or reshared by anyone but the deployer. | crypto-signing | log | high–critical | - | R-14 |
| V-040 | Application token stores and plaintext recovery secrets | Finds application tokens with no expiry or owner, tokens issued after a revocation, and recovery secrets stored in plain text. | core | state | high–critical | - | R-04 |
| V-100 | Low-severity hygiene checks | Checks low-severity hygiene: password policy, database encryption and zones, bucket versioning, CloudShell access, security contact and secret rotation. | core | state | low–low | - | R-13 |
| V-043 | Principal behavior off its own baseline | Flags principals off their own history (new calls, regions, clients, hours, volume) and, from day one, bursts of IAM listings. | core | behavioral+log | info–high | attck T1078, attck T1087.004 | R-18 |
| V-044 | Text planted to steer an AI reviewer | Finds text planted in your resources to steer an AI reviewer, and names who wrote it. | core | log+state | info–high | - | R-22 |
| V-045 | Decoy touched | Detects touches on registered decoys and marks signed drills and expected reads. | core | log+state | info–critical | attck T1552, attck T1078.004 | R-23 |
| V-046 | Known vulnerability in running software | Finds software in your AWS accounts that a published advisory says is vulnerable, and ranks each one by whether it is being exploited, reachable and powerful. | core | state | info–high | attck T1190, attck T1203, attck T1068, attck T1210 | R-24 |
| V-047 | Exploited or exploitable vulnerability with a path to harm | Finds a vulnerability that is already being exploited or has a public exploit, on software that can be reached and that holds powerful access. | core | state | high–critical | attck T1190, attck T1195.002, attck T1068, attck T1203 | R-25 |
| V-048 | End of support and out-of-date platforms | Finds clusters, databases, runtimes, operating systems and images that are at or near the end of support, and machine images that have aged too far. | core | state | low–high | attck T1190, attck T1195 | R-26 |
| V-049 | AWS security update waiting | Finds security updates and maintenance that AWS has published for services you run and that nobody has applied. | core | state | low–high | attck T1190, attck T1068 | R-27 |
| V-050 | Vulnerability blind spots | Finds the places where the vulnerability scanner cannot see what you run, grouped by account and region, with what turning it on costs. | core | state | info–medium | attck T1562.001, attck T1190 | R-28 |
| V-051 | Baseline posture checks | Checks the settings both public AWS security baselines rate high or critical that no other rule holds, graded by what each one reaches. | core | state | low–critical | CIS 1.14, CIS 2.2.1, CIS 2.3.2, CIS 3.3, CIS 3.6, CIS 5.2, CIS 5.3, CIS 5.4 | R-29 |
| V-052 | Numbered intent marker in a CloudTrail name | Flags an anchored number in a CloudTrail name, tag, description or comment: a low-severity naming clue that alone cannot identify the caller or trigger Defend. | core | log | low–low | - | R-18 |

## Rule conditions

### V-025 · Coverage and self-integrity

- Critical for a signed policy that demotes critical findings, event reads starved while tamper events wait, or a self-check rated critical.
- High for a failed or empty read, missing expected permission, control other than C1b or C7, protected flood, repeat starve, third overrun or high self-check.
- Medium for late delivery, unexpected gaps, floods outside tamper, alert cuts, decoys or the org trail, the first two overruns, or unusually few writes (C1b).
- Low for an unexpected skip, a cap the run expects or a suppression that matches no current finding, with expected skips recorded only in receipts.
- Info when C7 fails because coverage is still provisional and for the first days of a new baseline.

### V-002 · Audit-logging and detection posture and tamper

- 60 minutes. Delivery at or above this age is late where the home copy or a recorded delivery fault was read.
- 365 days. An enabled expiration before this age is flagged on a trail bucket.

### V-004 · Access-key anomalies

- 3 keys. A burst is at least this many keys minted by the same principal inside the window.
- 60 seconds. Three consecutive mints must fit in this window, and gaps up to this long keep later mints in the same burst.
- 2 users. A burst needs this many distinct owners, counting each unresolved key as a possible different owner.
- 180 days. Finds new keys beside keys at least this old, skipping inactive keys last used from the grace window onward if the owner or deployer made the new key.
- 30 days. Finds new keys beside keys unused for at least this long, with the same rotation exception as the age check.
- 7 days. An old key still active more than this many days after rotation is overdue.

### V-022 · Root and console hygiene

- Critical for a root access key, root credentials without MFA, or observed root activity other than calls made by a service.
- High for an existing-user password, an MFA device taken off a user, or a successful or five or more refused IAM user sign-in meeting federation or no-MFA.
- Medium for a console user with a password and no MFA, or two to four refused IAM user sign-ins meeting federation or no-MFA.
- Low for one refused IAM user sign-in meeting the federation or missing MFA check.
- Info when Warden could not check the root account for MFA, or when a virtual MFA device is deleted with no matching deactivation in the events read.

### V-020a · User pool abuse

- Low for a sign-up burst that stays below the higher volume and failure thresholds.
- Medium for larger or often refused sign-up bursts and for hand changes or user listings without a high condition.
- High for password changes after creation, high creation or listing volume, pool deletion, or the first call coming from an unknown or hostile network.
- Hand changes exclude deployers, services and unidentified callers, user listings require a known caller, and sign-ups are grouped by source network.
- 20 calls. Counts successful user list calls per known principal across an account's pools and reports at least this many.
- 100 calls. At least this many list calls raises the finding to high.
- 10 count. Counts at least this many sign-up attempts per account and source network, excluding own egress and AWS service networks.
- 25 count. At least this many sign-ups, or at least half of them failing, raises it to medium.
- 3 users. A principal creating at least this many accounts by hand raises the finding to high.

### V-021 · Network-position trust

- Medium for a load balancer or ingress admitting own egress when every allowed range is inside declared egress.
- High for own egress in security groups, other pins on observed public egress or a public outside host pinned on an ingress or load balancer.

### V-027 · S3 impact and exfiltration

- Counts successful bucket and object calls except those from listed deployers, AWS services and service-linked roles.
- 1000 objects. Reports at least this many deletes per principal, account, region and bucket when object activity was read, counting unknown buckets together.
- 100 objects. For the same principal and region on a sensitive bucket, deleting at least this many objects is a finding.
- 1000 objects. A principal reading at least this many objects from a sensitive bucket is a finding.
- 10000 objects. Reading at least this many objects raises the finding to critical.
- 100 objects. At least this many writes using customer-supplied keys in the same principal, region and bucket group are critical.
- 1073741824 bytes. A network interface sending at least this much to unknown internet hosts is a finding.
- 17179869184 bytes. Sending at least this much raises the finding to critical.

### V-028 · Identity Center principals and assignments

- High for administrator access assigned to a user directly or assigned in the management account.
- Medium for an administrator permission set whose sessions last longer than eight hours.
- 28800 seconds. An administrator permission set whose sessions last longer than this is a finding.

### V-032 · Host execution through cloud APIs

- Critical for a serial console key or a caller verified as root or outside your organization.
- High for other host execution calls in scope.
- Counts successful calls except those from listed deployers, AWS services and service-linked roles.
