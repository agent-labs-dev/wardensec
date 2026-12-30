# data/ — baked reference data

Datasets the scanner and the generators read offline, each with its provenance recorded here so the ledger can cite
it. Nothing in this directory is edited by hand: a refresh replaces the file byte for byte with a fresh download and
updates the row below in the same PR.

## public-suffix-list.dat

The Public Suffix List, unchanged from its canonical URL: the one source for which part of a host name is its site
(`src/model/psl.ts`). Consumers: `hostnameIssues()` in `src/model/hostnames.ts`, which the config schema, the renderer,
the launch helper and the Connect tool share (the console and signing addresses must share one registrable domain, and
a zone may not be a public suffix); `tools/copy-assets.ts`, which copies it to `dist/data/` for the image; the launch
helper and setup responder Lambda bundles, which ship it beside `index.js` and name it in `WARDEN_PSL_PATH`. A missing
or unparsable copy fails closed at first use: no name is treated as registrable without it.

| Field | Value |
|---|---|
| source | `https://publicsuffix.org/list/public_suffix_list.dat` |
| written | 2026-09-12, byte-identical to the snapshot the install research saved on 2026-09-11 |
| VERSION | `2026-09-08_12-18-37_UTC` |
| COMMIT | `3955e3ec29b94c3cca7bd4509c5f14a7c0959e26` |
| sha256 | `4b673689999dbaca60b93fa3e1da5752505ef9717b1c4dc44acbfdafd35679ea` |
| bytes | 334129 |
| rules | 10325 |

`tools/check-psl.test.ts` asserts this table against the file (the `// VERSION:` and `// COMMIT:` header lines, the
digest, the size and the rule count), so a refresh that forgets the table fails `npm test`. The list is pinned on
purpose: the addresses an install accepted must stay accepted, so a newer publication is not a failure. The suffixes the
checks rely on (`co.uk`, `github.io`, `cloudfront.net`, `*.elb.amazonaws.com`, `auth.<region>.amazoncognito.com`, the
wildcard and exception rules) are held by `src/model/psl.test.ts` and `src/model/hostnames.test.ts`, so a refresh that
moves one is seen.

### Verify

```sh
sha256sum data/public-suffix-list.dat
npx tsx tools/check-psl.ts
curl -sSL --fail -o /tmp/psl.dat https://publicsuffix.org/list/public_suffix_list.dat && npx tsx tools/check-psl.ts --public /tmp/psl.dat
```

### Refresh

1. `curl -sSL -o data/public-suffix-list.dat https://publicsuffix.org/list/public_suffix_list.dat` — the file stays
   byte-identical to the download (never reformat it).
2. Update the table above: the file's `// VERSION:` and `// COMMIT:` lines, `sha256sum`, `wc -c`, and the rule count
   `npx tsx tools/check-psl.ts` reports.
3. `npm test`: the list, hostname and config suites name any suffix whose answer moved.
4. One PR: the file and this table.

## reserved-prefixes.json

Name prefixes that belong to AWS, Kubernetes or the product (intelligence 3.5): a new principal or resource whose name
is within the edit allowance of one of them, without starting with it, has the name form `reserved_lookalike`, and V-003
and V-009 raise their floor on it. Written for this product (no upstream source); a change is a reviewed PR like code.
Consumer: `tools/gen-confusables.ts`, which bakes the list into `src/normalise/confusables.generated.ts` beside the
confusables table, so the image reads no file at run time. `src/normalise/nameform.test.ts` holds the generated module
equal to a fresh generation from this file, so an edit here without `npx tsx tools/gen-confusables.ts --write` fails
`npm test`. Each prefix is 3 to 64 printable ASCII characters, listed once.

## ip-ranges.json

AWS's published address ranges, unchanged from its canonical URL: the one source for whether a source address belongs
to AWS at all (`src/normalise/awsranges.ts`). Consumer: the `ip_class` classifier (`src/normalise/ipclass.ts`), which
marks an address inside these ranges but outside the estate's own egress as `aws_cloud` rather than `unknown` — a
Lambda function, a node booting from its auto-assigned public address or a caller on someone else's EC2, all of which
are not a person at a keyboard somewhere. Every prefix of every service is taken, both families. The ledger record
carries the file's `syncToken` (`ip_ranges_sync_token`). `tools/copy-assets.ts` copies it to `dist/data/` for the
image. A missing or unparsable copy fails closed at boot: no run classifies without it.

| Field | Value |
|---|---|
| source | `https://ip-ranges.amazonaws.com/ip-ranges.json` |
| written | 2026-09-24 |
| syncToken | `1790189226` |
| createDate | `2026-09-23-18-47-06` |
| sha256 | `182e19cd4e74d373baf1b3b425fdbe9d7b8a2c5b0130e12dd9e36f99775a0bc4` |
| bytes | 2693675 |
| prefixes | 10527 IPv4 (7801 distinct), 6888 IPv6 (3443 distinct) |

`tools/check-ip-ranges.test.ts` asserts this table against the file, so a refresh that forgets the table fails
`npm test`. A newer publication is not a failure: the ranges only grow, and a fresh address AWS added after this token
classifies as `unknown`, which is the conservative reading. Refresh it with the download below in a PR that updates
the table.

### Verify

```sh
sha256sum data/ip-ranges.json
curl -sSL --fail -o /tmp/ip-ranges.json https://ip-ranges.amazonaws.com/ip-ranges.json && cmp /tmp/ip-ranges.json data/ip-ranges.json
```

## threat-feeds/

The published lists of addresses that are somebody's attack infrastructure today, unchanged from their canonical
URLs, plus `manifest.json` (the day they were written and each file's digest, size and entry count), all written by
`npx tsx tools/refresh-threat-feeds.ts`. Consumer: the `ip_class` classifier (`src/normalise/threatfeeds.ts`,
`src/normalise/ipclass.ts`), which marks an address on the Tor exit list `tor_exit` and an address on any other list
`known_bad`, after the estate's own egress and before AWS's ranges — so a rule can say "from a Tor exit" or "from a
known-bad address" (V-017a `KNOWN_BAD_CALLER`, and a harder floor on its other checks) without an ASN, a provider or
a place. Nothing is fetched at runtime; the image ships these files (`tools/copy-assets.ts`), and the ledger record
carries `threat_feeds_written`. A missing, unlisted or altered file fails closed at boot: no run classifies with a
partial set.

| Field | Value |
|---|---|
| written | 2026-09-24 |

| Feed | Source | Class | Terms |
|---|---|---|---|
| tor_exits | `https://check.torproject.org/torbulkexitlist` | `tor_exit` | The Tor Project's public bulk exit list; published for exactly this use |
| spamhaus_drop | `https://www.spamhaus.org/drop/drop.txt` | `known_bad` | (c) 2026 The Spamhaus Project SLU. Keep the date, copyright notice and credit with the data. Consult the Spamhaus DROP Lists Terms of Use before redistribution. |
| spamhaus_dropv6 | `https://www.spamhaus.org/drop/dropv6.txt` | `known_bad` | as above |
| feodo_c2 | `https://feodotracker.abuse.ch/downloads/ipblocklist.txt` | `known_bad` | abuse.ch Feodo Tracker botnet C2 blocklist, CC0 (`https://feodotracker.abuse.ch/blocklist/`) |
| et_compromised | `https://rules.emergingthreats.net/blockrules/compromised-ips.txt` | `known_bad` | Emerging Threats open compromised-hosts list (ET Open, BSD) |
| cins_army | `https://cinsscore.com/list/ci-badguys.txt` | `known_bad` | CINS Army list (Sentinel IPS), free for any use |

| Feed | File | sha256 | bytes | entries |
|---|---|---|---|---|
| tor_exits | `tor-exits.txt` | `755f0525f82b991ecdc58f5174c1dd2063e0d1e20ffd25e0fd303eebc0489695` | 19572 | 1380 |
| spamhaus_drop | `spamhaus-drop.txt` | `d9e5daad1aba4ee3eb939626d90a7440937a7d413032bd87cd869e3a0b801b1b` | 47594 | 1710 |
| spamhaus_dropv6 | `spamhaus-dropv6.txt` | `dec25d1259dd9bd64bb27c3e5706e6f2ab7d7dfcf0bb8ee26beea0d50750ea87` | 2841 | 92 |
| feodo_c2 | `feodo-c2.txt` | `aecc9256c99eea01ddda464e990591eae339f29b0cdbcf55cab39c43ee655228` | 565 | 5 |
| et_compromised | `et-compromised.txt` | `e418b5a526c9ddd7a044742d1d2de05a0309f9cbc435d8fe04fa2d74cdfad589` | 9726 | 686 |
| cins_army | `cins-army.txt` | `903ce709ad10098a6ded1dc61db0fbea35ef4e0a92ca5fe9c649178db59a8089` | 213114 | 15000 |

`tools/check-threat-feeds.test.ts` asserts both tables against the files and the manifest, and that the refresh tool
reproduces the manifest from the baked files, so a refresh that forgets a row fails `npm test`. The lists age: a Tor
exit or a compromised host that joined after the written date classifies as `unknown`, the conservative reading, and
the ledger says how old the lists were. Refresh weekly.

### Verify

```sh
npx tsx tools/refresh-threat-feeds.ts --from data/threat-feeds --out /tmp/feeds-check --date $(python -c "import json;print(json.load(open('data/threat-feeds/manifest.json'))['written'])")
cmp /tmp/feeds-check/manifest.json data/threat-feeds/manifest.json
```

### Refresh

1. `npx tsx tools/refresh-threat-feeds.ts` — downloads every feed unchanged into `data/threat-feeds/`, writes the
   manifest with today's date, and prints the file table.
2. Replace the `written` row and the file table above with what it printed.
3. `npm test`: the provenance, classifier and rule suites.
4. One PR: the files, the manifest and this section.

## iam-actions.json

IAM action names (`service:Action`), the `iam_action` field of the closed per-field vocabulary that
`tools/gen-vocab.ts` writes to `src/quarantine/vocab.generated.ts` (intelligence 3.4). An action an estate policy
names that is not listed here reaches a model as an opaque `tok-n`, never as text.

| Field | Value |
|---|---|
| source | seed: every `service:Action` string literal in the product source (`src/**/*.ts`, no tests or fixtures), the data reads below, and every action under each `enumerated` prefix |
| written | 2026-10-23 |
| actions | 448 (228 metadata_read, 166 data_read) |
| sha256 | `423bb573b4860fde0df267f204396456c9dd98dc0bd513ba331645af1bbc3f49` |

The file also classifies reads for the permissions boundary (`tools/gen-boundary.ts`). `data_read` is every
action `data/content-bearing.txt` and Wardensec-Deny-Secrets' secret-material statement name, and the other reads
that return data (object bodies, log events, function configuration); `metadata_read` is every other read the file
lists. `enumerated` names the `service:Verb` prefixes under which the file lists every action AWS defines. The
generator folds exact reads into a wildcard only under an enumerated prefix and only where every match is
`metadata_read`; `tools/gen-boundary.test.ts` enumerates each fold's matches.

The seed comes from the sources listed above. Any additions from the published service reference must
record their provenance here.

## asn-prefixes.bin

The prefix-to-ASN table: which autonomous system originates an address,
by number only. Built by `npx tsx tools/build-asn.ts` from a public-domain dataset and shipped as a release file
(`src/release/files.ts`), so release.txt's signed `file` line covers its bytes. The build date, the source, its licence
and the dataset's SHA-256 are written into the file's header; `src/intel/asn.ts` reads it and every answer carries the
build date (`showAsn`: "AS64500 (table of 2026-10-19)"). AS names and countries are dropped at build time. An address
outside every range, or a missing or damaged table, answers no ASN; the watch never depends on it.

| Field | Value |
|---|---|
| source | `https://iptoasn.com/data/ip2asn-combined.tsv.gz` (`iptoasn-combined`) |
| licence | PDDL-1.0, checked against `https://iptoasn.com/` on every build |
| written | 2026-10-23, `npx tsx tools/build-asn.ts --date 2026-10-23` |
| source_sha256 | `c9dfe4c33bf8f9b26b3cd562dbe7ae1a46ca65f93f908abbcde9ef2003c7c1fd` |
| ranges | 405347 IPv4, 96986 IPv6 (723030 rows, 141227 unrouted) |
| bytes | 8355836 |

The release build (tools/release/tree.ts) copies this file into the tree as `asn-prefixes.bin` and refuses a release
when it is missing or does not read.

### Refresh (each release)

1. `npx tsx tools/build-asn.ts` — downloads the dataset and the publisher's licence page, refuses unless the page still
   states a public-domain licence, and writes `data/asn-prefixes.bin` only after the whole table checks. It prints the
   rows for the table above.
2. Replace the `written` row with what it printed (built date, source_sha256, ranges, bytes).
3. One PR: the file and this section.

## The verifier's address lists (src/verifier/data/aws-ranges.json, shared-egress.json)

Defend's `aws_address` and `shared_address` guards (src/verifier/actions/ipset.ts) never block or fence an address in
AWS's published ranges or one many people share. Both lists are baked into the verifier zip and pinned by hash in
`src/verifier/steps.ts` BAKED; the release build (`tools/check-ip-ranges.ts --release`, run by tools/release/build.ts
before the verifier zip) refuses a release whose lists are unpinned, malformed or not the BAKED pins. A refresh
is one PR: the regenerated files, the two BAKED pins and these rows.

| List | Generated by | Source | Pinned |
|---|---|---|---|
| aws-ranges.json | `npx tsx tools/check-ip-ranges.ts --aws data/ip-ranges.json` | AWS's published `ip-ranges.json` (the copy in this directory) | syncToken `1790189226`, 2026-09-23-18-47-06: 7801 IPv4, 3443 IPv6 |
| shared-egress.json | `npx tsx tools/check-ip-ranges.ts --shared 2026-10-23 --anonymity-exits … --consumer-vpn … --private-relay …` (tools/shared-egress.ts) | below | 2026-10-23 |

shared-egress.json's categories, each merged into whole networks (the addresses covered are exactly the source's):

| Category | Source, fetched 2026-10-23 | sha256 of the copy | Ranges |
|---|---|---|---|
| anonymity_exits | `https://check.torproject.org/torbulkexitlist` | `62f74ede65c75e75da3a7a68297009f8b6387034f81cbd65389b338d8b9d6f27` | 653 IPv4 |
| consumer_vpn | `https://api.mullvad.net/www/relays/all/`, every relay's `ipv4_addr_in` and `ipv6_addr_in`, one per line | `276190313f7939b05ff5fc999202976be69f926041774215f77cd822517d0124` | 547 IPv4, 556 IPv6 |
| private_relay | `https://mask-api.icloud.com/egress-ip-ranges.csv` (the CIDR is the first field) | `aa97da8a1af27694ac18b31dc287810e9ca8fbe1fce3a7adeff4bdb9eb15e596` | 3488 IPv4, 10580 IPv6 |
| mobile_cgnat | RFC 6598's shared address space, `100.64.0.0/10`, always; no carrier publishes its public NAT pools | (built in) | 1 IPv4 |

## model-prices.json

Dated list prices, in US dollars per million tokens, for every model id `models.lock` pins. The run's model
spend is recomputed from each call's token counts at these prices (`src/llm/spend.ts listCostUsd`), so a provider that
under-reports cost cannot move the per-run or per-day caps. Each row carries the date its price was read from the
provider's public price page; a price change is a new row date in a PR. `src/llm/spend.test.ts` refuses a lock whose
pinned ids lack a row. Shipped in the release as `model-prices.json` and copied to `dist/data/` for the image
(`tools/copy-assets.ts`).

## rcp-services.json

The AWS service prefixes AWS lists as supporting resource control policies. The
policy evaluator applies an RCP only to an action of a listed service (`src/graph/eval.ts loadRcpServices`); without the
list every RCP answer is conditional. The list is deliberately the services the RCP launch named: a service missing
here makes an RCP-denied path show as possible (a false path an approver can dismiss), while a service listed wrongly
would hide a real one. A refresh adds a service in a PR with the date it was read from the Organizations user guide.
Copied to `dist/data/` for the image (`tools/copy-assets.ts`).

| Field | Value |
|---|---|
| source | AWS Organizations User Guide, "Resource control policies (RCPs)", supported services |
| written | 2026-10-22 |
| services | `kms`, `s3`, `secretsmanager`, `sqs`, `sts` |

## narrative-lexicon.txt

The words a model may use in a case narrative: about 3,000 plain English words,
one per line, lowercase, sorted. Unlike the rest of this directory it is not downloaded: it is built by hand at release.
Judgement words (routine, usual, normal, expected, scheduled, maintenance, test, authorised, legitimate, intended,
known and the like, and their permission and dismissal synonyms), person and team nouns, instruction words (the base
forms of action verbs, should, must) and the forbidden words are kept out by pinned sets in
`src/agent/narrative-gate.ts`, which the gate also refuses on its own. `tools/lexicon.test.ts` pins the digest below, the
format and the exclusions; the gate refuses a copy whose digest differs (no narrative rather than an ungated one).
`tools/copy-assets.ts` copies it to `dist/data/` for the image.

| Field | Value |
|---|---|
| source | hand-built at release |
| sha256 | `daeb990fae4d192d10cb815e3720b58527714d2adff4d61d82aae67a2f499ce6` |
| words | 3055 |

## os-source-names.txt.gz

The source package each Debian, Ubuntu and Alpine binary package is built from, for every release the advisory feed
covers (`src/vulns/match/distro-release.ts COVERED_DEB_APK`). Those distros publish advisories by source name
(`openssl`) and a host lists binary names (`libssl3`), so the matcher looks a package up here before it asks the feed.
Consumer: `src/vulns/match/source-names.ts`, which reads one release at a time on first use. `tools/copy-assets.ts`
copies the file to `dist/data/` for the image. A missing, cut or malformed table fails closed: the scan stops rather
than miss every library.

Written by `tools/os-source-names.ts` from the distros' own package indexes: `main` and `universe` of each Ubuntu
release with its updates and security pockets, `main` of each Debian release with its updates and security archive,
and `main` and `community` of each Alpine branch, for amd64 (x86_64). The tool checks each index before it reads it:
the archive keyring's signature on the release file and the SHA-256 that file states, or Alpine's signature under the key
whose digest the tool holds. The file's own header names every index with its SHA-256.

| Field | Value |
|---|---|
| written | 2026-12-24 |
| sha256 | `11992b2aea6448c0f68f8ec81d4dcfe9f5d27e946aff7fb91dd99a98e2b16aa8` |
| bytes | 703933 (5689946 decompressed) |
| indexes | 58 |

| Release | Names |
|---|---|
| alpine-3.20 | 16012 |
| alpine-3.21 | 16842 |
| alpine-3.22 | 17520 |
| alpine-3.23 | 18378 |
| alpine-3.24 | 19093 |
| debian-12 | 39933 |
| debian-13 | 44169 |
| ubuntu-16.04 | 33090 |
| ubuntu-18.04 | 35403 |
| ubuntu-20.04 | 36096 |
| ubuntu-22.04 | 39769 |
| ubuntu-24.04 | 42597 |
| ubuntu-25.10 | 45739 |
| ubuntu-26.04 | 46463 |

A line is `<release>,<release>`, the source and its binaries, separated by tabs. A binary has no line, and keeps its own
name in a lookup, when:

- it has its source's name;
- the release builds it from more than one source;
- its version is not its source's (`gcc` from `gcc-defaults`), so the version an advisory states would not compare;
- its source is a kernel, which the feed identifies apart from packages.

A package that only another architecture builds has no line either.

`tools/os-source-names.test.ts` asserts both tables against the file.

### Refresh

Needs `gpgv`, `xz` and the archive keyrings (Ubuntu packages `ubuntu-keyring` and `debian-archive-keyring`).

1. `npx tsx tools/os-source-names.ts` — writes the file and prints both tables. `--cache <dir>` keeps the downloads.
2. Replace the two tables above with what it printed.
3. `npm test`: the table, matcher and asset suites.
4. One PR: the file and this section.


## advisories/

The release baseline of the advisory feed: one signed snapshot, so a fresh install has knowledge
before its first fetch and no feed key can take an install's knowledge below its release. `manifest.json` is the snapshot
manifest's body (canonical JSON; its authority is the release signature over `release.txt`, which names its bytes);
`delegation` is the delegation current at the snapshot, byte for byte as the release keys signed it; one
`<shard>.ndjson.gz` for each of the feed's twenty-five shards, byte for byte as the feed published it. A release lists
them under the flat names `advisories-baseline.manifest`, `advisories-delegation` and
`advisories-baseline-<shard>.ndjson.gz` (`src/release/files.ts`): all of them or none. Consumers: `tools/release/tree.ts`
(into the release tree), `tools/copy-assets.ts` (into the image), and the scanner, which reads them from the verified release
(`src/advisories/baseline.ts`). The release process verifies the snapshot and delegation before writing the files
and the table below. It checks both feed signatures, the release signatures on the delegation and each
shard against the manifest. A release requires at least seven days of delegation validity remaining.
An empty table means no snapshot has been taken and the scanner reports the baseline as absent.

<!-- advisories:begin -->
No snapshot has been taken yet.
<!-- advisories:end -->
