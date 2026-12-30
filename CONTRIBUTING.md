# Contributing

**Outside contributions are closed.** Outside contributions require a signed agreement allowing relicensing.
The public repository is a signed export of private development (see "How this repo is published" in
[README.md](README.md)), so outside pull requests are not accepted and cannot be merged. Please use the one
clear path for each kind of report instead:

- **Bug in the product:** open a **Bug report** issue on the public repository, with the smallest reproduction
  you can share. Use fictional values and leave out account details, credentials, logs and snapshots.
- **Something Warden should have detected but did not:** open a **Detection gap** issue with a synthetic
  example of the missed pattern.
- **Security vulnerability:** never a public issue. Report privately through GitHub Private Vulnerability
  Reporting (**Security -> Report a vulnerability**), with the email fallback named in [SECURITY.md](SECURITY.md).
- **Product, licensing, or installation help:** email [support@wardensec.ai](mailto:support@wardensec.ai).
  Describe what you expected, what happened and the Warden version.
- **Conduct concern:** report it through the same private channels as a vulnerability. The organisation's
  code of conduct lives in the `agent-labs-dev/.github` repository (`CODE_OF_CONDUCT.md`).

House style for anything an issue asks us to change: prose uses the noun "licence" (American "license" stays
only where a file name, SPDX field or CLI verb forces it), and the post-quantum algorithm is written
"ML-DSA-87".

## Inspecting the source

The [public repository](https://github.com/agent-labs-dev/wardensec) contains the core and commercial Defend source.
Read [LICENSE](LICENSE) and the separate commercial terms in [LICENSE-EE](LICENSE-EE) before using the code.
The [architecture](docs/architecture.md) and [directory index](docs/INDEX.md) describe where decisions are made and tested.
