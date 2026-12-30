> **Packaging template.** Release packaging fills in the version and root hash. For current install commands, see the [root README](../../README.md).

# wardensec

Installs Warden, the self-hosted AWS and Kubernetes security software, from a terminal where Node is installed.

```
npx wardensec@@@VERSION@@ --to=v@@VERSION@@ --root-sha256=@@ROOT_SHA256@@
```

or `npm i -g wardensec@@@VERSION@@ && wardensec --to=v@@VERSION@@ --root-sha256=@@ROOT_SHA256@@`. The root sha256 is
the one `warden version --trust` prints once the launcher is installed.

This package carries one file that matters: `install.sh`, the same installer https://wardensec.ai/install.sh serves,
byte for byte. The command writes it to a private temporary directory and runs it with `sh`, passing your arguments on
(`--to=<release> --now`, `--root-sha256=<hex>`). The installer checks every release against its built-in root and ends in the same
launcher and the same one approval in your console as the `curl` line. The package adds no verifier and no root of its
own, opens no connection of its own, and runs no code when it is installed.

Check the bytes before you run them:

```
npm pack wardensec@@@VERSION@@
tar -xOf wardensec-*.tgz package/install.sh | sha256sum
```

The result must equal an `installer sha256` line of the public trust record,
https://raw.githubusercontent.com/agent-labs-dev/warden-trust/main/hybrid/ROOTS.txt. `npx wardensec@@@VERSION@@ --help` prints the
same hash and runs nothing.

It needs a POSIX shell: macOS, Linux, or WSL on Windows. Elsewhere it stops with one line and the `curl` command.
