// Regenerates the SSHSIG vectors in this directory: `npx tsx src/release/__fixtures__/sshsig/generate.ts`.
//
// - ed25519.*: a software key made by ssh-keygen and signed by `ssh-keygen -Y sign`; its private half is discarded.
// - ed25519-agent.*: a software key held only by an ssh-agent (its file deleted after `ssh-add`) and signed through
//   `SSH_AUTH_SOCK` with `ssh-keygen -Y sign -f <key>.pub`: the password-manager agent path.
// - sk-*: an sk-ssh-ed25519@openssh.com signature built over the exact authenticator structure from a fixed test seed,
//   with the flags and counter each vector names. A security key is not needed to make one, which is the point the
//   flag vectors prove: `ssh-keygen -Y verify` accepts every one of them, and only the flag reader refuses.
// Every vector is run through `ssh-keygen -Y verify` here, and what it said is recorded in vectors.json.
// biome-ignore lint/style/noRestrictedImports: a vendor-side fixture generator run by hand; it drives ssh-keygen to make and check the vectors
import { execFileSync, spawn, spawnSync } from "node:child_process";
import { existsSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { makeTempDir } from "../../../testing/__fixtures__/temp.js";
import {
  armour,
  encodeSshsig,
  publicKeyBlob,
  SK_ED25519,
  signatureBlob,
  signedData,
  skSignedData,
} from "../../sshsig.js";
import { testKey } from "./keys.js";

const HERE = dirname(fileURLToPath(import.meta.url));
const NAMESPACE = "wardensec-release-v1";
const APPLICATION = "ssh:wardensec-release";
const MESSAGE = Buffer.from("wardensec sshsig fixture\n", "ascii");

function sshKeygenVerify(dir: string, pubLine: string, sigFile: string): boolean {
  writeFileSync(join(dir, "allowed"), `fixture namespaces="${NAMESPACE}" ${pubLine}\n`);
  const r = spawnSync(
    "ssh-keygen",
    ["-Y", "verify", "-f", join(dir, "allowed"), "-I", "fixture", "-n", NAMESPACE, "-s", sigFile],
    { input: MESSAGE },
  );
  return r.status === 0;
}

const work = makeTempDir("wd-sshsig-gen-");
try {
  writeFileSync(join(HERE, "message.txt"), MESSAGE);
  const vectors: { file: string; pub: string; ssh_keygen_accepts: boolean; expect: string }[] = [];

  execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", join(work, "k")]);
  writeFileSync(join(work, "msg"), MESSAGE);
  execFileSync("ssh-keygen", ["-q", "-Y", "sign", "-f", join(work, "k"), "-n", NAMESPACE, join(work, "msg")]);
  const edPub = readFileSync(join(work, "k.pub"), "utf8").trim().split(" ").slice(0, 2).join(" ");
  writeFileSync(join(HERE, "ed25519.pub"), `${edPub}\n`);
  writeFileSync(join(HERE, "ed25519.sig"), readFileSync(join(work, "msg.sig")));
  vectors.push({
    file: "ed25519.sig",
    pub: "ed25519.pub",
    ssh_keygen_accepts: sshKeygenVerify(work, edPub, join(HERE, "ed25519.sig")),
    expect: "ok",
  });

  // The agent path. The socket lives under the system temp root: a Unix socket path is limited to about 100 bytes.
  const sock = join(makeTempDir("wd-agent-"), "s");
  const agent = spawn("ssh-agent", ["-D", "-a", sock], { stdio: "ignore" });
  try {
    for (let n = 0; n < 50 && !existsSync(sock); n++) execFileSync("sleep", ["0.1"]);
    const env = { ...process.env, SSH_AUTH_SOCK: sock };
    execFileSync("ssh-keygen", ["-q", "-t", "ed25519", "-N", "", "-C", "", "-f", join(work, "a")]);
    execFileSync("ssh-add", ["-q", join(work, "a")], { env });
    rmSync(join(work, "a"));
    execFileSync("ssh-keygen", ["-q", "-Y", "sign", "-f", join(work, "a.pub"), "-n", NAMESPACE, join(work, "msg")], {
      env,
    });
  } finally {
    agent.kill();
    rmSync(dirname(sock), { recursive: true, force: true });
  }
  const agentPub = readFileSync(join(work, "a.pub"), "utf8").trim().split(" ").slice(0, 2).join(" ");
  writeFileSync(join(HERE, "ed25519-agent.pub"), `${agentPub}\n`);
  writeFileSync(join(HERE, "ed25519-agent.sig"), readFileSync(join(work, "msg.sig")));
  vectors.push({
    file: "ed25519-agent.sig",
    pub: "ed25519-agent.pub",
    ssh_keygen_accepts: sshKeygenVerify(work, agentPub, join(HERE, "ed25519-agent.sig")),
    expect: "ok",
  });

  const sk = testKey("sk-fixture");
  const skBlob = publicKeyBlob(SK_ED25519, sk.raw, APPLICATION);
  const skPub = `${SK_ED25519} ${skBlob.toString("base64")}`;
  writeFileSync(join(HERE, "sk.pub"), `${skPub}\n`);
  const cases: { file: string; flags: number; counter: number; expect: string }[] = [
    { file: "sk-flags-05.sig", flags: 0x05, counter: 7, expect: "ok" },
    { file: "sk-flags-00.sig", flags: 0x00, counter: 7, expect: "SSHSIG_FLAG_UP" },
    { file: "sk-flags-01.sig", flags: 0x01, counter: 7, expect: "SSHSIG_FLAG_UV" },
    { file: "sk-flags-04.sig", flags: 0x04, counter: 7, expect: "SSHSIG_FLAG_UP" },
    { file: "sk-counter-0.sig", flags: 0x05, counter: 0, expect: "SSHSIG_COUNTER_ZERO" },
  ];
  for (const c of cases) {
    const raw = sk.signRaw(skSignedData(APPLICATION, c.flags, c.counter, signedData(MESSAGE, NAMESPACE)));
    const blob = encodeSshsig({
      keyBlob: skBlob,
      namespace: NAMESPACE,
      sigBlob: signatureBlob(SK_ED25519, raw, c.flags, c.counter),
    });
    writeFileSync(join(HERE, c.file), armour(blob));
    vectors.push({
      file: c.file,
      pub: "sk.pub",
      ssh_keygen_accepts: sshKeygenVerify(work, skPub, join(HERE, c.file)),
      expect: c.expect,
    });
  }
  writeFileSync(
    join(HERE, "vectors.json"),
    `${JSON.stringify({ namespace: NAMESPACE, application: APPLICATION, message: "message.txt", vectors }, null, 2)}\n`,
  );
} finally {
  rmSync(work, { recursive: true, force: true });
}
