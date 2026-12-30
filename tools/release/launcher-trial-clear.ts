// Embedded in the signed launcher. A saved look may outlive its release and both of its helpers.
import { localDocker, recoverDockerCapture } from "../../src/trial/capture-docker.js";
import { clearTrial, HostRefused } from "../../src/trial/host.js";

const directory = process.argv[2];
if (!directory) throw new Error("TRIAL_DIRECTORY_MISSING");
const docker = localDocker(directory);
clearTrial(directory, (id, clear) => recoverDockerCapture(id, clear, docker)).then(
  (result) => {
    process.stdout.write(
      result === "cleared" ? "Removed the local snapshot.\n" : "There is no local snapshot to remove.\n",
    );
  },
  (error: unknown) => {
    process.stderr.write(
      error instanceof HostRefused ? `${error.message}\n` : "The local look could not use its directory.\n",
    );
    process.exitCode = 1;
  },
);
