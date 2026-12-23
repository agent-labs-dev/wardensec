// Use the CI workflow from 902c52f5.
import { readFileSync } from "node:fs";
import { parse } from "yaml";
import { evaluateSchedule } from "./ci-schedule.js";

process.stdout.write(`${JSON.stringify(evaluateSchedule(parse(readFileSync(0, "utf8"))), null, 2)}\n`);
