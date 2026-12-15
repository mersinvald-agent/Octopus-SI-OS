#!/usr/bin/env node
const os = require("node:os");
const path = require("node:path");
const { parseArgs } = require("node:util");
const { syncLocalHomeOverSsh } = require("../electron/sshRemoteClient.cjs");

async function run() {
  const { values } = parseArgs({
    options: {
      "remote-ssh": { type: "string" }, "remote-home": { type: "string", default: "~/.octopus" },
      "remote-port": { type: "string" }, "remote-node": { type: "string" },
      "ssh-arg": { type: "string", multiple: true }, "local-home": { type: "string", default: path.join(os.homedir(), ".octopus") },
      "dry-run": { type: "boolean" }, "apply": { type: "string" }, help: { type: "boolean", short: "h" },
    },
  });
  if (values.help) {
    console.log("Usage: node app/scripts/sync-home-to-ssh.cjs --remote-ssh ALIAS [--remote-home PATH] [--local-home PATH] [--dry-run | --apply PREVIEW_DIGEST]");
    return;
  }
  if (!values["remote-ssh"] || (values["dry-run"] && values.apply) || (values.apply !== undefined && !/^[a-f0-9]{64}$/.test(values.apply))) {
    throw new Error("Specify --remote-ssh ALIAS and optionally --dry-run or --apply PREVIEW_DIGEST. See --help.");
  }
  const result = await syncLocalHomeOverSsh({
    localHome: path.resolve(values["local-home"]),
    profile: {
      host: values["remote-ssh"], remoteHome: values["remote-home"], nodePath: values["remote-node"],
      port: values["remote-port"], extraSshArgs: values["ssh-arg"],
    },
    dryRun: !values.apply, previewDigest: values.apply ?? null,
  });
  console.log(JSON.stringify(result, null, 2));
  if (values.apply && (!result.runtimeAfter?.ready || result.applied?.failed?.length || result.applied?.skipped?.length)) process.exitCode = 2;
}

run().catch(error => { console.error(error.message); process.exitCode = 1; });
