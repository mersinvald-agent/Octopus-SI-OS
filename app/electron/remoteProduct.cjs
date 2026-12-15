const fs = require("node:fs");
const path = require("node:path");
const { createSshProfileStore } = require("./sshProfiles.cjs");
const { writeJsonFileAtomicallySync } = require("./atomicJsonFile.cjs");

const PRODUCT_NAME = "Octopus Remote";
const BUNDLE_ID = "com.octopus.remote";
const PRODUCT_MARKER = "desktop-product.json";

function isRemoteProduct(appRoot, { packaged, platform = process.platform } = {}) {
  if (!packaged || platform !== "darwin") return false;
  const file = path.join(appRoot, PRODUCT_MARKER);
  let content;
  try { content = fs.readFileSync(file, "utf8"); }
  catch (error) { if (error.code === "ENOENT") return false; throw error; }
  const marker = JSON.parse(content);
  if (marker?.schema_version !== 1 || marker.bundle_id !== BUNDLE_ID) {
    throw new Error("Invalid Octopus Remote product identity.");
  }
  return true;
}

function privateChild(parent, name) {
  const dir = path.join(parent, name);
  try { fs.mkdirSync(dir, { mode: 0o700 }); }
  catch (error) { if (error.code !== "EEXIST") throw error; }
  const stat = fs.lstatSync(dir);
  if (!stat.isDirectory() || stat.uid !== process.getuid() || (stat.mode & 0o022)) {
    throw new Error("Octopus Remote needs an owned, non-symlink directory: " + dir);
  }
  return dir;
}

function remoteProductPaths(appData) {
  const profile = privateChild(fs.realpathSync(appData), PRODUCT_NAME);
  return { profile, home: privateChild(profile, "local-home"), codexHome: privateChild(profile, "codex") };
}

function remoteProductTargets(profile) {
  const store = createSshProfileStore({ filePath: path.join(profile, "ssh-targets.json") });
  const selectionFile = path.join(profile, "startup-target.json");
  return {
    store,
    startupTarget() {
      let content;
      try { content = fs.readFileSync(selectionFile, "utf8"); }
      catch (error) { if (error.code === "ENOENT") return null; throw error; }
      const selection = JSON.parse(content);
      if (selection?.schema_version !== 1 || !(selection.id === null || typeof selection.id === "string")) {
        throw new Error("Invalid Octopus Remote startup target.");
      }
      return selection.id === null ? null : store.get(selection.id);
    },
    select(id) {
      if (id !== null && !store.get(id)) throw new Error("Startup target must be a saved SSH profile.");
      writeJsonFileAtomicallySync(selectionFile, { schema_version: 1, id });
    },
  };
}

module.exports = { PRODUCT_NAME, BUNDLE_ID, PRODUCT_MARKER, isRemoteProduct, remoteProductPaths, remoteProductTargets };
