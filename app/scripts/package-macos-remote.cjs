const fs = require("node:fs");
const path = require("node:path");
const { spawnSync } = require("node:child_process");
const { createHash } = require("node:crypto");
const { PRODUCT_NAME, BUNDLE_ID, PRODUCT_MARKER, isRemoteProduct } = require("../electron/remoteProduct.cjs");

const STOCK_BUNDLE_ID = "com.octopus.desktop";
const appRoot = path.resolve(__dirname, "..");
const bundledApp = "Contents/Resources/app";
const runtimeBinary = bundledApp + "/bin/octopus";
const buildRoot = path.join(appRoot, "build");
const output = path.join(buildRoot, PRODUCT_NAME + ".app");

function run(binary, args, { cwd = appRoot, capture = false } = {}) {
  const result = spawnSync(binary, args, { cwd, encoding: "utf8", stdio: capture ? ["ignore", "pipe", "pipe"] : "inherit" });
  if (result.error) throw result.error;
  if (result.status !== 0) throw new Error(binary + " failed (" + (result.status ?? result.signal) + "): " + (result.stderr ?? "").trim());
  return result.stdout?.trim();
}

function plistValue(file, field) {
  return run("/usr/libexec/PlistBuddy", ["-c", "Print :" + field, file], { capture: true });
}

function setPlist(file, field, value) {
  run("/usr/libexec/PlistBuddy", ["-c", "Set :" + field + " " + value, file]);
}

function requirePlain(file, directory = false) {
  const info = fs.lstatSync(file);
  if (!(directory ? info.isDirectory() : info.isFile()) || fs.realpathSync(file) !== file) {
    throw new Error("Expected a non-symlink " + (directory ? "directory: " : "file: ") + file);
  }
}

function validateDonorMetadata({ bundleId, version, electron, architectures }, expected) {
  if (bundleId !== STOCK_BUNDLE_ID || version !== expected.version || electron !== expected.electron
    || !architectures.includes(expected.arch)) {
    throw new Error("Use a signed stock " + STOCK_BUNDLE_ID + " v" + expected.version
      + " with Electron " + expected.electron + " for " + expected.arch + ".");
  }
}

async function sha256(file) {
  const hash = createHash("sha256");
  for await (const bytes of fs.createReadStream(file)) hash.update(bytes);
  return hash.digest("hex");
}

async function packageRemoteMac({ donorPath = process.env.OCTOPUS_REMOTE_DONOR_APP || "/Applications/Octopus.app" } = {}) {
  if (process.platform !== "darwin") throw new Error("The macOS Remote package must be built on macOS.");
  const donor = fs.realpathSync(donorPath);
  const packageManifest = require("../package.json");
  const expected = { version: packageManifest.version, electron: require("../native/runtime.json").electron, arch: process.arch };
  for (const file of ["Contents/Info.plist", "Contents/MacOS/Octopus", runtimeBinary,
    bundledApp + "/node_modules/node-pty/build/Release/pty.node",
    bundledApp + "/local-packages/registry/.octopus-source.json"]) requirePlain(path.join(donor, file));
  const donorPlist = path.join(donor, "Contents/Info.plist");
  validateDonorMetadata({
    bundleId: plistValue(donorPlist, "CFBundleIdentifier"),
    version: plistValue(donorPlist, "CFBundleShortVersionString"),
    electron: plistValue(path.join(donor, "Contents/Frameworks/Electron Framework.framework/Resources/Info.plist"), "CFBundleVersion"),
    architectures: run("/usr/bin/lipo", ["-archs", path.join(donor, "Contents/MacOS/Octopus")], { capture: true }).split(/\s+/),
  }, expected);
  run("/usr/bin/codesign", ["--verify", "--deep", "--strict", donor]);
  const kernelHash = await sha256(path.join(donor, runtimeBinary));
  if (process.env.OCTOPUS_REMOTE_DONOR_RUNTIME_SHA256 && kernelHash !== process.env.OCTOPUS_REMOTE_DONOR_RUNTIME_SHA256) {
    throw new Error("Stock Octopus runtime SHA-256 does not match the requested pin.");
  }

  run("npm", ["run", "build"]);
  fs.mkdirSync(buildRoot, { recursive: true });
  requirePlain(buildRoot, true);
  if (fs.existsSync(output)) {
    requirePlain(output, true);
    if (!isRemoteProduct(path.join(output, bundledApp), { packaged: true })
      || plistValue(path.join(output, "Contents/Info.plist"), "CFBundleIdentifier") !== BUNDLE_ID) {
      throw new Error("Refusing to replace an existing non-Remote bundle: " + output);
    }
  }
  const staging = fs.mkdtempSync(path.join(buildRoot, ".octopus-remote-"));
  const bundle = path.join(staging, PRODUCT_NAME + ".app");
  const oldBundle = path.join(staging, "previous.app");
  try {
    run("/usr/bin/ditto", [donor, bundle]);
    const app = path.join(bundle, bundledApp);
    const plist = path.join(bundle, "Contents/Info.plist");
    requirePlain(app, true);
    requirePlain(plist);
    for (const name of ["electron", "dist"]) {
      const dest = path.join(app, name);
      fs.rmSync(dest, { recursive: true, force: true });
      fs.cpSync(path.join(appRoot, name), dest, { recursive: true, dereference: false });
    }
    for (const [name, manifest] of [
      [PRODUCT_MARKER, { schema_version: 1, bundle_id: BUNDLE_ID, donor_runtime_sha256: kernelHash }],
      ["package.json", { ...packageManifest, name: "octopus-remote", productName: PRODUCT_NAME }],
      ["build-info.json", {
        revision: run("git", ["rev-parse", "HEAD"], { capture: true }),
        modifiedSource: Boolean(run("git", ["status", "--porcelain"], { capture: true })),
        builtAt: new Date().toISOString(),
      }],
    ]) {
      const dest = path.join(app, name);
      fs.rmSync(dest, { force: true });
      fs.writeFileSync(dest, JSON.stringify(manifest, null, 2) + "\n", { flag: "wx" });
    }
    const macos = path.join(bundle, "Contents/MacOS");
    fs.renameSync(path.join(macos, "Octopus"), path.join(macos, PRODUCT_NAME));
    setPlist(plist, "CFBundleName", PRODUCT_NAME);
    setPlist(plist, "CFBundleDisplayName", PRODUCT_NAME);
    setPlist(plist, "CFBundleExecutable", PRODUCT_NAME);
    setPlist(plist, "CFBundleIdentifier", BUNDLE_ID);
    // Nested code is already sealed. Preserve those signatures and the
    // donor's native receipts; seal only the changed outer app.
    run("/usr/bin/codesign", ["--force", "--sign", "-", "--identifier", BUNDLE_ID, bundle]);
    run("/usr/bin/codesign", ["--verify", "--deep", "--strict", bundle]);
    if (await sha256(path.join(bundle, runtimeBinary)) !== kernelHash || await sha256(path.join(donor, runtimeBinary)) !== kernelHash) {
      throw new Error("The copied or source stock runtime no longer matches the verified SHA-256.");
    }
    if (fs.existsSync(output)) fs.renameSync(output, oldBundle);
    try { fs.renameSync(bundle, output); }
    catch (error) {
      if (fs.existsSync(oldBundle)) fs.renameSync(oldBundle, output);
      throw error;
    }
    console.log("Packaged " + output + " with stock runtime SHA-256 " + kernelHash);
  } finally {
    // If replacement and restore ever both fail, leave the previous bundle for repair.
    if (!fs.existsSync(oldBundle) || fs.existsSync(output)) fs.rmSync(staging, { recursive: true, force: true });
  }
  return output;
}

if (require.main === module) packageRemoteMac().catch(error => { console.error(error.message); process.exitCode = 1; });
module.exports = { packageRemoteMac, validateDonorMetadata };
