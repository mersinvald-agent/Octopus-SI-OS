const assert = require("node:assert/strict");
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { test } = require("node:test");
const { validateDonorMetadata } = require("./package-macos-remote.cjs");
const { BUNDLE_ID, PRODUCT_MARKER, isRemoteProduct, remoteProductPaths, remoteProductTargets } = require("../electron/remoteProduct.cjs");

test("reuse accepts only the expected stock identity, app version, ABI and architecture", () => {
  const expected = { version: "0.1.2", electron: "45.5.0", arch: "arm64" };
  const stock = { bundleId: "com.octopus.desktop", version: "0.1.2", electron: "45.5.0", architectures: ["arm64"] };
  assert.doesNotThrow(() => validateDonorMetadata(stock, expected));
  for (const mismatch of [{ bundleId: BUNDLE_ID }, { version: "0.1.1" }, { electron: "43.0.0" }, { architectures: ["x86_64"] }]) {
    assert.throws(() => validateDonorMetadata({ ...stock, ...mismatch }, expected), /Use a signed stock/);
  }
});

test("the packaged product owns its own local runtime and keeps named SSH startup selection", t => {
  const appData = fs.mkdtempSync(path.join(os.tmpdir(), "octopus-remote-package-test-"));
  t.after(() => fs.rmSync(appData, { recursive: true, force: true }));
  const stock = path.join(appData, "Octopus");
  fs.mkdirSync(stock);
  const stockState = path.join(stock, "window-state.json");
  fs.writeFileSync(stockState, "unchanged");
  assert.equal(isRemoteProduct(appData, { packaged: true, platform: "darwin" }), false);
  fs.writeFileSync(path.join(appData, PRODUCT_MARKER), JSON.stringify({ schema_version: 1, bundle_id: BUNDLE_ID }));
  assert.equal(isRemoteProduct(appData, { packaged: true, platform: "darwin" }), true);
  assert.equal(isRemoteProduct(appData, { packaged: false, platform: "darwin" }), false);
  const { profile, home, codexHome } = remoteProductPaths(appData);
  assert.equal(profile, path.join(fs.realpathSync(appData), "Octopus Remote"));
  assert.equal(home, path.join(profile, "local-home"));
  assert.equal(codexHome, path.join(profile, "codex"));
  const targets = remoteProductTargets(profile);
  const first = targets.store.save({ host: "first" }).profile;
  const second = targets.store.save({ host: "second" }).profile;
  targets.select(first.id);
  assert.equal(remoteProductTargets(profile).startupTarget().host, "first");
  targets.select(second.id);
  assert.equal(remoteProductTargets(profile).startupTarget().host, "second");
  targets.select(null);
  assert.equal(remoteProductTargets(profile).startupTarget(), null);
  assert.equal(targets.store.list().length, 2);
  assert.equal(fs.readFileSync(stockState, "utf8"), "unchanged");
  fs.rmdirSync(home);
  fs.symlinkSync(stock, home, "dir");
  assert.throws(() => remoteProductPaths(appData), /non-symlink directory/);
});
