# SSH Remote Home on macOS

Use Settings → General → Home connection to save, edit, duplicate, remove, or test
named SSH profiles. Choose a saved target and select **Switch to SSH target**.
The panel shows the current target and connection state. It is also available
when a remote cannot start or be reached. **Switch to Local Home** returns to
the local client. Switching away from an SSH target asks before closing that
window and its SSH terminals; save drafts and edits first. Each SSH target has
its own renderer storage.

Provision a compatible Linux Octopus Home and start its runtime before using
the desktop. The remote account needs Node.js 24 or newer and access to the Home and its sockets. Confirm that
`ssh ALIAS true` works from macOS first, including host-key trust. The client
uses the system OpenSSH in batch mode (no password or passphrase prompts),
so `~/.ssh/config`, ProxyJump, IdentityFile, custom ports and SSH agents
available to the desktop process work without an Octopus-specific setup.
If a macOS GUI process has no SSH agent socket in its environment, Octopus
checks the current launchd session for the socket. Agent forwarding is disabled.

An explicit **Remote Node** setting must be Node 24+. Otherwise the bridge
checks the remote environment's `OCTOPUS_NODE`, the selected remote Home's
`.env` assignment for `OCTOPUS_NODE`, then
`~/.local/share/octopus-node/bin/node`, `/usr/local/bin/node`, and the remote
`PATH`. Older versions are skipped. The `.env` file is read as data, not executed. For extra options not
accepted by the profile editor, configure the host alias in OpenSSH.

For development, from the repository root:

```sh
npm --prefix app run build
app/node_modules/.bin/electron app --remote-ssh ALIAS --remote-home '~/.octopus'
```

Quit any earlier Octopus desktop build before starting this development build; an already running client owns its single-instance lock. The packaged binary accepts the same flags when invoked directly.
`OCTOPUS_REMOTE_SSH`, `OCTOPUS_REMOTE_HOME`, `OCTOPUS_REMOTE_PORT`, and
`OCTOPUS_REMOTE_NODE` can select the first window of a newly started process.

To run beside an installed copy without opening or modifying your Local Home,
use the isolated launcher. It creates a fresh temporary profile so this
instance does not share the installed app's lock, credentials, or Chromium
state. Local switching and migration are unavailable in this mode. The
command below opts this temporary instance into the existing open-device
session setting (omit it to configure a separate client password).

~~~sh
env -u SSH_AUTH_SOCK OCTOPUS_CLIENT_ACCESS_OPEN=1 \
  app/node_modules/.bin/electron app --isolated-remote --remote-ssh ALIAS
~~~

The controller stages a content-addressed Node bundle under
`~/.cache/octopus-remote-bridge` on the SSH host. Requests and watch
notifications use bounded JSON frames over the SSH process's stdio. The
bridge uses the existing projection and artifact-delivery contracts where
the Home lives; it does not expose a network listener or copy the ledger.
Identical pending projection reads share one SSH request per connection.
Ledger changes and observed writes separate fresh reads from earlier work.
Distinct reads remain bounded; queued reads expire and are not replayed
after a disconnect.

Interactive terminals use a separate SSH PTY. A disconnected request with
an uncertain result is not retried automatically. Runtime readiness comes
from the remote control socket, not from SSH connection success.

Chat attachments from paste, the file picker, or drop are staged on this Mac.
When you send or steer a turn, the bridge transfers verified chunks to a
private staging directory in the remote Home, then uses the normal chat
artifact path. Failed uploads leave the local draft available; an uncertain
chat submission is not automatically replayed. Attachment previews and
opening or saving downloaded artifact bytes use local macOS controls.

Native browser/desktop integration, local voice/audio, client Extensions
and host setup/administration are not forwarded. Connect
to the host or use the local window for administrative operations. Remote
Home Files are read and edited in place; Finder cannot open remote paths.
The SSH account is trusted with its own Home, just as when using it in a
terminal. Only connect to hosts you trust.

## One-time portable migration

Use **Preview sync** in the SSH Home connection panel. Review the counts and
conflicts, then approve the native confirmation. CLI equivalent:

```sh
npm --prefix app run build:remote-bridge
node app/scripts/sync-home-to-ssh.cjs --remote-ssh ALIAS --dry-run
# Review the preview, then pass its previewDigest verbatim:
node app/scripts/sync-home-to-ssh.cjs --remote-ssh ALIAS --apply PREVIEW_DIGEST
```

Supply `--remote-home` or `--local-home` if not using the defaults. Pass the
same paths to both commands. Preview reads the Homes and may stage the
bridge cache; it does not write the target Home. Apply requires a running
Linux Home, rechecks the preview fingerprint, and probes runtime control
before and after. The result lists creates, skips, and failures; an interrupted
apply may have created some entries. Preview again rather than blindly
replaying the write.

- Adds user memory and custom system-library publications without replacing
  anything already present. Unmodified publications are copied byte-for-byte.
  Adapted entries keep their IDs; dropping local evidence or host-slot data
  changes their content revisions. Installation-specific grants are not
  transferred by these entries.
- Adds project names, goals, portable presentation, ancestry and policy
  restrictions only when the parent and template exist on the target.
  Reconfigure source folders, driver host slots and application defaults
  on Linux. Agent templates that pin local capabilities are not recreated.
- Imports supported schedule and unauthenticated HTTP watch descriptors
  **disabled**, using target sensor owners. Review the configuration and add
  receiving routes before arming. Unsupported trigger types/settings are
  reported, not silently activated.
- Adds a discoverable handoff entry to the target system library summarizing
  project goals, imported knowledge and recent task metadata. It does not
  restore task threads. Review handoff text and your own custom notes for
  private information before migrating to a different trust domain.

Runtime records, ledger history, binaries, credentials, application
configuration, sockets and local client session state are not migrated.
Target documents are installed create-only; existing paths (including any
conflicting IDs) are never overwritten.


## Standalone Octopus Remote.app

On macOS, build the distinct app from a verified stock bundle without building
Rust or reinstalling the stock app:

~~~sh
npm --prefix app run package:mac:remote
~~~

The output is `app/build/Octopus Remote.app`. The source defaults to the installed
`/Applications/Octopus.app`; set `OCTOPUS_REMOTE_DONOR_APP` to another matching
stock bundle, or pin its runtime with `OCTOPUS_REMOTE_DONOR_RUNTIME_SHA256`.
The build checks the stock signature, product version, Electron ABI and
architecture, then copies and verifies the embedded runtime SHA-256. Only the
outer Remote app is re-signed; the copied native helpers retain their seals.
Install the output separately and launch with `open -a "Octopus Remote"`.

The product ID is `com.octopus.remote` and its profile lives at
`~/Library/Application Support/Octopus Remote`. It saves its named targets and
remembers the last selected target. Its **Local Home** is the `local-home`
directory inside this profile; it never starts or writes the stock Local Home.
The migration control may read `~/.octopus` as an import source after you
choose to preview it. Its manual update path is to rebuild from a verified
stock donor and replace **Octopus Remote.app**, not the stock app.
