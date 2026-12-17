# Owner frontier v1 (experimental, not a restart certificate)

A Cut is public data, not a bearer token. Trust derives from the inherited
private supervisor pipe to the single writer, not the environment flag,
SQLite, a PID, boot nonce, checksum or serial alone. Do not accept a Cut
from an artifact, a run record, an arbitrary socket or a sidecar file.
A peer that controls the supervisor or its private pipe is outside this
trust model. The transport must be upgraded on both ends.

* rows is the exclusive next sequence, end the exclusive file offset.
  Prefix is BLAKE3 over the exact bytes through end; chain includes
  line framing and sequence. The owner retains old commitments for
  checking requests within one boot. The append path publishes only
  after durability. Ordinary out-of-band file changes invalidate the
  owner's file fingerprint. This is not protection against a malicious
  kernel, privileged timestamp forgery or a competing concurrent writer.
* The session requests a fresh cut, then reads the suffix from its local
  ledger file, not the control channel. It checks file identity, sequence,
  byte boundaries and both commitments. A failed batch poisons the index.
  Provider evidence and emitted delivery are distinct selections; an
  interface-specific incoming index cannot prove completeness of emissions.
* Only matching resident immutable content may be reused. A cut does not
  authorize a grant, a mutable file or an operation. Cold readers verify
  from byte zero. No cross-boot trust is derived from the previous cut.
  Existing supervisor journal and writer checkpoint checks are separate;
  a boot nonce does not protect against restoring an old disk image.

Remaining gates: anchored cold projection, full supervisor / provider
integration tests across sleep and restart, and end-to-end measurements
including nonempty concurrent appends, tool results and registry changes.
Do not deploy based on a repeated-source benchmark alone.
