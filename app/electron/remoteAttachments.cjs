const fs = require("node:fs/promises");
const path = require("node:path");
const { createHash, randomUUID } = require("node:crypto");
const { createClientAttachmentStagingStore, MAX_SELECTED_FILES, MAX_SELECTED_FILE_BYTES, MAX_SELECTED_TOTAL_BYTES } = require("./clientAttachments.cjs");
const { openOwnedFile } = require("./windowsStorage.cjs");

const CHUNK_BYTES = 1024 * 1024;
const CHUNK_BASE64_BYTES = Math.ceil(CHUNK_BYTES / 3) * 4;
const UPLOAD_TIMEOUT_MS = 60_000;
const CHAT_TIMEOUT_MS = 180_000;
const IDLE_MS = 5 * 60_000;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
const SHA256 = /^[0-9a-f]{64}$/;

function attachmentList(value) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.length > MAX_SELECTED_FILES) throw new Error("Invalid SSH attachment list.");
  return value;
}

function decodeChunk(value) {
  if (typeof value !== "string" || !value.length || value.length > CHUNK_BASE64_BYTES) {
    throw new Error("Invalid SSH attachment chunk size.");
  }
  const bytes = Buffer.from(value, "base64");
  if (bytes.length > CHUNK_BYTES || bytes.toString("base64") !== value) throw new Error("Invalid SSH attachment chunk encoding or size.");
  return bytes;
}

function notSent(error) {
  return Object.assign(new Error(error?.message ?? String(error), { cause: error }), { code: error?.code, deliveryState: "not_sent" });
}

// One staging area per bridge process. Client-generated IDs allow cleanup
// even if the reply to begin/finalize was lost. They never identify paths.
function createRemoteAttachmentStore(home) {
  const uploads = new Map();
  let totalBytes = 0;
  let directory;
  let directoryPath;
  let closing;
  const store = createClientAttachmentStagingStore({ root: () => directoryPath });

  function current() {
    if (closing) throw new Error("SSH attachment session is closed.");
  }

  function run(entry, action) {
    const operation = Promise.resolve().then(action);
    entry.operation = operation;
    return operation.finally(() => {
      if (entry.operation === operation) entry.operation = null;
      entry.touched = Date.now();
    });
  }

  function cleanup(id, entry) {
    if (entry.cleanup) return entry.cleanup;
    entry.cleanup = (async () => {
      await entry.operation?.catch(() => {});
      if (entry.attachment) await store.discard(entry.attachment);
      await store.abortOwner(id);
      totalBytes -= entry.size;
      uploads.delete(id);
    })();
    // Keep failed cleanup charged to the connection; allow a retry.
    void entry.cleanup.catch(() => { entry.cleanup = null; });
    return entry.cleanup;
  }

  const timer = setInterval(() => {
    for (const [id, entry] of uploads) {
      if (!entry.operation && !entry.claimed && Date.now() - entry.touched >= IDLE_MS) void cleanup(id, entry).catch(reportCleanupFailure);
    }
  }, 30_000);
  timer.unref?.();

  function owned(id, phase) {
    current();
    const entry = uploads.get(id);
    if (!entry || entry.operation || entry.cleanup || entry.claimed || entry.phase !== phase) {
      throw new Error("SSH attachment stage is unavailable.");
    }
    return entry;
  }

  async function begin({ id, size, contentHash, ...metadata }) {
    current();
    if (typeof id !== "string" || !UUID.test(id) || uploads.has(id)
      || typeof contentHash !== "string" || !SHA256.test(contentHash)
      || !Number.isSafeInteger(size) || size < 0 || size > MAX_SELECTED_FILE_BYTES) {
      throw new Error("Invalid SSH attachment metadata.");
    }
    if (uploads.size >= MAX_SELECTED_FILES || totalBytes + size > MAX_SELECTED_TOTAL_BYTES) {
      throw new Error("SSH attachment staging limit reached (12 files, 512 MiB total).");
    }
    totalBytes += size;
    const entry = { size, contentHash };
    uploads.set(id, entry);
    try {
      return await run(entry, async () => {
        directory ??= fs.mkdtemp(path.join(home, ".client-ssh-attachments-"));
        directoryPath = await directory;
        const stage = await store.begin(id, { ...metadata, size });
        entry.stage = stage;
        entry.phase = "partial";
        return { id };
      });
    } catch (error) {
      await cleanup(id, entry).catch(reportCleanupFailure);
      throw error;
    }
  }

  function append({ id, bytes }) {
    const entry = owned(id, "partial");
    const decoded = decodeChunk(bytes);
    return run(entry, async () => {
      const result = await store.append(id, { id: entry.stage.id, bytes: decoded });
      return { bytes: result.bytes };
    });
  }

  async function finalize({ id }) {
    const entry = owned(id, "partial");
    try {
      return await run(entry, async () => {
        const { size, contentHash } = await store.finalize(id, entry.stage);
        if (size !== entry.size || contentHash !== entry.contentHash) throw new Error("SSH attachment SHA-256 or size mismatch.");
        entry.phase = "ready";
        return { id, size, contentHash };
      });
    } catch (error) {
      await cleanup(id, entry).catch(reportCleanupFailure);
      throw error;
    }
  }

  async function discard({ ids }) {
    current();
    if (!Array.isArray(ids) || ids.length > MAX_SELECTED_FILES || ids.some(id => typeof id !== "string" || !UUID.test(id))) {
      throw new Error("Invalid SSH attachment cleanup request.");
    }
    await Promise.all(ids.map(id => {
      const entry = uploads.get(id);
      if (entry && !entry.claimed) return cleanup(id, entry);
    }));
    return { discarded: true };
  }

  async function submit(handles, send) {
    const ids = new Set();
    const attachments = [];
    let sending = false;
    let entries = [];
    try {
      entries = attachmentList(handles).map(({ stage }) => {
        const id = stage?.id;
        const entry = owned(id, "ready");
        if (ids.has(id) || stage.contentHash !== entry.contentHash) throw new Error("Invalid SSH attachment submission handle.");
        ids.add(id);
        return [id, entry];
      });
      for (const [, entry] of entries) entry.claimed = true;
      for (const [id, entry] of entries) {
        current();
        const attachment = await run(entry, async () => {
          entry.attachment = await store.consume(id, entry.stage);
          return entry.attachment;
        });
        attachments.push(attachment);
      }
      current();
      sending = true;
      return await send(attachments, current);
    } catch (error) {
      throw sending ? error : notSent(error);
    } finally {
      await Promise.all(entries.map(([id, entry]) => cleanup(id, entry).catch(reportCleanupFailure)));
    }
  }

  function close() {
    if (!closing) {
      clearInterval(timer);
      closing = Promise.resolve().then(async () => {
        await Promise.all([...uploads].map(([id, entry]) => cleanup(id, entry).catch(reportCleanupFailure)));
        if (directoryPath) await fs.rm(directoryPath, { recursive: true, force: true });
      });
    }
    return closing;
  }

  return { begin, append, finalize, discard, submit, close };
}

function reportCleanupFailure(error) {
  console.error("Could not remove temporary SSH chat attachment:", error.message);
}

// Only main-process staged files enter this function, never a renderer path.
// The supplied RPC is pinned to one SSH subprocess for the entire submission.
async function submitChatWithRemoteAttachments({ rpc, method, request, attachments, revalidate }) {
  const ids = [];
  let sending = false;
  try {
    attachmentList(attachments);
    if (attachments.reduce((bytes, file) => bytes + file.size, 0) > MAX_SELECTED_TOTAL_BYTES) {
      throw new Error("SSH attachments exceed 512 MiB in total.");
    }
    const handles = [];
    for (const { payloadPath, name, label, type, lastModified, size, contentHash } of attachments) {
      revalidate();
      const id = randomUUID();
      ids.push(id);
      const options = { timeoutMs: UPLOAD_TIMEOUT_MS };
      const stage = await rpc("attachment.stageBegin", { id, name, label, type, lastModified, size, contentHash }, options);
      if (stage.id !== id) throw new Error("SSH bridge returned a different attachment stage.");
      const handle = await openOwnedFile(payloadPath);
      try {
        const stat = await handle.stat();
        if (!stat.isFile() || stat.size !== size) throw new Error("Staged attachment size changed.");
        const hash = createHash("sha256");
        const buffer = Buffer.allocUnsafe(Math.min(CHUNK_BYTES, size));
        for (let offset = 0; offset < size;) {
          const length = Math.min(buffer.length, size - offset);
          const { bytesRead } = await handle.read(buffer, 0, length, offset);
          if (!bytesRead) throw new Error("Staged attachment ended early.");
          const bytes = buffer.subarray(0, bytesRead);
          hash.update(bytes);
          revalidate();
          const progress = await rpc("attachment.stageAppend", { id, bytes: bytes.toString("base64") }, options);
          offset += bytesRead;
          if (progress.bytes !== offset) throw new Error("SSH attachment upload offset mismatch.");
        }
        if (hash.digest("hex") !== contentHash || (await handle.stat()).size !== size) throw new Error("Staged attachment SHA-256 or size changed.");
      } finally {
        await handle.close();
      }
      revalidate();
      const sealed = await rpc("attachment.stageFinalize", { id }, options);
      if (sealed.id !== id || sealed.contentHash !== contentHash || sealed.size !== size) throw new Error("SSH attachment verification failed.");
      handles.push({ stage: { id, contentHash } });
    }
    revalidate();
    sending = true;
    return await rpc(method, { ...request, attachments: handles }, { timeoutMs: CHAT_TIMEOUT_MS });
  } catch (error) {
    throw sending ? error : notSent(error);
  } finally {
    if (ids.length) await rpc("attachment.stagesDiscard", { ids }, { timeoutMs: 2_000 }).catch(() => {});
  }
}

module.exports = { attachmentList, CHUNK_BYTES, createRemoteAttachmentStore, submitChatWithRemoteAttachments, notSent };
