// The transport is one UTF-8 JSON object per line. Bound bytes before decoding
// so a disconnected or misconfigured SSH login cannot buffer an unlimited line.
const MAX_FRAME_BYTES = 16 * 1024 * 1024;

function encodeBridgeFrame(frame) {
  const bytes = Buffer.from(JSON.stringify(frame) + "\n");
  if (bytes.length > MAX_FRAME_BYTES) throw new Error("SSH bridge frame exceeds 16 MiB.");
  return bytes;
}

function readBridgeLines(input, { onLine, onError, onEnd = () => {}, maxBytes = MAX_FRAME_BYTES }) {
  let parts = [], bytes = 0, closed = false;
  function close() {
    if (closed) return;
    closed = true;
    input.off("data", data);
    input.off("end", end);
    parts = [];
    onEnd();
  }
  function fail(error) { close(); onError(error); }
  function end() { if (bytes) fail(new Error("Incomplete SSH bridge frame.")); else close(); }
  function data(chunk) {
    let start = 0;
    while (!closed && start < chunk.length) {
      const newline = chunk.indexOf(10, start);
      const stop = newline < 0 ? chunk.length : newline;
      bytes += stop - start;
      if (bytes >= maxBytes) return fail(new Error("SSH bridge frame exceeds the byte limit."));
      parts.push(chunk.subarray(start, stop));
      if (newline < 0) return;
      const line = Buffer.concat(parts, bytes).toString("utf8");
      parts = []; bytes = 0; start = stop + 1;
      onLine(line);
    }
  }
  input.on("error", error => { if (!closed) fail(error); });
  input.on("data", data);
  input.once("end", end);
  return { close };
}

module.exports = { encodeBridgeFrame, readBridgeLines };
