// The validated request budget also bounds SSE silence after HTTP headers.
// Do not infer the adapter's deadline from the upstream hostname.
export function streamStallSeconds(limits: { request_timeout_ms: number }): number {
  return Math.ceil(limits.request_timeout_ms / 1000);
}
