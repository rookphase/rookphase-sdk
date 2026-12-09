export type GuardMode = 'block' | 'monitor';
export type GuardCategory = 'sqli' | 'ssrf' | 'path_traversal' | 'vpatch' | 'ai_injection' | 'ai_pii' | 'mcp_tool' | 'heartbeat';
export interface GuardConfig {
    /** Logical service name reported to RookPhase Castle Guard. */
    service: string;
    /** Write-only HMAC-signed workspace key (rk_guard_*). */
    key?: string;
    /** Ingest URL (defaults to https://app.rookphase.com/api/v1/guard/ingest). */
    endpoint?: string;
    /** Enforcement mode for local sinks ('block' by default). */
    mode?: GuardMode;
    /** Fail-open invariant: errors inside Guard never break app traffic. */
    failMode?: 'fail_open';
    /** Telemetry batch flush cadence in ms (default 15000, 0 disables background timer). */
    flushIntervalMs?: number;
    /** Automatic liveness heartbeat cadence in ms (default 60000, 0 disables auto-heartbeat). */
    heartbeatIntervalMs?: number;
    /** Maximum queued events before dropping oldest (default 500). */
    maxQueueSize?: number;
    /** Compress outgoing batches with gzip when running on Node.js (default true). */
    gzip?: boolean;
    /** Outgoing HTTP timeout in ms (default 3000). */
    timeoutMs?: number;
    /** Custom fetch implementation (useful for testing). */
    fetchImpl?: typeof fetch;
    /** Optional non-fatal telemetry error callback. */
    onError?: (err: unknown) => void;
}
export interface GuardTelemetryEvent {
    finding_id?: string;
    service: string;
    sdk_runtime?: string;
    mode?: 'rasp' | 'telemetry';
    blocked?: boolean;
    package_purl?: string;
    symbol_or_route: string;
    category: GuardCategory;
    routes?: Record<string, number>;
    total_requests?: number;
    symbol_executions: number;
    sink_taint_hits: number;
    guard_connected: boolean;
    eval_latency_us: number;
    redacted_snippet?: string;
}
export interface GuardDecision {
    allowed: boolean;
    action: 'allow' | 'block' | 'redact' | 'monitor';
    category: GuardCategory;
    ruleId: string;
    reason: string;
    redactedText?: string;
    evalLatencyUs: number;
}
export interface FlushResult {
    sent: number;
    accepted: number;
    ok: boolean;
    status?: number;
}
/** Strips invisible Unicode tag characters (U+E0000..U+E007F) and zero-width chars used in prompt smuggling. */
export declare function normalizeUnicodePrompt(input: string): string;
/** Non-reversible secret and PII redaction (reversible tokenization is intentionally unsupported). */
export declare function redactPii(text: string): {
    redacted: string;
    matchedLabels: string[];
};
export declare class RookPhaseGuard {
    private readonly service;
    private readonly key;
    private readonly endpoint;
    private readonly mode;
    private readonly maxQueueSize;
    private readonly useGzip;
    private readonly timeoutMs;
    private readonly fetchImpl;
    private readonly onError?;
    private readonly queue;
    private timer;
    private heartbeatTimer;
    private closed;
    constructor(config: GuardConfig);
    private enqueue;
    evaluateSql(input: string, routeOrSink?: string): GuardDecision;
    evaluateSsrf(targetUrl: string, routeOrSink?: string): GuardDecision;
    evaluatePathTraversal(inputPath: string, routeOrSink?: string): GuardDecision;
    evaluateAiPrompt(prompt: string, routeOrSink?: string): GuardDecision;
    /** Lenient percent-decoder that never throws on stray `%` characters and handles double-encoding. */
    private static safePercentDecode;
    /** Node / Express / Connect middleware with strict fail-open guarantees. */
    middleware(): (req: {
        method?: string;
        url?: string;
        originalUrl?: string;
        query?: Record<string, unknown>;
    }, res: {
        statusCode: number;
        setHeader?: (k: string, v: string) => void;
        end: (body?: string) => void;
    }, next: (err?: unknown) => void) => void;
    /** Web Fetch API wrapper for Cloudflare Workers / Node / Deno / Bun handlers (fail-open). */
    wrapFetch(handler: (request: Request) => Promise<Response> | Response): (request: Request) => Promise<Response>;
    /** Queues and immediately flushes a liveness heartbeat confirming SDK connectivity. */
    sendHeartbeat(route?: string): Promise<FlushResult>;
    pendingCount(): number;
    /** Flushes queued telemetry batches to the RookPhase ingest endpoint (fail-open). */
    flush(): Promise<FlushResult>;
    shutdown(): Promise<void>;
}
export declare function initGuard(config: GuardConfig): RookPhaseGuard;
export declare function getGuard(): RookPhaseGuard | null;
export declare function flushGuard(): Promise<FlushResult>;
export declare function shutdownGuard(): Promise<void>;
//# sourceMappingURL=index.d.ts.map