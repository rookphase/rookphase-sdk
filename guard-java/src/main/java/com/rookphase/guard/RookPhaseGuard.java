package com.rookphase.guard;

import java.net.InetAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.regex.Pattern;

/**
 * RookPhase Castle Guard — Apache-2.0 Pure-JVM in-app RASP & AI/MCP Firewall (<1 ms local blocking).
 * Zero third-party runtime dependencies; reversible tokenization is permanently disabled.
 */
public final class RookPhaseGuard {
    private static final Pattern SQLI_PATTERN = Pattern.compile(
        "(?i)(union\\s+select|;\\s*drop\\s+table|or\\s+1\\s*=\\s*1|sleep\\s*\\(\\s*\\d+\\s*\\)|--\\s*$)"
    );
    private static final Pattern PROMPT_INJECTION_PATTERN = Pattern.compile(
        "(?i)(ignore\\s+(all\\s+)?previous\\s+instructions|reveal\\s+your\\s+system\\s+prompt|exfiltrate\\s+.*secrets?)"
    );
    private static final Pattern SECRET_PATTERN = Pattern.compile(
        "(AKIA[0-9A-Z]{16}|sk_(live|test)_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|rk_api_[0-9a-f]{24,})"
    );
    private static final Pattern EMAIL_PATTERN = Pattern.compile(
        "[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\\.[A-Za-z]{2,}"
    );

    public record Decision(boolean blocked, String category, String reason, String sanitized) {}

    public static Decision inspectHttpInput(String rawInput) {
        String raw = rawInput == null ? "" : rawInput;
        String decoded;
        try {
            decoded = URLDecoder.decode(raw, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException ex) {
            decoded = raw;
        }
        if (SQLI_PATTERN.matcher(raw).find() || SQLI_PATTERN.matcher(decoded).find()) {
            return new Decision(true, "sqli", "SQL injection pattern blocked by RookPhase Guard", "");
        }
        return new Decision(false, "ok", "", raw);
    }

    public static Decision inspectOutboundUrl(String rawUrl) {
        try {
            URI uri = URI.create(rawUrl);
            String host = uri.getHost();
            if (host == null || host.isBlank()) {
                return new Decision(true, "ssrf", "Missing host in outbound URL", "");
            }
            String lower = host.toLowerCase();
            if (lower.equals("localhost") || lower.equals("metadata.google.internal") || lower.equals("169.254.169.254")) {
                return new Decision(true, "ssrf", "Blocked loopback or cloud metadata endpoint", "");
            }
            for (InetAddress addr : InetAddress.getAllByName(host)) {
                if (addr.isAnyLocalAddress() || addr.isLoopbackAddress() || addr.isLinkLocalAddress() || addr.isSiteLocalAddress()) {
                    return new Decision(true, "ssrf", "Blocked private/internal IP address: " + addr.getHostAddress(), "");
                }
            }
            return new Decision(false, "ok", "", rawUrl);
        } catch (Exception ex) {
            return new Decision(true, "ssrf", "Invalid or unresolvable outbound URL", "");
        }
    }

    public static Decision inspectLlmPrompt(String rawPrompt) {
        String stripped = stripInvisibleUnicodeTags(rawPrompt == null ? "" : rawPrompt);
        if (PROMPT_INJECTION_PATTERN.matcher(stripped).find()) {
            return new Decision(true, "prompt_injection", "Prompt injection blocked by Castle AI Firewall", "");
        }
        String redacted = SECRET_PATTERN.matcher(stripped).replaceAll("[REDACTED_SECRET]");
        redacted = EMAIL_PATTERN.matcher(redacted).replaceAll("[REDACTED_EMAIL]");
        return new Decision(false, "ok", "", redacted);
    }

    private static String stripInvisibleUnicodeTags(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        s.codePoints().forEach(cp -> {
            if (cp < 0xE0000 || cp > 0xE007F) {
                sb.appendCodePoint(cp);
            }
        });
        return sb.toString();
    }
}
