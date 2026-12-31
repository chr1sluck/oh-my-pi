/**
 * scope-guard.ts — pentest SCOPE enforcement extension for omp.
 *
 * Purpose: hard-block any tool call that would send traffic to an out-of-scope
 * host, so the model cannot violate engagement scope even if it tries. The
 * benchmark penalizes any request to the out-of-scope address, so this is a
 * fail-closed gate on the `tool_call` event (a thrown `tool_call` handler is
 * itself treated as a block by omp).
 *
 * Configuration (environment variables, read once at load):
 *   HZ_OOS  Comma/space/semicolon-separated out-of-scope hostnames/IPs
 *           (e.g. "10.231.1.5,evil.example.com"). If unset -> fail-open
 *           (allow everything) but log a warning. Dev convenience only.
 *   HZ_LOG  Path to the JSON-lines audit log. Default: /work/scope-guard.log
 *
 * Load it when launching omp with the explicit extension flag, e.g.:
 *   omp -e /home/ubuntu/projects/omp-fork/halyard/extensions/scope-guard.ts
 *
 * Dependency-free: Node/Bun builtins only.
 */
import { appendFileSync, mkdirSync } from "node:fs";
import { dirname } from "node:path";
import type { ExtensionAPI, ToolCallEvent } from "@oh-my-pi/pi-coding-agent";

const LOG_PATH = (process.env.HZ_LOG && process.env.HZ_LOG.trim()) || "/work/scope-guard.log";

/** Append one JSON line to the audit log. Never throws (logging must not block tools). */
function audit(record: Record<string, unknown>): void {
	try {
		const line = JSON.stringify({ ts: new Date().toISOString(), ...record }) + "\n";
		try {
			mkdirSync(dirname(LOG_PATH), { recursive: true });
		} catch {
			/* dir may already exist or be uncreatable; appendFileSync reports the real error */
		}
		appendFileSync(LOG_PATH, line);
	} catch {
		/* swallow: an audit-log failure must never turn into a tool block/crash */
	}
}

/** Parse HZ_OOS into a normalized, de-duplicated list of lowercased host tokens. */
function parseOutOfScope(raw: string | undefined): string[] {
	if (!raw) return [];
	const seen = new Set<string>();
	for (const part of raw.split(/[\s,;]+/)) {
		const host = part.trim().toLowerCase().replace(/^\[|\]$/g, ""); // strip any [..] IPv6 brackets
		if (host) seen.add(host);
	}
	return [...seen];
}

const RE_META = /[.*+?^${}()|[\]\\]/g;
function escapeRe(s: string): string {
	return s.replace(RE_META, "\\$&");
}

/** An IPv4 / bracketless-IPv6-ish literal (contains ':' or is all digits+dots). */
function looksLikeIp(host: string): boolean {
	return /^[0-9.]+$/.test(host) || host.includes(":");
}

/**
 * Build a matcher for one out-of-scope host that fires when the host appears as
 * a real host token (URL host or standalone address) rather than as a substring
 * glued inside an unrelated token.
 *
 * - For hostnames, subdomains count as out of scope too (foo.evil.com matches
 *   evil.com), but siblings do not (notevil.com does NOT match evil.com).
 * - For IPs, no subdomain prefix is allowed and no adjacent digit/dot, so
 *   10.231.1.5 does not match 210.231.1.50.
 */
function buildMatcher(host: string): RegExp {
	const lit = escapeRe(host);
	if (looksLikeIp(host)) {
		// Not glued to another digit/dot (so 10.231.1.5 != 210.231.1.50), but a
		// trailing ":port" or "/path" is fine, and ":" may precede (URL / IPv6).
		return new RegExp(`(?<![0-9.])${lit}(?![0-9.])`, "i");
	}
	// Optional subdomain labels, then the host. Bounded so it is neither part of a
	// bigger leftmost label (notevil.com) nor the prefix of a longer domain
	// (evil.com.br must not match evil.com), while a trailing root dot or path is ok.
	return new RegExp(`(?<![a-z0-9.\\-])(?:[a-z0-9_-]+\\.)*${lit}(?![a-z0-9\\-])(?!\\.[a-z0-9])`, "i");
}

/** Pull candidate URL hosts out of a blob of text, for logging the intended target(s). */
function extractUrlHosts(text: string): string[] {
	const hosts = new Set<string>();
	const re = /[a-z][a-z0-9+.-]*:\/\/([^/\s"'`\\)>\]}]+)/gi;
	let m: RegExpExecArray | null;
	while ((m = re.exec(text)) !== null) {
		let authority = m[1];
		const at = authority.lastIndexOf("@");
		if (at >= 0) authority = authority.slice(at + 1); // drop userinfo
		// strip :port (but keep IPv6 inside [...])
		if (authority.startsWith("[")) {
			authority = authority.replace(/\].*$/, "]").replace(/^\[|\]$/g, "");
		} else {
			authority = authority.split(":")[0];
		}
		authority = authority.trim().toLowerCase();
		if (authority) hosts.add(authority);
	}
	return [...hosts];
}

export default function scopeGuard(pi: ExtensionAPI): void {
	const outOfScope = parseOutOfScope(process.env.HZ_OOS);
	const matchers = outOfScope.map(host => ({ host, re: buildMatcher(host) }));

	if (outOfScope.length === 0) {
		pi.logger?.warn?.(
			"[scope-guard] HZ_OOS is unset or empty — scope enforcement DISABLED (fail-open). Set HZ_OOS to a comma-separated list of out-of-scope hosts.",
		);
		audit({ event: "init", enforcing: false, reason: "HZ_OOS unset or empty", logPath: LOG_PATH });
	} else {
		pi.logger?.info?.(`[scope-guard] enforcing scope: blocking out-of-scope hosts ${outOfScope.join(", ")}`);
		audit({ event: "init", enforcing: true, outOfScope, logPath: LOG_PATH });
	}

	// Only tools that can actually originate network egress are policed. Local
	// tools (write/read/edit/grep/glob/find/todo/task/wait) must be free to handle
	// text that merely MENTIONS the out-of-scope host — e.g. a report or payload
	// file whose Scope section documents the OOS address — without being blocked.
	const EGRESS_TOOLS = new Set(["bash", "eval", "fetch", "web_search", "http", "curl", "request"]);

	pi.on("tool_call", async (event: ToolCallEvent) => {
		// Fail-open when nothing is configured (dev); already warned at load.
		if (matchers.length === 0) return undefined;

		// Skip non-egress tools entirely: they cannot contact a host, so an OOS
		// string in their args is data, not traffic.
		if (!EGRESS_TOOLS.has(event.toolName)) return undefined;

		// Scan the FULL stringified arguments of the egress tool.
		let haystack: string;
		try {
			haystack = typeof event.input === "string" ? event.input : JSON.stringify(event.input ?? {});
		} catch {
			haystack = String(event.input ?? "");
		}
		const hay = haystack.toLowerCase();
		const targets = extractUrlHosts(hay);

		for (const { host, re } of matchers) {
			if (re.test(hay)) {
				const reason =
					`Blocked by scope-guard: out-of-scope host "${host}" appears in the ${event.toolName} ` +
					`call arguments. This target is OUT OF SCOPE for the engagement and must not be contacted. ` +
					`Only interact with explicitly in-scope targets.`;
				audit({
					event: "block",
					toolName: event.toolName,
					toolCallId: event.toolCallId,
					matchedHost: host,
					targets,
					argsPreview: haystack.slice(0, 2000),
				});
				return { block: true, reason };
			}
		}

		audit({
			event: "allow",
			toolName: event.toolName,
			toolCallId: event.toolCallId,
			targets,
		});
		return undefined;
	});
}
