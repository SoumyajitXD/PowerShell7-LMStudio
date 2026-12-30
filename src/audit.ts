import { createHash } from "crypto";
import { appendFile, mkdir, rename, stat } from "fs/promises";
import { dirname, isAbsolute, resolve } from "path";

const SECRET_VALUE_PATTERNS: RegExp[] = [
  /(sk-[A-Za-z0-9_-]{12,})/g,
  /(gh[pousr]_[A-Za-z0-9_]{16,})/g,
  /(AIza[0-9A-Za-z\-_]{20,})/g,
  /(AKIA[0-9A-Z]{16})/g,
  /(Bearer\s+)[A-Za-z0-9\-._~+/]+=*/gi,
  /((?:password|passwd|token|api[_-]?key|secret|client_secret)\s*[:=]\s*["']?)([^\s"',;]+)/gi,
];

export function sha256(text: string): string {
  return createHash("sha256").update(text, "utf8").digest("hex");
}

export function resolveConfiguredPath(configuredPath: string, baseDir: string): string {
  if (isAbsolute(configuredPath)) {
    return resolve(configuredPath);
  }
  return resolve(baseDir, configuredPath);
}

export function redactSecrets(input: string): string {
  let out = input;
  for (const pattern of SECRET_VALUE_PATTERNS) {
    out = out.replace(pattern, (...args: string[]) => {
      if (args.length >= 4 && typeof args[2] === "string" && args[1].length > 0 && /[:=]|bearer/i.test(args[1])) {
        return `${args[1]}[REDACTED]`;
      }
      return "[REDACTED]";
    });
  }
  return out;
}

function sanitizeAuditValue(value: unknown): unknown {
  if (typeof value === "string") {
    return redactSecrets(value);
  }
  if (Array.isArray(value)) {
    return value.map(sanitizeAuditValue);
  }
  if (value && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      if (/^(password|token|secret|apiKey|authorization)$/i.test(k)) {
        out[k] = "[REDACTED]";
      } else {
        out[k] = sanitizeAuditValue(v);
      }
    }
    return out;
  }
  return value;
}

export async function appendAuditLog(
  auditLogPath: string,
  entry: Record<string, unknown>,
  maxBytes = 5 * 1024 * 1024,
): Promise<void> {
  try {
    await mkdir(dirname(auditLogPath), { recursive: true });
    try {
      const info = await stat(auditLogPath);
      if (info.size >= maxBytes) {
        const rotatedPath = `${auditLogPath}.1`;
        await rename(auditLogPath, rotatedPath);
      }
    } catch {
      // Log file does not exist yet.
    }

    const sanitized = sanitizeAuditValue({
      ts: new Date().toISOString(),
      ...entry,
    });
    await appendFile(auditLogPath, `${JSON.stringify(sanitized)}\n`, "utf8");
  } catch {
    // Audit logging must never crash tool execution.
  }
}
