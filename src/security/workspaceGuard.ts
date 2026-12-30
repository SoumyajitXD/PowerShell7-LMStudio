import { realpathSync } from "fs";
import { dirname, isAbsolute, normalize, resolve } from "path";

/**
 * Canonicalize a path for boundary comparison:
 * - Resolves relative paths against `cwd`.
 * - Resolves symlinks/junctions via `realpathSync` on the target or nearest
 *   existing ancestor directory (so non-existent write targets still detect
 *   junction escapes in their parent directory!).
 */
export function canonicalizePath(targetPath: string, cwd: string): string {
  const cleaned = targetPath.trim().replace(/^['"]|['"]$/g, "");
  const absolute = isAbsolute(cleaned) ? resolve(cleaned) : resolve(cwd, cleaned);

  // Walk upward until an existing path is found, resolve realpath, then re-append tail.
  let current = absolute;
  const tailSegments: string[] = [];

  for (let i = 0; i < 64; i++) {
    try {
      const real = realpathSync.native ? realpathSync.native(current) : realpathSync(current);
      const joined = tailSegments.length > 0 ? resolve(real, ...tailSegments.reverse()) : real;
      return normalize(joined);
    } catch {
      const parent = dirname(current);
      if (parent === current) {
        return normalize(absolute);
      }
      const seg = current.slice(parent.length).replace(/^[\\/]+/, "");
      if (seg) tailSegments.push(seg);
      current = parent;
    }
  }

  return normalize(absolute);
}

function normalizeForCompare(p: string): string {
  const n = normalize(p).replace(/[\\/]+$/, "");
  return process.platform === "win32" ? n.toLowerCase() : n;
}

/**
 * Returns true if the string contains unexpanded PowerShell variable/subexpression syntax.
 */
export function hasUnexpandedPsExpression(text: string): boolean {
  return /\$[a-zA-Z_:{(]|\$\(|\$\{/.test(text);
}

/**
 * Strip one pair of matching surrounding quotes.
 */
export function unquoteArg(raw: string): string {
  const t = raw.trim();
  if (
    (t.startsWith('"') && t.endsWith('"') && t.length >= 2) ||
    (t.startsWith("'") && t.endsWith("'") && t.length >= 2)
  ) {
    return t.slice(1, -1);
  }
  return t;
}

/**
 * Lookup an environment variable case-insensitively.
 */
function lookupEnv(name: string, env: NodeJS.ProcessEnv): string | undefined {
  const upper = name.toUpperCase();
  for (const [k, v] of Object.entries(env)) {
    if (k.toUpperCase() === upper && typeof v === "string" && v.length > 0) {
      return v;
    }
  }
  if (upper === "HOME") {
    return lookupEnv("USERPROFILE", env);
  }
  return undefined;
}

/**
 * Expand a PowerShell path expression against finite variable assignments and
 * the real sanitized environment (fail-closed on any unresolved variable,
 * unresolved $env:*, or dynamic subexpression).
 */
export function resolveStaticPathCandidates(
  rawExpr: string,
  options: {
    varMap: Map<string, string[] | "dynamic">;
    env?: NodeJS.ProcessEnv;
    isSingleQuotedLiteral?: boolean;
    maxAlternatives?: number;
  },
): { resolved: true; candidates: string[] } | { resolved: false; reason: string } {
  const maxAlt = options.maxAlternatives ?? 64;
  const env = options.env ?? process.env;
  const trimmed = rawExpr.trim();

  if (options.isSingleQuotedLiteral) {
    return { resolved: true, candidates: [unquoteArg(trimmed)] };
  }

  // Handle simple parenthesized Join-Path calls: (Join-Path 'a' 'b') or (Join-Path $env:TEMP 'x.txt')
  const parenJoin = trimmed.match(/^\(\s*Join-Path\s+(.+)\s*\)$/i);
  if (parenJoin) {
    const parts = splitSimplePsArgs(parenJoin[1]);
    if (parts.length >= 2) {
      let acc: string[] = [];
      for (const p of parts) {
        if (/^-/i.test(p)) continue;
        const isLit = p.startsWith("'") && p.endsWith("'") && p.length >= 2;
        const sub = resolveStaticPathCandidates(p, {
          varMap: options.varMap,
          env,
          isSingleQuotedLiteral: isLit,
          maxAlternatives: maxAlt,
        });
        if (!sub.resolved) return sub;
        if (acc.length === 0) {
          acc = sub.candidates;
        } else {
          const next: string[] = [];
          for (const a of acc) {
            for (const b of sub.candidates) {
              next.push(resolve(a, b));
              if (next.length > maxAlt) {
                return { resolved: false, reason: `Path expression '${trimmed}' expands to too many alternatives.` };
              }
            }
          }
          acc = next;
        }
      }
      if (acc.length > 0) return { resolved: true, candidates: acc };
    }
    return { resolved: false, reason: `Dynamic Join-Path expression '${trimmed}' cannot be statically verified.` };
  }

  // Fail closed on subexpressions $(...) or scriptblocks/parenthesized expressions
  if (trimmed.includes("$(") || (trimmed.startsWith("(") && trimmed.endsWith(")"))) {
    return { resolved: false, reason: `Dynamic subexpression '${trimmed}' cannot be statically verified (fail-closed).` };
  }

  const inner = unquoteArg(trimmed);

  // If no '$' at all, it's already concrete.
  if (!inner.includes("$")) {
    return { resolved: true, candidates: [inner] };
  }

  // Reject complex ${...} or backtick escapes inside variable expansions
  if (inner.includes("${")) {
    return { resolved: false, reason: `Dynamic expression '${trimmed}' cannot be statically verified (fail-closed).` };
  }

  const tokenRegex = /\$(env:[a-zA-Z_][a-zA-Z0-9_]*|[a-zA-Z_][a-zA-Z0-9_]*)/g;
  const expandOne = (
    str: string,
    depth: number,
  ): { resolved: true; candidates: string[] } | { resolved: false; reason: string } => {
    if (depth > 4) {
      return { resolved: false, reason: `Variable expansion depth exceeded for '${trimmed}' (fail-closed).` };
    }
    if (!str.includes("$")) {
      return { resolved: true, candidates: [str] };
    }
    tokenRegex.lastIndex = 0;
    const match = tokenRegex.exec(str);
    if (!match) {
      // Contains '$' we couldn't parse (e.g. $global:foo, $(), etc.) -> fail closed
      return { resolved: false, reason: `Unresolved variable/expression in '${trimmed}' (fail-closed).` };
    }
    const fullMatch = match[0];
    const tokenName = match[1];
    let replacements: string[] | undefined;

    if (/^env:/i.test(tokenName)) {
      const envName = tokenName.slice(4);
      const val = lookupEnv(envName, env);
      if (!val) {
        return {
          resolved: false,
          reason: `Unresolved environment variable '$env:${envName}' in '${trimmed}' (treated as outside workspace, fail-closed).`,
        };
      }
      replacements = [val];
    } else if (tokenName.toUpperCase() === "HOME") {
      const val = lookupEnv("USERPROFILE", env) ?? lookupEnv("HOME", env);
      if (!val) {
        return { resolved: false, reason: `Unresolved '$HOME' in '${trimmed}' (fail-closed).` };
      }
      replacements = [val];
    } else {
      const assigned = options.varMap.get(tokenName.toLowerCase());
      if (!assigned || assigned === "dynamic") {
        return {
          resolved: false,
          reason: `Unresolved dynamic variable '${fullMatch}' in '${trimmed}' (fail-closed).`,
        };
      }
      replacements = assigned;
    }

    const before = str.slice(0, match.index);
    const after = str.slice(match.index + fullMatch.length);
    const results: string[] = [];

    for (const rep of replacements) {
      const subRes = expandOne(rep, depth + 1);
      if (!subRes.resolved) return subRes;
      for (const expandedRep of subRes.candidates) {
        const restRes = expandOne(after, depth + 1);
        if (!restRes.resolved) return restRes;
        for (const expandedAfter of restRes.candidates) {
          results.push(`${before}${expandedRep}${expandedAfter}`);
          if (results.length > maxAlt) {
            return { resolved: false, reason: `Variable expansion for '${trimmed}' exceeds limit (fail-closed).` };
          }
        }
      }
    }
    return { resolved: true, candidates: [...new Set(results)] };
  };

  return expandOne(inner, 0);
}

function splitSimplePsArgs(raw: string): string[] {
  const out: string[] = [];
  let current = "";
  let quote: string | null = null;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (quote) {
      current += ch;
      if (ch === quote) quote = null;
    } else if (ch === '"' || ch === "'") {
      quote = ch;
      current += ch;
    } else if (/\s/.test(ch)) {
      if (current) {
        out.push(current);
        current = "";
      }
    } else {
      current += ch;
    }
  }
  if (current) out.push(current);
  return out;
}

export function isPathInsideRoots(
  candidatePath: string,
  cwd: string,
  workspaceRoots: string[],
): { inside: boolean; canonicalPath: string; matchedRoot?: string } {
  // Safety backstop: NEVER treat an unexpanded $env: or $var path as relative inside cwd.
  const cleaned = unquoteArg(candidatePath);
  if (hasUnexpandedPsExpression(cleaned)) {
    return { inside: false, canonicalPath: cleaned };
  }

  const canonicalCandidate = canonicalizePath(cleaned, cwd);
  const candidateCmp = normalizeForCompare(canonicalCandidate);

  for (const root of workspaceRoots) {
    if (!root || !root.trim()) continue;
    const canonicalRoot = canonicalizePath(root, root);
    const rootCmp = normalizeForCompare(canonicalRoot);
    if (candidateCmp === rootCmp) {
      return { inside: true, canonicalPath: canonicalCandidate, matchedRoot: canonicalRoot };
    }
    const sep = process.platform === "win32" ? "\\" : "/";
    if (candidateCmp.startsWith(rootCmp + sep)) {
      return { inside: true, canonicalPath: canonicalCandidate, matchedRoot: canonicalRoot };
    }
  }

  return { inside: false, canonicalPath: canonicalCandidate };
}

/**
 * Heuristic check for whether a CLI argument looks like a filesystem path
 * (drive letter, UNC path, relative `..`, `./`, `.\`, path separator, or `$env:*` / `$HOME`).
 */
export function looksLikePathArg(arg: string): boolean {
  const cleaned = unquoteArg(arg);
  if (!cleaned || cleaned.startsWith("-")) return false;
  if (/^[a-zA-Z]:[\\/]/.test(cleaned)) return true;
  if (cleaned.startsWith("\\\\") || cleaned.startsWith("//")) return true;
  if (cleaned === ".." || cleaned.startsWith("..\\") || cleaned.startsWith("../")) return true;
  if (cleaned.startsWith(".\\") || cleaned.startsWith("./")) return true;
  if (cleaned.startsWith("/") || cleaned.startsWith("\\")) return true;
  if (/\$env:[a-zA-Z_][a-zA-Z0-9_]*/i.test(cleaned)) return true;
  if (/\$home\b/i.test(cleaned)) return true;
  return false;
}

/**
 * Detect non-filesystem sensitive PSDrive prefixes such as `Env:\PATH`,
 * `HKLM:\Software`, `HKCU:\`, `Cert:\`, `Alias:\`, `Function:\`, `Variable:\`, `WSMan:\`.
 */
export function getSensitivePsDrivePrefix(arg: string): string | undefined {
  const cleaned = unquoteArg(arg);
  if (!cleaned || cleaned.startsWith("-")) return undefined;
  const match = cleaned.match(/^(env|hklm|hkcu|hkcr|hku|hkcc|cert|alias|function|variable|wsman):/i);
  return match ? match[1].toLowerCase() : undefined;
}
