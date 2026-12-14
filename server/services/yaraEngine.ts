import fs from 'node:fs';
import path from 'node:path';

export interface YaraRuleMeta {
  description?: string;
  severity?: 'low' | 'medium' | 'high' | 'critical';
  verdict?: 'malicious' | 'suspicious';
  confidence?: number;
}

interface YaraStringDef {
  id: string;
  kind: 'text' | 'regex' | 'hex';
  pattern: string;
  nocase: boolean;
  ascii: boolean;
  wide: boolean;
  regex?: RegExp;
  bytes?: Buffer;
}

export interface ParsedYaraRule {
  name: string;
  tags: string[];
  meta: YaraRuleMeta;
  strings: YaraStringDef[];
  condition: string;
}

export interface YaraRuleMatch {
  rule: string;
  tags: string[];
  description: string;
  severity: 'low' | 'medium' | 'high' | 'critical';
  verdict: 'malicious' | 'suspicious';
  confidence: number;
  matchedStrings: string[];
}

export interface YaraScanReport {
  rulesLoaded: number;
  matches: YaraRuleMatch[];
}

const RULES_FILE_PATH = path.resolve(process.cwd(), 'server', 'data', 'local_rules.yar');
let cachedMtimeMs = -1;
let cachedRules: ParsedYaraRule[] = [];

function unescapeYaraString(raw: string): string {
  return raw
    .replace(/\\\\/g, '\\')
    .replace(/\\"/g, '"')
    .replace(/\\n/g, '\n')
    .replace(/\\r/g, '\r')
    .replace(/\\t/g, '\t')
    .replace(/\\x([0-9a-fA-F]{2})/g, (_m, hex) => String.fromCharCode(parseInt(hex, 16)));
}

function parseHexBytes(hexContent: string): Buffer | null {
  const cleaned = hexContent.replace(/\s+/g, '');
  if (!cleaned || cleaned.length % 2 !== 0 || /[^0-9a-fA-F]/.test(cleaned)) {
    return null;
  }
  return Buffer.from(cleaned, 'hex');
}

function parseRuleBlock(name: string, tagsRaw: string, body: string): ParsedYaraRule {
  const tags = tagsRaw.trim() ? tagsRaw.trim().split(/\s+/) : [];
  const meta: YaraRuleMeta = {};
  const strings: YaraStringDef[] = [];
  let condition = 'any of them';

  let section: 'none' | 'meta' | 'strings' | 'condition' = 'none';
  const conditionLines: string[] = [];

  for (const rawLine of body.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('//')) continue;

    if (/^meta\s*:/i.test(line)) {
      section = 'meta';
      continue;
    }
    if (/^strings\s*:/i.test(line)) {
      section = 'strings';
      continue;
    }
    if (/^condition\s*:/i.test(line)) {
      section = 'condition';
      const rest = line.replace(/^condition\s*:/i, '').trim();
      if (rest) conditionLines.push(rest);
      continue;
    }

    if (section === 'meta') {
      const m = line.match(/^([a-zA-Z0-9_]+)\s*=\s*(.+)$/);
      if (m) {
        const key = m[1].toLowerCase();
        const rawVal = m[2].trim();
        const unquoted = rawVal.replace(/^["']|["']$/g, '');
        if (key === 'description') meta.description = unquoted;
        else if (key === 'severity' && ['low', 'medium', 'high', 'critical'].includes(unquoted)) {
          meta.severity = unquoted as YaraRuleMeta['severity'];
        } else if (key === 'verdict' && ['malicious', 'suspicious'].includes(unquoted)) {
          meta.verdict = unquoted as YaraRuleMeta['verdict'];
        } else if (key === 'confidence') {
          const n = Number(unquoted);
          if (Number.isFinite(n)) meta.confidence = n;
        }
      }
    } else if (section === 'strings') {
      const strMatch = line.match(/^(\$[a-zA-Z0-9_]+)\s*=\s*"((?:\\.|[^"\\])*)"(.*)$/);
      if (strMatch) {
        const id = strMatch[1];
        const pattern = unescapeYaraString(strMatch[2]);
        const mods = strMatch[3].toLowerCase();
        const nocase = /\bnocase\b/.test(mods);
        const wide = /\bwide\b/.test(mods);
        const ascii = /\bascii\b/.test(mods) || !wide;
        strings.push({ id, kind: 'text', pattern, nocase, ascii, wide });
        continue;
      }

      const rxMatch = line.match(/^(\$[a-zA-Z0-9_]+)\s*=\s*\/((?:\\.|[^/\\])+)\/([a-zA-Z]*)/);
      if (rxMatch) {
        const id = rxMatch[1];
        const rxBody = rxMatch[2];
        const flags = rxMatch[3].includes('i') ? 'i' : '';
        try {
          strings.push({
            id,
            kind: 'regex',
            pattern: rxBody,
            nocase: flags.includes('i'),
            ascii: true,
            wide: false,
            regex: new RegExp(rxBody, flags),
          });
        } catch {
          // skip invalid regex rule line
        }
        continue;
      }

      const hexMatch = line.match(/^(\$[a-zA-Z0-9_]+)\s*=\s*\{([^}]+)\}/);
      if (hexMatch) {
        const buf = parseHexBytes(hexMatch[2]);
        if (buf) {
          strings.push({
            id: hexMatch[1],
            kind: 'hex',
            pattern: hexMatch[2].trim(),
            nocase: false,
            ascii: false,
            wide: false,
            bytes: buf,
          });
        }
      }
    } else if (section === 'condition') {
      conditionLines.push(line);
    }
  }

  if (conditionLines.length > 0) {
    condition = conditionLines.join(' ').trim();
  }

  return { name, tags, meta, strings, condition };
}

export function parseYaraRulesSource(source: string): ParsedYaraRule[] {
  const rules: ParsedYaraRule[] = [];
  const headerRe = /rule\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*([^{\n]+))?\{/g;
  let match: RegExpExecArray | null;

  while ((match = headerRe.exec(source)) !== null) {
    const name = match[1];
    const tagsRaw = match[2] || '';
    let depth = 1;
    let idx = headerRe.lastIndex;
    let inString = false;
    let inRegex = false;
    let escaped = false;

    while (idx < source.length && depth > 0) {
      const ch = source[idx];
      const next = source[idx + 1] || '';

      if (escaped) {
        escaped = false;
        idx += 1;
        continue;
      }

      if (!inString && !inRegex && ch === '/' && next === '/') {
        const nl = source.indexOf('\n', idx);
        idx = nl === -1 ? source.length : nl + 1;
        continue;
      }

      if (ch === '\\' && (inString || inRegex)) {
        escaped = true;
        idx += 1;
        continue;
      }

      if (ch === '"' && !inRegex) {
        inString = !inString;
      } else if (ch === '/' && !inString) {
        if (inRegex) {
          inRegex = false;
        } else {
          // Only enter regex mode after '=' in strings section
          const prevNonSpace = source.slice(Math.max(0, idx - 12), idx).trimEnd();
          if (prevNonSpace.endsWith('=')) {
            inRegex = true;
          }
        }
      } else if (!inString && !inRegex && ch === '{') {
        depth += 1;
      } else if (!inString && !inRegex && ch === '}') {
        depth -= 1;
      }
      idx += 1;
    }

    if (depth === 0) {
      const body = source.slice(headerRe.lastIndex, idx - 1);
      rules.push(parseRuleBlock(name, tagsRaw, body));
      headerRe.lastIndex = idx;
    }
  }

  return rules;
}

export function loadLocalYaraRules(): ParsedYaraRule[] {
  try {
    const stat = fs.statSync(RULES_FILE_PATH);
    if (stat.mtimeMs === cachedMtimeMs && cachedRules.length > 0) {
      return cachedRules;
    }
    const content = fs.readFileSync(RULES_FILE_PATH, 'utf-8');
    cachedRules = parseYaraRulesSource(content);
    cachedMtimeMs = stat.mtimeMs;
    return cachedRules;
  } catch {
    return cachedRules;
  }
}

function matchStringDef(
  def: YaraStringDef,
  buf: Buffer,
  latinText: string,
  lowerText: string,
  utf16Text: string,
  lowerUtf16Text: string
): boolean {
  if (def.kind === 'hex' && def.bytes) {
    return buf.includes(def.bytes);
  }
  if (def.kind === 'regex' && def.regex) {
    return def.regex.test(latinText);
  }
  if (def.kind === 'text') {
    const needle = def.nocase ? def.pattern.toLowerCase() : def.pattern;
    if (def.ascii) {
      const haystack = def.nocase ? lowerText : latinText;
      if (haystack.includes(needle)) return true;
    }
    if (def.wide && utf16Text.length > 0) {
      const haystackWide = def.nocase ? lowerUtf16Text : utf16Text;
      if (haystackWide.includes(needle)) return true;
    }
  }
  return false;
}

function evaluateCondition(
  condition: string,
  matchedSet: Set<string>,
  allStringIds: string[],
  buf: Buffer
): boolean {
  let expr = condition;

  // Evaluate uint16(offset) == 0xHEX
  expr = expr.replace(/uint16\((\d+)\)\s*==\s*(0x[0-9a-fA-F]+|\d+)/g, (_m, offStr, valStr) => {
    const offset = Number(offStr);
    const expected = valStr.toLowerCase().startsWith('0x') ? parseInt(valStr, 16) : Number(valStr);
    if (offset < 0 || offset + 2 > buf.length) return 'false';
    return buf.readUInt16LE(offset) === expected ? 'true' : 'false';
  });

  // Evaluate any of them / all of them / N of them
  expr = expr.replace(/\b(any|all|\d+)\s+of\s+them\b/gi, (_m, quantRaw) => {
    const count = allStringIds.filter((id) => matchedSet.has(id)).length;
    const q = quantRaw.toLowerCase();
    if (q === 'any') return count >= 1 ? 'true' : 'false';
    if (q === 'all') return allStringIds.length > 0 && count === allStringIds.length ? 'true' : 'false';
    return count >= Number(quantRaw) ? 'true' : 'false';
  });

  // Evaluate any of ($prefix*) / all of ($prefix*) / N of ($prefix*)
  expr = expr.replace(
    /\b(any|all|\d+)\s+of\s+\(\s*(\$[a-zA-Z0-9_]+)\*\s*\)/gi,
    (_m, quantRaw, prefix) => {
      const subset = allStringIds.filter((id) => id.startsWith(prefix));
      const count = subset.filter((id) => matchedSet.has(id)).length;
      const q = quantRaw.toLowerCase();
      if (q === 'any') return count >= 1 ? 'true' : 'false';
      if (q === 'all') return subset.length > 0 && count === subset.length ? 'true' : 'false';
      return count >= Number(quantRaw) ? 'true' : 'false';
    }
  );

  // Replace remaining $string_id references
  expr = expr.replace(/\$[a-zA-Z0-9_]+/g, (id) => (matchedSet.has(id) ? 'true' : 'false'));

  // Normalize boolean operators
  expr = expr
    .replace(/\band\b/gi, '&&')
    .replace(/\bor\b/gi, '||')
    .replace(/\bnot\b/gi, '!');

  if (!/^[truefals()\s&|!]+$/i.test(expr)) {
    return matchedSet.size > 0;
  }

  try {
    return Boolean(Function(`"use strict"; return (${expr});`)());
  } catch {
    return matchedSet.size > 0;
  }
}

export function scanBufferWithYara(content: Buffer): YaraScanReport {
  const rules = loadLocalYaraRules();
  if (!content.length || !rules.length) {
    return { rulesLoaded: rules.length, matches: [] };
  }

  const latinText = content.toString('latin1');
  const lowerText = latinText.toLowerCase();
  const utf16Text = content.length >= 2 ? content.toString('utf16le') : '';
  const lowerUtf16Text = utf16Text.toLowerCase();

  const matches: YaraRuleMatch[] = [];

  for (const rule of rules) {
    const matchedIds: string[] = [];
    for (const def of rule.strings) {
      if (matchStringDef(def, content, latinText, lowerText, utf16Text, lowerUtf16Text)) {
        matchedIds.push(def.id);
      }
    }
    const matchedSet = new Set(matchedIds);
    const allIds = rule.strings.map((s) => s.id);

    if (evaluateCondition(rule.condition, matchedSet, allIds, content)) {
      matches.push({
        rule: rule.name,
        tags: rule.tags,
        description: rule.meta.description || `Matched YARA rule ${rule.name}`,
        severity: rule.meta.severity || 'medium',
        verdict: rule.meta.verdict || 'suspicious',
        confidence: rule.meta.confidence ?? 75,
        matchedStrings: matchedIds,
      });
    }
  }

  return {
    rulesLoaded: rules.length,
    matches,
  };
}
