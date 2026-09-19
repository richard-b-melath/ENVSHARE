/**
 * Robust .env parser and serializer for EnvShare.
 *
 * Supports:
 * - KEY=VALUE definitions
 * - `export KEY=VALUE` prefixes
 * - Single-quoted strings (literal, multiline)
 * - Double-quoted strings with escape sequences (\n, \r, \t, \", \\)
 * - Inline comments (`KEY=value # note`)
 * - Preceding block and line comments (`# Database URL \n DATABASE_URL=...`)
 * - Multiline quoted values
 * - Safe formatting and serialization
 */

import { EnvironmentVariable } from '../types/models.js';
import { isLikelySensitiveKey } from '../validation/validators.js';

export interface ParseEnvOptions {
  /** Source file path to attach to parsed variables */
  sourceFile?: string;
  /** Whether to capture associated comments (default: true) */
  captureComments?: boolean;
}

export interface ParseResult {
  /** Successfully parsed variables */
  variables: EnvironmentVariable[];
  /** Map of variable key to parsed value */
  entries: Record<string, string>;
  /** Non-fatal syntax or parse warnings */
  warnings: string[];
}

/**
 * Parses a .env content string into structured EnvironmentVariable objects.
 */
export function parseEnv(content: string, options: ParseEnvOptions = {}): ParseResult {
  const variables: EnvironmentVariable[] = [];
  const entries: Record<string, string> = {};
  const warnings: string[] = [];

  if (!content || typeof content !== 'string') {
    return { variables, entries, warnings };
  }

  // Normalize line endings to \n
  const rawLines = content.replace(/\r\n/g, '\n').replace(/\r/g, '\n').split('\n');
  let pendingCommentLines: string[] = [];
  let currentLineIndex = 0;

  while (currentLineIndex < rawLines.length) {
    const originalLineNumber = currentLineIndex + 1;
    let line = rawLines[currentLineIndex];
    const trimmed = line.trim();

    // 1. Empty lines reset preceding comments
    if (trimmed.length === 0) {
      pendingCommentLines = [];
      currentLineIndex++;
      continue;
    }

    // 2. Full-line comments
    if (trimmed.startsWith('#')) {
      if (options.captureComments !== false) {
        // Strip leading # and optional leading space
        const cleanComment = trimmed.replace(/^#\s?/, '');
        pendingCommentLines.push(cleanComment);
      }
      currentLineIndex++;
      continue;
    }

    // 3. Process key=value line
    // Strip leading 'export ' if present
    let workingLine = trimmed;
    if (workingLine.startsWith('export ') || workingLine.startsWith('export\t')) {
      workingLine = workingLine.slice(7).trimStart();
    }

    const eqIndex = workingLine.indexOf('=');
    if (eqIndex === -1) {
      // Line doesn't contain an '=', skip or record warning
      warnings.push(`Line ${originalLineNumber}: Invalid line without assignment operator (=): "${line.trim()}"`);
      pendingCommentLines = [];
      currentLineIndex++;
      continue;
    }

    const rawKey = workingLine.slice(0, eqIndex).trim();
    if (!rawKey) {
      warnings.push(`Line ${originalLineNumber}: Empty variable key.`);
      pendingCommentLines = [];
      currentLineIndex++;
      continue;
    }

    let rest = workingLine.slice(eqIndex + 1).trimStart();
    let parsedValue = '';
    let inlineComment: string | undefined;

    if (rest.startsWith("'")) {
      // Single-quoted value: literal, can span multiple lines until closing quote
      let valueAccumulator = rest.slice(1);

      while (true) {
        const closeQuoteIdx = valueAccumulator.indexOf("'");
        if (closeQuoteIdx !== -1) {
          parsedValue = valueAccumulator.slice(0, closeQuoteIdx);
          const afterQuote = valueAccumulator.slice(closeQuoteIdx + 1).trim();
          if (afterQuote.startsWith('#')) {
            inlineComment = afterQuote.replace(/^#\s?/, '').trim();
          }
          break;
        } else {
          // Multiline continuation
          currentLineIndex++;
          if (currentLineIndex >= rawLines.length) {
            warnings.push(`Line ${originalLineNumber}: Unclosed single quote for key "${rawKey}".`);
            parsedValue = valueAccumulator;
            break;
          }
          valueAccumulator += '\n' + rawLines[currentLineIndex];
        }
      }
    } else if (rest.startsWith('"')) {
      // Double-quoted value: supports escapes and multiline
      let valueAccumulator = rest.slice(1);

      while (true) {
        let escaped = false;
        let closeQuoteIdx = -1;

        for (let i = 0; i < valueAccumulator.length; i++) {
          if (valueAccumulator[i] === '\\' && !escaped) {
            escaped = true;
          } else if (valueAccumulator[i] === '"' && !escaped) {
            closeQuoteIdx = i;
            break;
          } else {
            escaped = false;
          }
        }

        if (closeQuoteIdx !== -1) {
          const rawQuotedValue = valueAccumulator.slice(0, closeQuoteIdx);
          parsedValue = unescapeDoubleQuotes(rawQuotedValue);
          const afterQuote = valueAccumulator.slice(closeQuoteIdx + 1).trim();
          if (afterQuote.startsWith('#')) {
            inlineComment = afterQuote.replace(/^#\s?/, '').trim();
          }
          break;
        } else {
          // Multiline continuation
          currentLineIndex++;
          if (currentLineIndex >= rawLines.length) {
            warnings.push(`Line ${originalLineNumber}: Unclosed double quote for key "${rawKey}".`);
            parsedValue = unescapeDoubleQuotes(valueAccumulator);
            break;
          }
          valueAccumulator += '\n' + rawLines[currentLineIndex];
        }
      }
    } else {
      // Unquoted value: parse until inline comment `#` or end of line
      // Note: # inside unquoted string preceded by whitespace is treated as comment
      const commentIndex = rest.search(/(^|\s)#/);
      if (commentIndex !== -1) {
        parsedValue = rest.slice(0, commentIndex).trim();
        const rawComment = rest.slice(commentIndex).trim();
        inlineComment = rawComment.replace(/^#\s?/, '').trim();
      } else {
        parsedValue = rest.trim();
      }
    }

    // Combine preceding comment block and inline comment if any
    let combinedComment: string | undefined;
    const commentParts: string[] = [];
    if (pendingCommentLines.length > 0) {
      commentParts.push(pendingCommentLines.join('\n'));
    }
    if (inlineComment) {
      commentParts.push(inlineComment);
    }
    if (commentParts.length > 0) {
      combinedComment = commentParts.join('\n');
    }

    const envVar: EnvironmentVariable = {
      key: rawKey,
      value: parsedValue,
      comment: combinedComment,
      line: originalLineNumber,
      isSensitive: isLikelySensitiveKey(rawKey),
      sourceFile: options.sourceFile
    };

    variables.push(envVar);
    entries[rawKey] = parsedValue;

    // Reset comment accumulator for next variable
    pendingCommentLines = [];
    currentLineIndex++;
  }

  return { variables, entries, warnings };
}

/**
 * Handles escape sequence replacements in double-quoted string literals.
 */
function unescapeDoubleQuotes(str: string): string {
  return str.replace(/\\([nrtbfv"'\\])/g, (_, char) => {
    switch (char) {
      case 'n':
        return '\n';
      case 'r':
        return '\r';
      case 't':
        return '\t';
      case 'b':
        return '\b';
      case 'f':
        return '\f';
      case 'v':
        return '\v';
      case '"':
        return '"';
      case "'":
        return "'";
      case '\\':
        return '\\';
      default:
        return `\\${char}`;
    }
  });
}

/**
 * Serializes an array of EnvironmentVariable objects into standard .env file format.
 */
export function serializeEnv(variables: EnvironmentVariable[]): string {
  const output: string[] = [];

  for (const v of variables) {
    if (v.comment) {
      const commentLines = v.comment.split('\n');
      for (const line of commentLines) {
        output.push(`# ${line}`);
      }
    }

    const val = v.value ?? '';
    const formattedVal = formatEnvValue(val);
    output.push(`${v.key}=${formattedVal}`);
  }

  return output.join('\n') + (output.length > 0 ? '\n' : '');
}

/**
 * Quotes and escapes an environment variable value if necessary.
 */
export function formatEnvValue(value: string): string {
  if (value === '') {
    return '';
  }

  const needsQuotes =
    value.includes('\n') ||
    value.includes('\r') ||
    value.includes(' ') ||
    value.includes('\t') ||
    value.includes('#') ||
    value.includes('"') ||
    value.includes("'") ||
    value.startsWith(' ') ||
    value.endsWith(' ');

  if (!needsQuotes) {
    return value;
  }

  // Prefer double quotes with escaping
  const escaped = value
    .replace(/\\/g, '\\\\')
    .replace(/"/g, '\\"')
    .replace(/\n/g, '\\n')
    .replace(/\r/g, '\\r')
    .replace(/\t/g, '\\t');

  return `"${escaped}"`;
}
