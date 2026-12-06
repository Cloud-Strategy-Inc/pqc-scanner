// Blanks out comments in Swift, Kotlin, Java, JS/TS, Go, Python and C# source so scanner rules
// only match code. String literals are kept (rules read algorithm names from
// them), and every removed character becomes a space, so offsets and line
// numbers stay the same as in the original file. Newlines are kept.
//
// This is a lexer, not a parser: it knows about // and /* */ comments (nested
// in Swift and Kotlin), "..." and '...' strings, Swift/Kotlin """ blocks and
// JS template literals. Template ${...} expressions are treated as part of
// the string. A JS regex literal that contains // or /* can confuse it; the
// worst case is a missed or extra finding in that file.

// Go: // and /* */, "..." strings, `raw` strings and 'r' runes. Python: #
// comments, '...' / "..." and triple-quoted strings. C#: // and /* */,
// "...", verbatim @"..." (with "" escapes), raw """ strings and char literals.

export type Language = "swift" | "kotlin" | "java" | "javascript" | "go" | "python" | "csharp";

export const LANGUAGES: Language[] = ["swift", "kotlin", "java", "javascript", "go", "python", "csharp"];

const blank = (s: string) => s.replace(/[^\n]/g, " ");

/**
 * `stringMask`, when given (length >= src.length), gets 1 at every offset
 * inside a string or char literal (quotes excluded), so callers can ignore
 * API-call patterns that only appear inside strings.
 */
export function stripComments(src: string, lang: Language, stringMask?: Uint8Array): string {
  // Marks the inside of a literal that spans [start, end) with `open` quote chars at the start.
  const markString = (start: number, end: number, open: number, close = 1) => {
    if (!stringMask) return;
    for (let k = start + open; k < end - close && k < stringMask.length; k++) stringMask[k] = 1;
  };
  const nestedBlocks = lang === "swift" || lang === "kotlin";
  const tripleQuotes = lang === "swift" || lang === "kotlin" || lang === "java" || lang === "python" || lang === "csharp";
  const singleQuoteStrings = lang === "javascript" || lang === "python";
  const backtickStrings = lang === "javascript" || lang === "go";
  const hashComments = lang === "python";
  const slashComments = lang !== "python";
  const verbatimStrings = lang === "csharp";

  let out = "";
  let i = 0;
  const n = src.length;

  while (i < n) {
    const c = src[i];
    const next = src[i + 1];

    // Python line comment.
    if (hashComments && c === "#") {
      let j = src.indexOf("\n", i);
      if (j === -1) j = n;
      out += blank(src.slice(i, j));
      i = j;
      continue;
    }

    // C# verbatim string @"..." or $@"..." / @$"...": "" is an escaped quote, newlines allowed.
    if (verbatimStrings && c === "@" && next === '"') {
      let j = i + 2;
      while (j < n) {
        if (src[j] === '"' && src[j + 1] === '"') j += 2;
        else if (src[j] === '"') break;
        else j++;
      }
      j = Math.min(j + 1, n);
      out += src.slice(i, j);
      markString(i, j, 2);
      i = j;
      continue;
    }

    // Line comment.
    if (slashComments && c === "/" && next === "/") {
      let j = src.indexOf("\n", i);
      if (j === -1) j = n;
      out += blank(src.slice(i, j));
      i = j;
      continue;
    }

    // Block comment.
    if (slashComments && c === "/" && next === "*") {
      let depth = 1;
      let j = i + 2;
      while (j < n && depth > 0) {
        if (src[j] === "*" && src[j + 1] === "/") {
          depth--;
          j += 2;
        } else if (nestedBlocks && src[j] === "/" && src[j + 1] === "*") {
          depth++;
          j += 2;
        } else {
          j++;
        }
      }
      out += blank(src.slice(i, j));
      i = j;
      continue;
    }

    // Triple-quoted string block (Python also uses ''').
    if (tripleQuotes && (src.startsWith('"""', i) || (lang === "python" && src.startsWith("'''", i)))) {
      const q = src.slice(i, i + 3);
      const end = src.indexOf(q, i + 3);
      const j = end === -1 ? n : end + 3;
      out += src.slice(i, j);
      markString(i, j, 3, 3);
      i = j;
      continue;
    }

    // Kotlin/Java/Go/C# char literal, e.g. '"' or '\'', so its quote isn't read as a string start.
    if (!singleQuoteStrings && c === "'") {
      const m = /^'(?:\\u[0-9a-fA-F]{4}|\\.|[^'\\\n])'/.exec(src.slice(i, i + 9));
      if (m) {
        out += m[0];
        markString(i, i + m[0].length, 1);
        i += m[0].length;
        continue;
      }
    }

    // Ordinary string.
    if (c === '"' || (singleQuoteStrings && c === "'") || (backtickStrings && c === "`")) {
      let j = i + 1;
      while (j < n && src[j] !== c) {
        if (src[j] === "\\" && !(lang === "go" && c === "`")) j++;
        // Unterminated "..." or '...' ends at the line break. Go raw `...` has no escapes.
        else if (c !== "`" && src[j] === "\n") break;
        j++;
      }
      j = Math.min(j + 1, n);
      out += src.slice(i, j);
      markString(i, j, 1);
      i = j;
      continue;
    }

    out += c;
    i++;
  }
  return out;
}
