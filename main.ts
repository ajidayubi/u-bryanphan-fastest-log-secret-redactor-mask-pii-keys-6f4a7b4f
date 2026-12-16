// Fastest Log Secret Redactor: Mask PII & Keys (make.fun program/v1, Node 22).
//
// Reads each /input/<id>.in log and writes /output/<id>.out with, in the
// brief's exact order: (1) API tokens /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g
// become [KEY]; (2) emails /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g
// become [EMAIL]; (3) cards /\b(?:\d{4}[- ]?){3}\d{4}\b/g become [CARD].
// Every other byte is left untouched. With no /input cases it reads stdin
// and writes stdout (the public sample mode).
//
// Speed design, from measuring the three passes on the 1.8 MB practice log:
// the plain three-replace reference spends almost all of its time in the
// email pattern (about 62 ms of 74 ms locally), because the regex engine
// tries a local part at nearly every word character. The key and card
// patterns are cheap (their literal prefixes / digit groups let the engine
// skip), so those two stay as native replace calls. The email pass is a
// hand scanner anchored on '@' instead: indexOf jumps between the few
// thousand '@' bytes, the local part is the maximal run of local-part
// characters ending at the '@' (never crossing the end of the previous
// match, where the regex search would resume), and the domain end is the
// rightmost dot in the maximal domain-character run that still has at
// least two letters after it, extended over that letter run. That is
// exactly the leftmost, greediest match the regex takes: a later viable
// dot always ends the match later than an earlier one, whose letter run
// stops at that later dot. Matches are collected as slices and joined once.
//
// The text is handled as latin1, one byte per character: every character
// the three patterns name is ASCII, and a byte of a multi-byte UTF-8
// character is never ASCII, never a word character for \b, and never part
// of a match, so decoding and re-encoding as latin1 reproduces the input
// bytes exactly while keeping the string one-byte for the regex engine.
// CommonJS require on purpose: no ESM loader cost in the timed run.
const { mkdirSync, readdirSync, readFileSync, writeFileSync } = require("node:fs");

const KEYS = /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g;
const CARDS = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

// Character classes for the email scanner, one bit each:
// 1 = local part [A-Za-z0-9._%+-], 2 = domain [A-Za-z0-9.-], 4 = letter.
const CLS = new Uint8Array(256);
for (let c = 48; c <= 57; c++) CLS[c] = 3; // digits: local + domain
for (let c = 65; c <= 90; c++) CLS[c] = 7; // A-Z
for (let c = 97; c <= 122; c++) CLS[c] = 7; // a-z
CLS[46] = 3; // '.' local + domain
CLS[45] = 3; // '-' local + domain
CLS[95] = 1; // '_' local only
CLS[37] = 1; // '%' local only
CLS[43] = 1; // '+' local only

// Replace every email match in `s` with [EMAIL], regex-identical.
function redactEmails(s) {
  let at = s.indexOf("@");
  if (at === -1) return s;
  const n = s.length;
  const cls = CLS;
  const parts = [];
  let scan = 0; // where the regex search resumes (end of last match)
  let last = 0; // start of the not-yet-copied span
  while (at !== -1) {
    // Local part: maximal run of local characters ending at the '@',
    // not reaching back past `scan`.
    let a = at;
    while (a > scan && (cls[s.charCodeAt(a - 1)] & 1) !== 0) a--;
    let end = -1;
    if (a < at) {
      // Domain run: maximal run of domain characters after the '@'.
      let d = at + 1;
      while (d < n && (cls[s.charCodeAt(d)] & 2) !== 0) d++;
      // Rightmost dot with a non-empty domain part before it (p > at + 1)
      // and at least two letters after it; the match ends after those
      // letters. Scanning dots right to left, the first viable one is
      // the greedy regex choice.
      for (let p = d - 1; p > at + 1; p--) {
        if (s.charCodeAt(p) === 46) {
          let t = p + 1;
          while (t < d && (cls[s.charCodeAt(t)] & 4) !== 0) t++;
          if (t - p >= 3) {
            end = t;
            break;
          }
        }
      }
    }
    if (end !== -1) {
      parts.push(s.slice(last, a), "[EMAIL]");
      last = end;
      scan = end;
      at = s.indexOf("@", end);
    } else {
      at = s.indexOf("@", at + 1);
    }
  }
  if (last === 0) return s;
  parts.push(s.slice(last));
  return parts.join("");
}

function redact(buf) {
  let s = buf.toString("latin1");
  if (s.indexOf("_") !== -1) s = s.replace(KEYS, "[KEY]");
  s = redactEmails(s);
  s = s.replace(CARDS, "[CARD]");
  return Buffer.from(s, "latin1");
}

const inputDir = process.env.MAKEFUN_INPUT_DIR || "/input";
const outputDir = process.env.MAKEFUN_OUTPUT_DIR || "/output";
let names = null;
try {
  names = readdirSync(inputDir).filter((name) => name.endsWith(".in"));
} catch {
  names = null;
}
if (names && names.length > 0) {
  mkdirSync(outputDir, { recursive: true });
  for (const name of names) {
    const out = redact(readFileSync(inputDir + "/" + name));
    writeFileSync(outputDir + "/" + name.slice(0, -3) + ".out", out);
  }
} else {
  process.stdout.write(redact(readFileSync(0)));
}
