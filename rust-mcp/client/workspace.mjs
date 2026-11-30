/** Caller-side workpack utilities. No networking, process launch, Windows mount,
 * model calls, or ambient MCP connection. Usable in an available Node sandbox. */
import { createHash } from 'node:crypto';

export const sha256 = (text) => createHash('sha256').update(text, 'utf8').digest('hex');
export class Workspace {
  #files = new Map();
  constructor(pack) {
    if (pack?.schema !== 'runner.workpack/v1' || !Array.isArray(pack.results)) {
      throw new TypeError('Expected an actual Runner workpack, not a guessed local path.');
    }
    for (const item of pack.results) {
      if (item.ok === false) continue;
      if (typeof item.path !== 'string' || typeof item.text !== 'string') throw new TypeError('Invalid workpack item.');
      this.#files.set(item.path, Object.freeze({ ...item }));
    }
  }
  paths() { return [...this.#files.keys()]; }
  read(path) {
    const item = this.#files.get(path);
    if (!item) throw new Error(`File was not supplied in this workspace: ${path}`);
    return item.text;
  }
  json(path) {
    const item = this.#files.get(path);
    if (!item || item.offset !== 0 || item.eof !== true || item.truncated === true) {
      throw new Error('JSON parsing requires a complete supplied file.');
    }
    return JSON.parse(item.text.replace(/^\uFEFF/, ''));
  }
  search(needle, { maxMatches = 40 } = {}) {
    if (typeof needle !== 'string' || !needle) throw new TypeError('Use a nonempty literal search.');
    if (!Number.isInteger(maxMatches) || maxMatches < 1 || maxMatches > 200) throw new RangeError('maxMatches must be 1..200.');
    const matches = [];
    for (const [path, file] of this.#files) {
      for (const [index, text] of file.text.split(/\r?\n/).entries()) {
        if (text.includes(needle)) matches.push({ path, lineWithinWindow: index + 1, sourceOffset: file.offset, text });
        if (matches.length >= maxMatches) return { matches, limitReached: true };
      }
    }
    return { matches, limitReached: false };
  }
  changeIntent(path, replacement) {
    const file = this.#files.get(path);
    if (!file || typeof replacement !== 'string') throw new TypeError('A supplied file and replacement text are required.');
    if (file.offset !== 0 || !file.eof || file.truncated || !file.content_sha256 || sha256(file.text) !== file.content_sha256) {
      throw new Error('Cannot derive a write from partial, redacted or non-byte-equivalent source.');
    }
    return Object.freeze({ kind: 'runner.optimistic-write-intent/v1', path,
      expected_content_sha256: file.content_sha256, replacement_sha256: sha256(replacement), replacement,
      executed: false, note: 'Apply only through an authorized Runner job with a native preimage check. This module performs no host write.' });
  }
}
export function placeWork({ needsWindows = false, needsSignedInBrowser = false, dataAlreadyHere = false, localDatasetBytes = 0 } = {}) {
  if (needsWindows || needsSignedInBrowser) return { location: 'runner-canonical-repl', reason: 'Host-bound state stays on its authorized host.' };
  if (dataAlreadyHere) return { location: 'caller-sandbox', reason: 'Reuse supplied data and local intermediate values.' };
  if (localDatasetBytes > 512_000) return { location: 'runner-canonical-repl', reason: 'Filter near the data, then return the bounded result.' };
  return { location: 'caller-sandbox-after-workpack', reason: 'Fetch authorized bounded inputs once, then compute here.' };
}
