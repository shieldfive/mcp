// What the user is asked to approve, in words.
//
// A confirmed change is shown to the user in their client's own prompt before
// it runs (see confirmWithUser in server.mjs). The text is built here, from the
// same values the plan's fingerprint is built from: what will happen, how many
// files and bytes, and every path, one per line.
//
// Paths contain names other people chose. Nothing in one may change how the
// rest of the prompt reads, so:
//   - control, bidi, zero-width and other invisible characters are written out
//     as <U+202E>, as are quotes, unusual spaces and repeated spaces;
//   - a path comes after the facts about it, in quotes, and the text after it
//     starts with a Latin letter, so right-to-left letters cannot reorder those
//     facts, even in a client that shows the prompt as one paragraph;
//   - a long path keeps its start and its end, and says how much is not shown;
//   - a long list says how many items, files and bytes are not shown. The whole
//     prompt stays under 4,000 characters, because clients may cut a longer one.

import { formatBytes } from './format.mjs'

/** Lines of items, and characters of item text, one prompt may hold. */
export const APPROVAL_MAX_ITEMS = 50
export const APPROVAL_MAX_LIST_CHARS = 2_400
/** A path longer than this is cut in the middle. The end, which names the file, gets more. */
const PATH_HEAD = 140
const PATH_TAIL = 260

const INVISIBLE = /[\p{C}\p{Z}\p{Default_Ignorable_Code_Point}\u2800]/u
const MARK = /\p{M}/u
const codePoint = (ch) => `<U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}>`

/** One name or path as a list of printable pieces, one per character. */
function pieces(text, escapeSlash) {
  const chars = [...text]
  let marks = 0
  return chars.map((ch, i) => {
    marks = MARK.test(ch) ? marks + 1 : 0
    if (ch === ' ') return chars[i - 1] === ' ' ? codePoint(ch) : ch
    if (INVISIBLE.test(ch) || ch === '"' || marks > 2) return codePoint(ch)
    // A name that spells out an escape must not read as one.
    if (ch === '<' && chars[i + 1] === 'U' && chars[i + 2] === '+') return codePoint(ch)
    if (ch === '/' && escapeSlash) return codePoint(ch)
    return ch
  })
}

const width = (list) => list.reduce((n, p) => n + p.length, 0)

/**
 * A path, quoted so that it cannot disguise itself or its surroundings.
 *
 * Pass a string for a local path. Pass an array of names for a vault path: a
 * vault name can contain a slash, and must not look like a folder of its own.
 */
export function showPath(path) {
  const all = Array.isArray(path)
    ? path.flatMap((name) => ['/', ...pieces(String(name), true)])
    : pieces(String(path), false)
  if (width(all) <= PATH_HEAD + PATH_TAIL) return `"${all.join('')}"`
  let head = 0
  for (let n = 0; n + all[head].length <= PATH_HEAD; head++) n += all[head].length
  let tail = all.length
  for (let n = 0; n + all[tail - 1].length <= PATH_TAIL; tail--) n += all[tail - 1].length
  return (
    `"${all.slice(0, head).join('')}" ` +
    `[cut: ${(tail - head).toLocaleString('en-US')} characters not shown] ` +
    `"${all.slice(tail).join('')}"`
  )
}

export function count(n, noun) {
  return `${n.toLocaleString('en-US')} ${noun}${n === 1 ? '' : 's'}`
}

/** "folder, 12 files, 4.1 MB" or "file, 1.2 KB". */
export function describeItem({ kind, files, bytes, unreadable = 0 }) {
  if (kind === 'file') return `file, ${formatBytes(bytes)}`
  if (kind !== 'folder' && kind !== 'directory') return kind
  return (
    `folder, ${count(files, 'file')}, ${formatBytes(bytes)}` +
    (unreadable ? ` or more (${count(unreadable, 'item')} inside could not be read)` : '')
  )
}

/**
 * The prompt for one change.
 *
 * @param {string} action  what happens, in the server's own words
 * @param {[string, string | string[]][]} paths  label and path, always shown
 * @param {object[]} items  a list: { kind, files, bytes, path }
 * @param {string[]} notes  consequences worth knowing, in the server's own words
 */
export function approvalText({ action, paths = [], items = [], notes = [] }) {
  const listed = []
  let chars = 0
  for (const item of items) {
    const line = `Item ${listed.length + 1}: ${describeItem(item)}: ${showPath(item.path)}`
    if (listed.length === APPROVAL_MAX_ITEMS || (listed.length && chars + line.length > APPROVAL_MAX_LIST_CHARS)) break
    listed.push(line)
    chars += line.length + 1
  }
  const rest = items.slice(listed.length)
  const total = (field) => rest.reduce((n, i) => n + i[field], 0)
  return [
    `An assistant asks to ${action}.`,
    ...paths.map(([label, path]) => `${label}: ${showPath(path)}`),
    ...notes,
    ...(rest.length
      ? [
          `NOT SHOWN: ${count(rest.length, 'more item')} (${count(total('files'), 'file')}, ` +
            `${formatBytes(total('bytes'))}). To see every path, decline and ask for smaller batches.`,
        ]
      : []),
    ...listed,
    'Nothing has been changed yet. Approve?',
  ].join('\n')
}
