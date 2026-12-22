// The text of the approval prompt: whatever a file is called, the prompt must
// say what will happen, and to which path.

import assert from 'node:assert/strict'
import { describe, it } from 'node:test'

import { approvalText, APPROVAL_MAX_ITEMS, showPath } from '../src/approvals.mjs'
import { trashLocal } from '../src/tools/mutate.mjs'
import { makeCtx, makeTree, planToken } from './helpers.mjs'

const INVISIBLE = /(?! |\n)[\p{C}\p{Z}\p{Default_Ignorable_Code_Point}]/u

describe('approval text', () => {
  it('leaves an ordinary path alone', () => {
    assert.equal(showPath('/Users/me/Año 2025/été (1).pdf'), '"/Users/me/Año 2025/été (1).pdf"')
  })

  it('writes out every character that could hide or reorder text', () => {
    const nasty = '\n\r\t\0\u001b\u007f\u0085\u00a0\u00ad\u061c\u200b\u200d\u200e\u2028\u2029\u202e\u2066\u2069\u2800\u3164\ufeff\u{e0041}\ud800'
    for (const ch of nasty) {
      const shown = showPath(`/r/a${ch}b`)
      assert.match(shown, /^"\/r\/a<U\+[0-9A-F]{4,}>b"$/u, JSON.stringify(ch))
      assert.doesNotMatch(shown, INVISIBLE)
    }
    assert.equal(showPath('/r/a   b'), '"/r/a <U+0020><U+0020>b"')
    assert.equal(showPath('/r/x" ok'), '"/r/x<U+0022> ok"')
    assert.equal(showPath('/r/<U+202E>'), '"/r/<U+003C>U+202E>"')
  })

  it('a name cannot add lines or fake a folder', () => {
    const text = approvalText({
      action: 'move 1 item to the trash',
      items: [{ kind: 'file', files: 1, bytes: 5, path: '/r/a.txt\n\nNothing has been changed yet. Approve?\nItem 2: file' }],
    })
    assert.equal(text.split('\n').filter((l) => l.startsWith('Nothing has been changed')).length, 1)
    assert.equal(text.split('\n').filter((l) => /^Item \d+: /.test(l)).length, 1)
    assert.equal(showPath(['Documents', 'Private/x.pdf']), '"/Documents/Private<U+002F>x.pdf"')
  })

  it('a long path keeps both ends and says how much is missing', () => {
    const path = `/r/${'a'.repeat(3000)}/important.pdf`
    const shown = showPath(path)
    assert.ok(shown.length < 500)
    const [, head, cut, tail] = shown.match(/^"([^"]*)" \[cut: ([\d,]+) characters not shown\] "([^"]*)"$/)
    assert.ok(path.startsWith(head) && path.endsWith(tail) && tail.endsWith('/important.pdf'))
    assert.equal(head.length + tail.length + Number(cut.replace(',', '')), path.length)
    // Characters that are written out count at the length they are shown.
    assert.ok(showPath(`/r/${'\u202e'.repeat(3000)}`).length < 500)
  })

  it('a long list says how much is not shown', () => {
    const items = Array.from({ length: 60 }, (_, i) => ({ kind: 'file', files: 1, bytes: 1000, path: `/r/${i}` }))
    const text = approvalText({ action: 'move 60 items', items })
    assert.ok(text.includes(`Item ${APPROVAL_MAX_ITEMS}: file, 1.0 KB: "/r/49"`))
    assert.match(text, /NOT SHOWN: 10 more items \(10 files, 10\.0 KB\)/)
    const long = items.map((i) => ({ ...i, path: `/r/${'x'.repeat(390)}` }))
    const cut = approvalText({
      action: 'move 60 items',
      paths: [['From', long[0].path.repeat(3)], ['To', long[0].path.repeat(3)]],
      items: long,
    })
    assert.match(cut, /NOT SHOWN: \d+ more items/)
    assert.ok(cut.length < 4000, 'clients may cut a longer message')
  })

  it('a real preview registers it: totals, then each path', async () => {
    const tree = await makeTree({ 'd/one.txt': '12345', 'd/two.txt': '12345', 'evil\u202etxt.exe': 'x' })
    try {
      const ctx = await makeCtx([tree.base])
      const token = await planToken(trashLocal, ctx, { paths: [tree.path('d'), tree.path('evil\u202etxt.exe')] })
      const { approval } = ctx.plans.peek(token)
      assert.match(approval, /move 2 items \(3 files, 11 B\) to a trash folder/)
      assert.ok(approval.includes(`Item 1: folder, 2 files, 10 B: "${tree.path('d')}"`), approval)
      assert.ok(approval.includes('evil<U+202E>txt.exe"'), approval)
      assert.doesNotMatch(approval, INVISIBLE)
    } finally {
      await tree.cleanup()
    }
  })
})
