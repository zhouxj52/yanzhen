// Renewal only. Nothing in this channel changes a verdict or a test count.
// Older Vitest emits task updates, current versions emit test case callbacks.
import { writeFileSync, renameSync } from 'node:fs'

export default class ProgressReporter {
  #seen = new Set()
  #done(id) {
    if (typeof id !== 'string' || !id || this.#seen.has(id)) return
    this.#seen.add(id)
    try {
      writeFileSync('/tmp/yz-progress.next', String(this.#seen.size), {flag: 'wx'})
      renameSync('/tmp/yz-progress.next', '/tmp/yz-progress')
    } catch {
      // A missing heartbeat must never replace the project's JUnit result.
    }
  }
  onTestCaseResult(test) {
    this.#done(test.id)
  }
  onTaskUpdate(packs) {
    for (const [id, result] of packs ?? []) {
      if (['pass', 'fail', 'skip', 'todo'].includes(result?.state)) this.#done(id)
    }
  }
}
