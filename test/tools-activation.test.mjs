/**
 * 激活面回归测试：真的把 `lib/redteam/tools.js` 装起来跑一遍 apply(ctx)。
 *
 * 存在的理由：1.2.0 把作战编排工具拆到 tool-operations.js 后，tools.js 里那行
 * `registerOperationsTools({ ... storeForSid ... })` 引用了一个**从未定义的标识符**。
 * 单测只直接调 registerOperationsTools，绕过了 tools.js，所以全部通过；
 * 真机上预设却直接 `registered-broken: storeForSid is not defined`，整个红队模式变「不可用」。
 * 这个用例用桩把 defineTool / ctx 补上，让 apply() 真正执行到每一行注册语句，
 * 把「模块加载期 / 激活期的未定义引用」提前暴露在 CI 里。
 */
import { mkdtempSync, mkdirSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import test from 'node:test'
import assert from 'node:assert/strict'

const TOOLS_URL = new URL('../lib/redteam/tools.js', import.meta.url)

/** 造一个假的 DSH_HOME，让 tools.js 能 resolve 到 @deepseek-ai/dsh-tools（真实包在测试机不存在）。 */
function makeFakeHome() {
  const home = mkdtempSync(join(tmpdir(), 'dsh-home-'))
  writeFileSync(join(home, 'package.json'), JSON.stringify({ name: 'fake-home', version: '0.0.0' }))
  const pkgDir = join(home, 'node_modules', '@deepseek-ai', 'dsh-tools')
  mkdirSync(pkgDir, { recursive: true })
  writeFileSync(join(pkgDir, 'package.json'), JSON.stringify({
    name: '@deepseek-ai/dsh-tools', version: '0.0.0', type: 'module', main: 'index.js',
  }))
  writeFileSync(join(pkgDir, 'index.js'), 'export function defineTool(definition) { return definition }\nexport default { defineTool }\n')
  return home
}

const OPS_TOOLS = [
  'redteam_evidence_add', 'redteam_evidence_list', 'redteam_evidence_get', 'redteam_evidence_audit',
  'redteam_task_create', 'redteam_task_list', 'redteam_task_lease', 'redteam_task_update', 'redteam_task_recover',
  'redteam_trace_list',
  'redteam_doctor', 'redteam_next_action',
]

test('tools.js 能完成激活注册（未定义标识符会在这一步炸）', async () => {
  const home = makeFakeHome()
  const previousHome = process.env.DSH_HOME
  process.env.DSH_HOME = home
  try {
    const module = await import(TOOLS_URL.href)
    const registered = []
    const ctx = {
      tools: { register: (definition) => registered.push(definition) },
      logger: { warn: () => {}, info: () => {}, debug: () => {} },
      effect: (fn) => { fn(); return () => {} },
      on: () => () => {},
      get: () => undefined,
    }

    assert.doesNotThrow(() => module.apply(ctx), 'apply(ctx) 不允许抛错，否则预设会被判 registered-broken')

    assert.ok(registered.length >= 60, `注册工具数偏少：${registered.length}`)
    const names = new Set(registered.map((definition) => definition.name))
    assert.equal(names.size, registered.length, '存在重名工具')
    for (const name of OPS_TOOLS) {
      assert.ok(names.has(name), `缺少 1.2.0 作战编排工具：${name}`)
    }
  } finally {
    if (previousHome === undefined) delete process.env.DSH_HOME
    else process.env.DSH_HOME = previousHome
    rmSync(home, { recursive: true, force: true })
  }
})