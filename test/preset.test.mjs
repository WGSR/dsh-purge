import test from 'node:test'
import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import { DEFAULT_PROMPTS } from '../lib/redteam/store-core.js'

const read = (relative) => readFileSync(fileURLToPath(new URL(`../${relative}`, import.meta.url)), 'utf8')

test('预设关键段与五个执行角色稿保持完整', () => {
  const preset = read('presets/redteam/agent.cordis.yml')
  for (const required of ['id: anchor-gate', 'redteamRole: <code>', "name: '@deepseek-ai/dsh-tool-subagent-control'", 'toolName: subagent']) {
    assert.ok(preset.includes(required), `预设缺少关键段：${required}`)
  }
  for (const role of ['recon', 'assess', 'vuln-scan', 'exploit', 'internal']) {
    assert.ok(Buffer.byteLength(DEFAULT_PROMPTS[role] || '', 'utf8') > 1000, `${role} 角色稿异常为空或过短`)
  }
  assert.ok(DEFAULT_PROMPTS.plan.includes('redteam_task_create'))
  assert.ok(DEFAULT_PROMPTS.plan.includes('redteam_agent_slot'))
})

test('recon 默认角色稿保留 GET 取头与 HEAD 复核规则', () => {
  const recon = DEFAULT_PROMPTS.recon
  assert.ok(recon.includes('curl -sS -D - -o /dev/null'))
  assert.ok(recon.includes('HEAD'))
  assert.ok(recon.includes('GoAhead'))
})

test('包版本、发布说明和升级文档一致', () => {
  const pkg = JSON.parse(read('package.json'))
  const notes = read('release-notes.md')
  assert.ok(/^1\.2\.\d+$/.test(pkg.version), `版本号形态异常：${pkg.version}`)
  assert.ok(notes.startsWith(`# ${pkg.version}\n`), 'release-notes 顶部版本与 package.json 不一致')
  assert.equal(pkg.scripts.test, 'node --test test/*.test.mjs')
  const upgrade = read('docs/UPGRADE-1.2.0.md')
  assert.ok(upgrade.includes('assets.db.pre-1.2.0'))
  assert.ok(upgrade.includes('回滚'))
})
