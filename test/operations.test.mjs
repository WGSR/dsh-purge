import test from 'node:test'
import assert from 'node:assert/strict'
import { mkdtempSync, rmSync, writeFileSync, mkdirSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { RedteamStore } from '../lib/redteam/store-core.js'
import { targetInScope } from '../lib/redteam/operations.js'
import { registerOperationsTools } from '../lib/redteam/tool-operations.js'
import { scanOrphans } from '../lib/redteam/orphans.js'

const roots = []
const stores = []
function fixture(name = 'operations-test', scope = ['192.168.1.0/24', '*.example.com']) {
  const root = mkdtempSync(join(tmpdir(), 'dsh-purge-operations-'))
  roots.push(root)
  const store = new RedteamStore(root)
  stores.push(store)
  const { id } = store.openEngagement(name, scope)
  return { root, store, id }
}

test.afterEach(() => {
  while (stores.length) {
    try { stores.pop().close() } catch { /* ignore */ }
  }
  while (roots.length) rmSync(roots.pop(), { recursive: true, force: true })
})

test('真实建库、重复迁移与健康检查', () => {
  const { store, id } = fixture()
  const doctor = store.doctor(id)
  assert.equal(doctor.ok, true)
  assert.equal(doctor.database.quick_check, 'ok')
  assert.equal(doctor.scope.configured, true)
  assert.equal(doctor.roles.length, 5)
  assert.ok(doctor.roles.every((role) => role.bytes > 1000))
  assert.deepEqual(store.evidenceList(id), [])
  store.close()
  const reopened = new RedteamStore(store.root)
  stores.push(reopened)
  assert.equal(reopened.doctor(id).database.quick_check, 'ok')
  assert.equal(reopened.db(id).prepare('PRAGMA table_info(vuln)').all().filter((c) => c.name === 'evidence_id').length, 1)
})

test('授权范围支持 IPv4 CIDR、URL 与通配域名，并拒绝边界绕过', () => {
  assert.equal(targetInScope('192.168.1.10', ['192.168.1.0/24']), true)
  assert.equal(targetInScope('http://192.168.1.10:8080/a', ['192.168.1.0/24']), true)
  assert.equal(targetInScope('192.168.2.10', ['192.168.1.0/24']), false)
  assert.equal(targetInScope('10.0.0.1', ['0.0.0.0/0']), true)
  assert.equal(targetInScope('a.example.com', ['*.example.com']), true)
  assert.equal(targetInScope('example.com', ['*.example.com']), false)
  assert.equal(targetInScope('a.example.com.evil.test', ['*.example.com']), false)
  assert.equal(targetInScope('anything', []), true)
})

test('证据哈希、实体校验与漏洞关联', () => {
  const { store, id } = fixture()
  store.importBundle(id, { assets: [{ ip: '192.168.1.10', primary_name: 'test asset' }] })
  const asset = store.listAssets(id).items[0]
  const evidence = store.evidenceAdd(id, {
    kind: 'command', label: 'fingerprint command', command: 'printf test', result: 'test', asset_id: asset.id,
  })
  assert.equal(evidence.sha256.length, 64)
  assert.equal(store.evidenceGet(id, evidence.id).result, 'test')
  assert.throws(() => store.evidenceAdd(id, { label: 'bad asset', content: 'x', asset_id: 9999 }), /不存在/)
  const vuln = store.addVuln(id, { asset_id: asset.id, title: 'test vuln', status: 'confirmed', evidence: 'response matched', evidence_id: evidence.id })
  assert.equal(vuln.evidence_id, evidence.id)
  assert.equal(store.evidenceAudit(id).missing_vuln_evidence, 0)
  assert.throws(() => store.evidenceAdd(id, { label: 'oversize', content: 'x'.repeat(513 * 1024) }), /512|524288/)
})

test('HTTP、截图与攻击步骤自动进入台账且重复迁移不重复', () => {
  const { store, id } = fixture()
  const http = store.addHttpEvidence(id, { label: '302 fingerprint', method: 'GET', url: 'http://192.168.1.10', status: 302, request: 'GET / HTTP/1.1', response: 'HTTP/1.1 302\nServer: GoAhead-http' })
  assert.ok(http.evidence_id)
  const shot = store.addShot(id, { data_base64: Buffer.from('not-a-real-image-but-nonempty').toString('base64'), label: 'test shot', agent: 'recon' })
  assert.ok(shot.evidence_id)
  const step = store.addChainStep(id, { stage: 'recon', stage_code: 'recon', title: 'GET headers', tool: 'curl -sS -D - -o /dev/null http://192.168.1.10', result: '302 GoAhead-http', agent: 'recon' })
  assert.ok(step.evidence_id)
  assert.equal(store.evidenceList(id).length, 3)
  assert.equal(store.evidenceGet(id, step.evidence_id).command, 'curl -sS -D - -o /dev/null http://192.168.1.10')
  store.ops(id).migrate()
  assert.equal(store.evidenceList(id).length, 3)
})

test('任务租约、去重、令牌、证据完成门禁与非法迁移', () => {
  const { store, id } = fixture()
  const input = { role: 'recon', title: 'fingerprint host', target: '192.168.1.10', vector: 'fingerprinting' }
  const task = store.taskCreate(id, input)
  const duplicate = store.taskCreate(id, input)
  assert.equal(duplicate.id, task.id)
  assert.equal(duplicate.deduped, true)
  const leased = store.taskLease(id, { owner: 'recon-1', ttl_seconds: 60 })
  assert.equal(leased.id, task.id)
  assert.ok(leased.lease_token)
  assert.equal(store.taskLease(id, { owner: 'recon-2' }), null)
  assert.throws(() => store.taskUpdate(id, task.id, { status: 'running', lease_token: 'wrong' }), /lease_token/)
  store.taskUpdate(id, task.id, { status: 'running', lease_token: leased.lease_token })
  assert.throws(() => store.taskUpdate(id, task.id, { status: 'completed', lease_token: leased.lease_token }), /evidence_ids/)
  const evidence = store.evidenceAdd(id, { label: 'task result', result: 'done', task_id: task.id })
  const completed = store.taskUpdate(id, task.id, { status: 'completed', lease_token: leased.lease_token, evidence_ids: [evidence.id] })
  assert.equal(completed.status, 'completed')
  assert.deepEqual(completed.evidence_ids, [evidence.id])
  assert.throws(() => store.taskUpdate(id, task.id, { status: 'running' }), /非法任务状态迁移/)
  assert.deepEqual(store.traceList(id, { task_id: task.id }).map((row) => row.event_type), [
    'task.completed', 'evidence.added', 'task.running', 'task.leased', 'task.created',
  ])
})

test('过期租约恢复、最大尝试次数与并发上限', () => {
  const { store, id } = fixture()
  const task = store.taskCreate(id, { role: 'recon', title: 'recover', target: '192.168.1.10', vector: 'recover', max_attempts: 1 })
  const leased = store.taskLease(id, { task_id: task.id, owner: 'recon-1', ttl_seconds: 1 })
  assert.ok(leased.lease_token)
  store.db(id).prepare('UPDATE task SET lease_expires_at=? WHERE id=?').run('2000-01-01T00:00:00.000Z', task.id)
  const recovered = store.taskRecover(id)
  assert.equal(recovered.length, 1)
  assert.equal(recovered[0].status, 'failed')
  assert.equal(recovered[0].attempt, 1)
  for (const [index, target] of ['192.168.1.11', '192.168.1.12', '192.168.1.13'].entries()) {
    store.taskCreate(id, { role: 'recon', title: `parallel ${index}`, target, vector: 'service-discovery' })
  }
  assert.ok(store.taskLease(id, { owner: 'one' }))
  assert.ok(store.taskLease(id, { owner: 'two' }))
  assert.ok(store.taskLease(id, { owner: 'three' }))
  store.taskCreate(id, { role: 'recon', title: 'overflow', target: '192.168.1.14', vector: 'service-discovery' })
  assert.throws(() => store.taskLease(id, { owner: 'four', max_agents: 99 }), /上限 3/)
})

test('新任务目标必须在已声明授权范围内', () => {
  const { store, id } = fixture()
  assert.throws(() => store.taskCreate(id, { role: 'recon', title: 'outside', target: '192.168.2.1', vector: 'scan' }), /不在已声明授权范围/)
  assert.throws(() => store.taskCreate(id, { role: 'recon', title: 'outside domain', target: 'example.com.evil.test', vector: 'scan' }), /不在已声明授权范围/)
  const task = store.taskCreate(id, { role: 'recon', title: 'inside', target: 'https://a.example.com/login', vector: 'fingerprinting' })
  assert.equal(task.status, 'queued')
})

test('任务完成不能借用其他 IP 资产的证据', () => {
  const { store, id } = fixture()
  store.importBundle(id, { assets: [{ ip: '192.168.1.10' }, { ip: '192.168.1.11' }] })
  const assets = store.listAssets(id).items
  const other = assets.find((asset) => asset.ip === '192.168.1.11')
  const evidence = store.evidenceAdd(id, { label: 'other host result', result: 'done', asset_id: other.id })
  const task = store.taskCreate(id, { role: 'recon', title: 'target host', target: '192.168.1.10', vector: 'service-discovery' })
  const leased = store.taskLease(id, { task_id: task.id, owner: 'recon-1' })
  store.taskUpdate(id, task.id, { status: 'running', lease_token: leased.lease_token })
  assert.throws(() => store.taskUpdate(id, task.id, { status: 'completed', lease_token: leased.lease_token, evidence_ids: [evidence.id] }), /不能用于完成目标/)
})

test('下一步建议只读、去重并标出利用确认要求', () => {
  const { store, id } = fixture()
  assert.equal(store.nextActions(id).actions[0].vector, 'asset-discovery')
  const globalAction = store.nextActions(id).actions[0]
  assert.equal(globalAction.scope_wide, true)
  const globalTask = store.taskCreate(id, globalAction)
  assert.equal(globalTask.status, 'queued')
  assert.throws(() => store.taskCreate(id, { role: 'recon', title: 'implicit global', target: '', vector: 'implicit-global' }), /scope_wide/)
  store.importBundle(id, { assets: [{ ip: '192.168.1.10' }] })
  const asset = store.listAssets(id).items[0]
  let next = store.nextActions(id)
  assert.ok(next.actions.some((action) => action.vector === 'service-discovery'))
  store.updateAssetTest(id, { asset_id: asset.id, status: 'tested', test: 'TCP 80 open' })
  store.db(id).prepare('INSERT INTO port(asset_id,port,proto,state) VALUES (?,?,?,?)').run(asset.id, 80, 'tcp', 'open')
  next = store.nextActions(id)
  assert.ok(next.actions.some((action) => action.vector === 'fingerprinting'))
  const vuln = store.addVuln(id, { asset_id: asset.id, title: 'confirmed test', status: 'confirmed', evidence: 'test' })
  next = store.nextActions(id)
  const exploit = next.actions.find((action) => action.vector === `access-validation-${vuln.id}`)
  assert.equal(exploit.requires_confirmation, true)
  assert.equal(next.advisory_only, true)
  store.taskCreate(id, { role: 'exploit', title: 'dedup suggestion', target: '192.168.1.10', vector: `access-validation-${vuln.id}` })
  next = store.nextActions(id)
  assert.equal(next.actions.some((action) => action.vector === `access-validation-${vuln.id}`), false)
})

test('工具注册面与 Store 闭环连通', async () => {
  const { store, id } = fixture()
  const definitions = []
  const ctx = { tools: { register: (definition) => definitions.push(definition) } }
  registerOperationsTools({
    ctx, defineTool: (definition) => definition, withStructuredErrors: (definition) => definition,
    storeForExec: (exec) => {
      assert.equal(exec.sessionId, 'test-root-session')
      return { store, id }
    },
  })
  assert.equal(definitions.length, 13)
  assert.equal(new Set(definitions.map((definition) => definition.name)).size, 13)
  /* render 必须返回 content 块数组：返回字符串会被宿主当数组遍历，抛
     "content.some is not a function"（1.2.0 回归，见 tool-operations.js 头注）。 */
  for (const definition of definitions) {
    const blocks = definition.output.render({}, 'render-probe')
    assert.ok(Array.isArray(blocks), `${definition.name} 的 render 必须返回数组`)
    assert.ok(blocks.length > 0, `${definition.name} 的 render 结果为空`)
    assert.ok(blocks.every((block) => block.type === 'text' && typeof block.text === 'string'),
      `${definition.name} 的 render 块形态异常`)
  }
  assert.equal(definitions.find((definition) => definition.name === 'redteam_evidence_add').parameters.label.required, true)
  const byName = Object.fromEntries(definitions.map((definition) => [definition.name, definition]))
  const exec = { sessionId: 'test-root-session' }
  const evidenceResult = JSON.parse(await byName.redteam_evidence_add.execute({ label: 'tool evidence', result: 'ok' }, exec))
  assert.equal(evidenceResult.ok, true)
  const taskResult = JSON.parse(await byName.redteam_task_create.execute({ role: 'recon', title: 'tool task', target: '192.168.1.10', vector: 'tool-test' }, exec))
  const leased = JSON.parse(await byName.redteam_task_lease.execute({ task_id: taskResult.task.id, owner: 'tool-agent' }, exec)).task
  await byName.redteam_task_update.execute({ task_id: leased.id, status: 'running', lease_token: leased.lease_token }, exec)
  const done = JSON.parse(await byName.redteam_task_update.execute({ task_id: leased.id, status: 'completed', lease_token: leased.lease_token, evidence_ids: [evidenceResult.evidence_id] }, exec))
  assert.equal(done.task.status, 'completed')
})

test('任务在途快照落库，心跳失联后回收并保留快照', () => {
  const { store, id } = fixture()
  store.evidenceAdd(id, { kind: 'command', label: 'scan evidence', command: 'nmap', result: 'ok' })
  const t = store.taskCreate(id, { role: 'recon', title: 'segment scan', target: '192.168.1.10', vector: 'seg-a' })
  const leased = store.taskLease(id, { task_id: t.id, owner: 'agent-1' })
  const running = store.taskUpdate(id, leased.id, {
    status: 'running', lease_token: leased.lease_token, heartbeat: true,
    inflight: { tool: 'nmap', call_id: 'call_x', command: 'nmap 1-64', artifacts: ['lan-disc-a.xml'] },
  })
  assert.equal(running.status, 'running')
  assert.ok(running.last_heartbeat_at, '心跳时间应落库')
  assert.equal(running.inflight.call_id, 'call_x')
  assert.equal(running.inflight.artifacts[0], 'lan-disc-a.xml')

  /* 心跳拨到宽限之外，模拟引擎中断 / 执行者失联。 */
  store.db(id).prepare('UPDATE task SET last_heartbeat_at=? WHERE id=?')
    .run(new Date(Date.now() - 3600_000).toISOString(), running.id)
  const recovered = store.taskRecover(id)
  assert.equal(recovered.length, 1)
  assert.equal(recovered[0].status, 'retryable')
  assert.equal(recovered[0].inflight.call_id, 'call_x', '回收后快照仍保留，便于续跑')
  assert.match(recovered[0].error, /中断|失联/)
  const trace = store.traceList(id, { task_id: running.id })
  assert.ok(trace.some((event) => event.event_type === 'task.interrupted'), '中断应写入轨迹')

  /* 非法 inflight 形态必须拒绝，不能写进台账。 */
  const again = store.taskLease(id, { task_id: t.id, owner: 'agent-2' })
  assert.throws(() => store.taskUpdate(id, again.id, { status: 'running', lease_token: again.lease_token, inflight: 'nmap' }), /inflight 必须是对象/)
})

function writeCache(dir, file, payload) {
  mkdirSync(dir, { recursive: true })
  writeFileSync(join(dir, `${file}.json`), JSON.stringify(payload), 'utf8')
}

function cachePayload({ mode, label, settledMs, pendingCalls, activeThrough, lastTurnCompleted, catalog }) {
  const rows = {}
  if (mode) rows.subagent = { val: { identity: { mode, label } } }
  if (catalog) rows.subagentCatalog = { val: { head: { values: catalog } } }
  rows.subagentTiming = {
    val: {
      descriptorSeen: true, settledMs,
      ...(activeThrough ? { active: { through: activeThrough } } : {}),
      ...(lastTurnCompleted !== undefined ? { lastTurnCompleted } : {}),
    },
  }
  rows.sessionStats = { val: { pendingCalls } }
  return { record: { identity: { createdAt: 1797305060547 }, rows } }
}

test('孤儿扫描：中断 / 失联 / 健康 / 主会话分类正确，父子目录可反查', () => {
  const dir = mkdtempSync(join(tmpdir(), 'dsh-purge-orphans-'))
  try {
    writeCache(dir, 'parent', cachePayload({
      catalog: [{ childId: 'child-interrupted', childCreatedAt: 1797305060547, mode: 'continuable', label: '局域网扫描' }],
      settledMs: 0, pendingCalls: {},
    }))
    writeCache(dir, 'child-interrupted', cachePayload({
      mode: 'continuable', label: '局域网扫描', settledMs: 0,
      pendingCalls: { call_8abe6cd5: 1797305653703 }, activeThrough: 1797305653755,
    }))
    writeCache(dir, 'child-healthy', cachePayload({
      mode: 'continuable', label: '被动收集', settledMs: 421119, pendingCalls: {},
    }))
    writeCache(dir, 'child-abandoned', cachePayload({
      mode: 'continuable', label: '遗留任务', settledMs: 0,
      pendingCalls: {}, activeThrough: 1797305600000, lastTurnCompleted: false,
    }))
    writeCache(dir, 'main-session', cachePayload({ settledMs: 0, pendingCalls: {} }))

    const scan = scanOrphans({ sessionsDir: dir, now: 1797306000000 })
    assert.equal(scan.scanned, 5)
    assert.equal(scan.healthy, 1)
    assert.equal(scan.orphans.length, 2)
    const interrupted = scan.orphans.find((o) => o.kind === 'interrupted')
    const abandoned = scan.orphans.find((o) => o.kind === 'abandoned-continuable')
    assert.ok(interrupted, '在途调用未落结果应判为 interrupted')
    assert.equal(interrupted.parentId, 'parent', '应从父目录 catalog 反查父会话')
    assert.equal(interrupted.pendingCalls[0].callId, 'call_8abe6cd5')
    assert.ok(abandoned, '未回传收尾应判为 abandoned-continuable')
    assert.equal(scan.orphans.every((o) => o.ageMs !== null), true)

    const missing = scanOrphans({ sessionsDir: join(tmpdir(), 'dsh-purge-no-such-dir-xyz') })
    assert.equal(missing.missing, true)
    assert.deepEqual(missing.orphans, [])
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
})

test('doctor 与 next_action 带出未闭环子代理提醒', () => {
  const home = mkdtempSync(join(tmpdir(), 'dsh-purge-home-'))
  const sessionsDir = join(home, 'storages', 'session_projcache', 'sessions')
  writeCache(sessionsDir, 'child-interrupted', cachePayload({
    mode: 'continuable', label: '局域网扫描', settledMs: 0,
    pendingCalls: { call_x: 1797305653703 }, activeThrough: 1797305653755,
  }))
  const previousHome = process.env.DSH_HOME
  process.env.DSH_HOME = home
  try {
    const { store, id } = fixture()
    const doctor = store.doctor(id)
    assert.equal(doctor.orphans.count, 1)
    assert.equal(doctor.orphans.interrupted, 1)
    assert.equal(doctor.orphans.items[0].childId, 'child-interrupted')
    assert.ok(doctor.orphans.advice.includes('不会被插件自动唤醒'))

    const next = store.nextActions(id)
    const advisory = next.actions.find((action) => action.vector === 'orphan-recovery')
    assert.ok(advisory, 'next_action 应给出孤儿回收建议')
    assert.equal(advisory.orphans[0].childId, 'child-interrupted')
  } finally {
    process.env.DSH_HOME = previousHome
    rmSync(home, { recursive: true, force: true })
  }
})
