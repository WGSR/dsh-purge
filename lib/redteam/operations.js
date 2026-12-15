/**
 * 作战编排与证据台账。
 *
 * 本模块只负责可核验的状态与建议，不主动执行扫描或利用：
 *   · evidence：原始证据、哈希和来源；HTTP/截图/攻击步骤会自动同步进来；
 *   · task：租约、令牌、重试与终态，完成任务必须关联证据；
 *   · trace：状态变更的结构化轨迹，不复制证据正文；
 *   · nextActions：只读建议，是否执行仍由主会话和用户决定。
 */
import { createHash, randomUUID } from 'node:crypto'

export const TASK_ROLES = ['recon', 'assess', 'vuln-scan', 'exploit', 'internal']
export const TASK_STATUSES = [
  'queued', 'leased', 'running', 'waiting_user', 'blocked',
  'retryable', 'completed', 'failed', 'cancelled',
]
export const EVIDENCE_KINDS = ['http', 'shot', 'command', 'file', 'note']
const ACTIVE_STATUSES = ['queued', 'leased', 'running', 'waiting_user', 'blocked', 'retryable']
const SLOT_STATUSES = ['leased', 'running']
const TERMINAL_STATUSES = ['completed', 'failed', 'cancelled']
const MAX_EVIDENCE_BYTES = 512 * 1024
const MAX_TRACE_BYTES = 16 * 1024
const MAX_INFLIGHT_BYTES = 16 * 1024
const DEFAULT_LEASE_SECONDS = 900
const DEFAULT_MAX_AGENTS = 3
/** 心跳宽限：超过租约时长该倍数仍无心跳，视为引擎中断 / 执行者失联。 */
const HEARTBEAT_GRACE_MULTIPLIER = 2
/** 没有租约到期时间戳时的兜底失联宽限。 */
const FALLBACK_HEARTBEAT_SECONDS = 900

const TRANSITIONS = {
  queued: ['leased', 'cancelled'],
  leased: ['running', 'queued', 'retryable', 'failed', 'cancelled'],
  running: ['waiting_user', 'blocked', 'retryable', 'completed', 'failed', 'cancelled'],
  waiting_user: ['queued', 'running', 'failed', 'cancelled'],
  blocked: ['queued', 'retryable', 'failed', 'cancelled'],
  retryable: ['queued', 'leased', 'failed', 'cancelled'],
  completed: [],
  failed: ['queued'],
  cancelled: [],
}

const OPERATIONS_SCHEMA = `
CREATE TABLE IF NOT EXISTS evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  task_id INTEGER,
  asset_id INTEGER,
  vuln_id INTEGER,
  kind TEXT NOT NULL,
  label TEXT NOT NULL,
  content TEXT NOT NULL DEFAULT '',
  sha256 TEXT NOT NULL,
  byte_length INTEGER NOT NULL,
  source TEXT,
  command TEXT,
  result TEXT,
  ref_table TEXT,
  ref_id INTEGER,
  metadata TEXT NOT NULL DEFAULT '{}',
  captured_by TEXT NOT NULL DEFAULT '',
  created_at TEXT NOT NULL
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_evidence_ref ON evidence(ref_table, ref_id)
  WHERE ref_table IS NOT NULL AND ref_id IS NOT NULL;
CREATE INDEX IF NOT EXISTS idx_evidence_asset ON evidence(asset_id, id);
CREATE INDEX IF NOT EXISTS idx_evidence_vuln ON evidence(vuln_id, id);
CREATE INDEX IF NOT EXISTS idx_evidence_task ON evidence(task_id, id);
CREATE TABLE IF NOT EXISTS task (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  role TEXT NOT NULL,
  title TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '',
  vector TEXT NOT NULL,
  dedup_key TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'queued',
  priority INTEGER NOT NULL DEFAULT 50,
  lease_owner TEXT,
  lease_token TEXT,
  lease_expires_at TEXT,
  attempt INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 3,
  evidence_ids TEXT NOT NULL DEFAULT '[]',
  result_summary TEXT,
  error TEXT,
  last_heartbeat_at TEXT,
  inflight TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  completed_at TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_task_active_dedup ON task(dedup_key)
  WHERE status IN ('queued','leased','running','waiting_user','blocked','retryable');
CREATE INDEX IF NOT EXISTS idx_task_queue ON task(status, priority DESC, id);
CREATE TABLE IF NOT EXISTS operation_trace (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  event_type TEXT NOT NULL,
  entity_kind TEXT NOT NULL,
  entity_id INTEGER,
  task_id INTEGER,
  actor TEXT NOT NULL DEFAULT '',
  session_id TEXT,
  payload TEXT NOT NULL DEFAULT '{}',
  created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_trace_task ON operation_trace(task_id, id);
CREATE INDEX IF NOT EXISTS idx_trace_entity ON operation_trace(entity_kind, entity_id, id);
`

const nowIso = () => new Date().toISOString()
const asInt = (value, name) => {
  const n = Number(value)
  if (!Number.isInteger(n) || n <= 0) throw new Error(`${name} 必须是正整数`)
  return n
}
const limitOf = (value, fallback = 100) => Math.min(500, Math.max(1, Number(value) || fallback))
const json = (value) => JSON.stringify(value ?? {})
const parseJson = (value, fallback) => {
  try { return JSON.parse(value) } catch { return fallback }
}
const sha256 = (value) => createHash('sha256').update(String(value ?? ''), 'utf8').digest('hex')
const byteLength = (value) => Buffer.byteLength(String(value ?? ''), 'utf8')
const normalizeTarget = (value) => String(value || '').trim().toLowerCase().replace(/\.$/, '')
const dedupKey = (role, target, vector) => `${role}|${normalizeTarget(target)}|${String(vector || '').trim().toLowerCase()}`

function ipv4Int(value) {
  const parts = String(value || '').split('.')
  if (parts.length !== 4 || parts.some((p) => !/^\d{1,3}$/.test(p) || Number(p) > 255)) return null
  return parts.reduce((n, p) => (n * 256 + Number(p)) >>> 0, 0)
}

function hostOfTarget(raw) {
  const value = String(raw || '').trim()
  if (!value) return ''
  try {
    if (/^https?:\/\//i.test(value)) return new URL(value).hostname.toLowerCase()
  } catch { return null }
  return value.replace(/^\[|\]$/g, '').replace(/:\d+$/, '').toLowerCase()
}

/** 空 scope 保持旧版兼容；一旦配置了 scope，新任务的目标就必须明确落在范围内。 */
export function targetInScope(target, scopeItems) {
  const scopes = (Array.isArray(scopeItems) ? scopeItems : []).map((item) => String(item || '').trim()).filter(Boolean)
  if (scopes.length === 0) return true
  const host = hostOfTarget(target)
  if (!host) return false
  const ip = ipv4Int(host)
  for (const scope of scopes) {
    const normalized = scope.toLowerCase().replace(/\.$/, '')
    if (ip !== null && /^\d{1,3}(?:\.\d{1,3}){3}\/\d{1,2}$/.test(normalized)) {
      const [network, bitsText] = normalized.split('/')
      const base = ipv4Int(network)
      const bits = Number(bitsText)
      if (base === null || bits < 0 || bits > 32) continue
      const mask = bits === 0 ? 0 : (0xffffffff << (32 - bits)) >>> 0
      if ((ip & mask) >>> 0 === (base & mask) >>> 0) return true
    }
    if (normalized === host) return true
    if (normalized.startsWith('*.') && host.endsWith(normalized.slice(1)) && host.length > normalized.length - 1) return true
  }
  return false
}

function tracePayload(value) {
  const text = json(value)
  return byteLength(text) <= MAX_TRACE_BYTES ? text : json({ truncated: true, bytes: byteLength(text) })
}

export class RedteamOperations {
  constructor(db) {
    this.db = db
  }

  migrate() {
    this.db.exec(OPERATIONS_SCHEMA)
    /* 老库补列：心跳时间与在途调用快照（1.2.3 中断可恢复）。重复执行安全。 */
    const columns = this.db.prepare('PRAGMA table_info(task)').all().map((row) => row.name)
    if (!columns.includes('last_heartbeat_at')) {
      try { this.db.exec("ALTER TABLE task ADD COLUMN last_heartbeat_at TEXT") } catch { /* 并发迁移忽略 */ }
    }
    if (!columns.includes('inflight')) {
      try { this.db.exec("ALTER TABLE task ADD COLUMN inflight TEXT NOT NULL DEFAULT '{}'") } catch { /* 并发迁移忽略 */ }
    }
    /* 已有 HTTP、截图和攻击步骤不丢历史，升级时补一份台账引用。 */
    for (const row of this.db.prepare(`SELECT h.id FROM http_evidence h LEFT JOIN evidence e ON e.ref_table='http_evidence' AND e.ref_id=h.id WHERE e.id IS NULL ORDER BY h.id`).all()) {
      this.syncEvidenceRef('http', 'http_evidence', row.id, { backfill: true })
    }
    for (const row of this.db.prepare(`SELECT s.id FROM shot s LEFT JOIN evidence e ON e.ref_table='shot' AND e.ref_id=s.id WHERE e.id IS NULL ORDER BY s.id`).all()) {
      this.syncEvidenceRef('shot', 'shot', row.id, { backfill: true })
    }
    for (const row of this.db.prepare(`SELECT a.id FROM attack_step a LEFT JOIN evidence e ON e.ref_table='attack_step' AND e.ref_id=a.id WHERE e.id IS NULL ORDER BY a.id`).all()) {
      this.syncEvidenceRef('command', 'attack_step', row.id, { backfill: true })
    }
  }

  trace(eventType, { entityKind = 'system', entityId = null, taskId = null, actor = '', sessionId = null, payload = {} } = {}) {
    const result = this.db.prepare(`INSERT INTO operation_trace
      (event_type,entity_kind,entity_id,task_id,actor,session_id,payload,created_at)
      VALUES (?,?,?,?,?,?,?,?)`).run(
      String(eventType), entityKind, entityId, taskId, String(actor || ''), sessionId || null,
      tracePayload(payload), nowIso(),
    )
    return Number(result.lastInsertRowid)
  }

  assertEvidence(id, { assetId = null, vulnId = null } = {}) {
    if (id === undefined || id === null || id === '') return null
    const evidenceId = asInt(id, 'evidence_id')
    const row = this.db.prepare('SELECT * FROM evidence WHERE id=?').get(evidenceId)
    if (!row) throw new Error(`证据 #${evidenceId} 不存在，请先用 redteam_evidence_add 落原始证据`)
    if (assetId && row.asset_id && Number(row.asset_id) !== Number(assetId)) {
      throw new Error(`证据 #${evidenceId} 属于资产 #${row.asset_id}，不能关联到资产 #${assetId}`)
    }
    if (vulnId && row.vuln_id && Number(row.vuln_id) !== Number(vulnId)) {
      throw new Error(`证据 #${evidenceId} 已关联漏洞 #${row.vuln_id}，不能改挂到漏洞 #${vulnId}`)
    }
    return evidenceId
  }

  attachVulnEvidence(vulnId, evidenceId, assetId = null) {
    const id = this.assertEvidence(evidenceId, { assetId, vulnId })
    if (id === null) return null
    this.db.prepare(`UPDATE evidence SET vuln_id=?,asset_id=COALESCE(asset_id,?) WHERE id=?`).run(asInt(vulnId, 'vuln_id'), assetId, id)
    return id
  }

  evidenceAdd(input = {}, context = {}) {
    const kind = String(input.kind || 'note')
    if (!EVIDENCE_KINDS.includes(kind)) throw new Error(`kind 必须是 ${EVIDENCE_KINDS.join('/')}`)
    const label = String(input.label || '').trim()
    if (!label) throw new Error('证据 label 不能为空')
    const content = String(input.content ?? '')
    const command = input.command === undefined ? null : String(input.command)
    const result = input.result === undefined ? null : String(input.result)
    if (!content && !command && !result) throw new Error('content、command、result 至少填写一项')
    const totalBytes = byteLength(content) + byteLength(command) + byteLength(result)
    if (totalBytes > MAX_EVIDENCE_BYTES) throw new Error(`单条证据不能超过 ${MAX_EVIDENCE_BYTES} 字节，请保存文件后引用路径`)
    const metadata = json(input.metadata || {})
    if (byteLength(metadata) > MAX_TRACE_BYTES) throw new Error(`metadata 不能超过 ${MAX_TRACE_BYTES} 字节`)
    const assetId = input.asset_id === undefined || input.asset_id === null ? null : asInt(input.asset_id, 'asset_id')
    const vulnId = input.vuln_id === undefined || input.vuln_id === null ? null : asInt(input.vuln_id, 'vuln_id')
    const taskId = input.task_id === undefined || input.task_id === null ? null : asInt(input.task_id, 'task_id')
    if (assetId && !this.db.prepare('SELECT id FROM asset WHERE id=?').get(assetId)) throw new Error(`资产 #${assetId} 不存在`)
    if (vulnId && !this.db.prepare('SELECT id FROM vuln WHERE id=?').get(vulnId)) throw new Error(`漏洞 #${vulnId} 不存在`)
    if (taskId && !this.db.prepare('SELECT id FROM task WHERE id=?').get(taskId)) throw new Error(`任务 #${taskId} 不存在`)
    if (assetId && vulnId) {
      const vuln = this.db.prepare('SELECT asset_id FROM vuln WHERE id=?').get(vulnId)
      if (vuln.asset_id !== null && Number(vuln.asset_id) !== assetId) throw new Error('asset_id 与漏洞所属资产不一致')
    }
    const raw = [content, command || '', result || ''].join('\n')
    const ts = nowIso()
    const inserted = this.db.prepare(`INSERT INTO evidence
      (task_id,asset_id,vuln_id,kind,label,content,sha256,byte_length,source,command,result,metadata,captured_by,created_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
      taskId, assetId, vulnId, kind, label, content, sha256(raw), totalBytes,
      input.source === undefined ? null : String(input.source), command, result,
      metadata, String(input.captured_by || context.actor || ''), ts,
    )
    const id = Number(inserted.lastInsertRowid)
    this.trace('evidence.added', {
      entityKind: 'evidence', entityId: id, taskId, actor: input.captured_by || context.actor,
      sessionId: context.sessionId, payload: { kind, assetId, vulnId, sha256: sha256(raw), bytes: totalBytes },
    })
    return this.db.prepare('SELECT * FROM evidence WHERE id=?').get(id)
  }

  /** 将旧表的一条记录同步到台账；content 只截断展示，哈希仍按完整原文计算。 */
  syncEvidenceRef(kind, refTable, refId, { backfill = false } = {}) {
    let row
    let data
    if (refTable === 'http_evidence') {
      row = this.db.prepare('SELECT * FROM http_evidence WHERE id=?').get(refId)
      if (!row) return null
      const content = `${row.request || ''}\n${row.response || ''}`
      data = { assetId: row.asset_id, vulnId: row.vuln_id, label: row.label, content, source: row.captured_by, capturedBy: row.captured_by, metadata: { method: row.method, url: row.url, status: row.status, note: row.note } }
    } else if (refTable === 'shot') {
      row = this.db.prepare('SELECT * FROM shot WHERE id=?').get(refId)
      if (!row) return null
      data = { assetId: row.asset_id, vulnId: row.vuln_id, label: row.label, content: `${row.file || ''}\n${row.sha256 || ''}`, source: row.agent, capturedBy: row.agent, metadata: { sha256: row.sha256, file: row.file, kind: row.kind, note: row.note } }
    } else if (refTable === 'attack_step') {
      row = this.db.prepare('SELECT * FROM attack_step WHERE id=?').get(refId)
      if (!row) return null
      data = { assetId: row.asset_id, vulnId: row.vuln_id, label: row.title, content: row.detail || '', source: 'attack_step', command: row.tool, result: row.result, capturedBy: row.agent, metadata: { stage_code: row.stage_code, evidence_ref: row.evidence_ref } }
    } else {
      throw new Error(`不支持的证据引用表：${refTable}`)
    }
    const raw = [data.content || '', data.command || '', data.result || ''].join('\n')
    const bytes = byteLength(raw)
    const content = byteLength(data.content) > MAX_EVIDENCE_BYTES
      ? String(data.content).slice(0, MAX_EVIDENCE_BYTES) : String(data.content || '')
    const command = data.command && byteLength(data.command) <= MAX_EVIDENCE_BYTES ? data.command : null
    const result = data.result && byteLength(data.result) <= MAX_EVIDENCE_BYTES ? data.result : null
    this.db.prepare(`INSERT OR IGNORE INTO evidence
      (asset_id,vuln_id,kind,label,content,sha256,byte_length,source,command,result,ref_table,ref_id,metadata,captured_by,created_at)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`).run(
      data.assetId, data.vulnId, kind, data.label || `${kind} #${refId}`, content,
      sha256(raw), bytes, data.source || null, command, result, refTable, refId,
      json({ ...(data.metadata || {}), backfill, content_truncated: bytes > MAX_EVIDENCE_BYTES }),
      data.capturedBy || '', row.created_at || row.captured_at || row.recorded_at || nowIso(),
    )
    return this.db.prepare('SELECT id FROM evidence WHERE ref_table=? AND ref_id=?').get(refTable, refId)?.id || null
  }

  evidenceList(filter = {}) {
    const where = []
    const params = []
    for (const [key, column] of [['task_id', 'task_id'], ['asset_id', 'asset_id'], ['vuln_id', 'vuln_id']]) {
      if (filter[key] !== undefined && filter[key] !== null) { where.push(`${column}=?`); params.push(asInt(filter[key], key)) }
    }
    if (filter.kind) { where.push('kind=?'); params.push(String(filter.kind)) }
    const sql = `SELECT id,task_id,asset_id,vuln_id,kind,label,sha256,byte_length,source,command,ref_table,ref_id,captured_by,created_at
      FROM evidence ${where.length ? 'WHERE ' + where.join(' AND ') : ''} ORDER BY id DESC LIMIT ?`
    return this.db.prepare(sql).all(...params, limitOf(filter.limit))
  }

  evidenceGet(id) {
    const row = this.db.prepare('SELECT * FROM evidence WHERE id=?').get(asInt(id, 'evidence_id'))
    if (!row) throw new Error(`证据 #${id} 不存在`)
    return row
  }

  evidenceAudit(limit = 100) {
    const vulns = this.db.prepare(`SELECT id,asset_id,title,status,evidence FROM vuln
      WHERE status IN ('confirmed','exploited') AND evidence_id IS NULL ORDER BY id DESC LIMIT ?`).all(limitOf(limit))
    const scores = this.db.prepare(`SELECT s.id,s.asset_id,s.vuln_id,s.target,s.points,s.evidence
      FROM score_hit s WHERE s.evidence_id IS NULL AND COALESCE(s.self_created,0)=0 ORDER BY s.id DESC LIMIT ?`).all(limitOf(limit))
    const staleTasks = this.db.prepare(`SELECT id,role,title,lease_owner,lease_expires_at FROM task
      WHERE status IN ('leased','running') AND lease_expires_at IS NOT NULL AND lease_expires_at < ?`).all(nowIso())
    return {
      ok: vulns.length === 0 && scores.length === 0,
      missing_vuln_evidence: vulns.length,
      missing_score_evidence: scores.length,
      expired_tasks: staleTasks.length,
      vulns, scores, stale_tasks: staleTasks,
      policy: '旧记录保持兼容并列入缺口；新 task 完成时必须提交 evidence_ids。',
    }
  }

  taskCreate(input = {}, context = {}) {
    const role = String(input.role || '')
    if (!TASK_ROLES.includes(role)) throw new Error(`role 必须是 ${TASK_ROLES.join('/')}`)
    const title = String(input.title || input.objective || '').trim()
    const vector = String(input.vector || '').trim()
    if (!title || !vector) throw new Error('title 和 vector 不能为空')
    const target = String(input.target || '').trim()
    if (!target && input.scope_wide !== true) throw new Error('target 不能为空；确属整个授权范围的任务必须显式传 scope_wide=true')
    if (target && !targetInScope(target, context.scope)) throw new Error(`目标 ${target} 不在已声明授权范围内`)
    const maxAttempts = Math.min(10, Math.max(1, Number(input.max_attempts) || 3))
    const key = dedupKey(role, target, vector)
    const existing = this.db.prepare(`SELECT * FROM task WHERE dedup_key=? AND status IN (${ACTIVE_STATUSES.map(() => '?').join(',')})`).get(key, ...ACTIVE_STATUSES)
    if (existing) return { ...this.taskView(existing), deduped: true }
    const ts = nowIso()
    const inserted = this.db.prepare(`INSERT INTO task
      (role,title,target,vector,dedup_key,status,priority,max_attempts,created_at,updated_at)
      VALUES (?,?,?,?,?,'queued',?,?,?,?)`).run(
      role, title, target, vector, key, Math.max(0, Math.min(100, Number(input.priority) || 50)), maxAttempts, ts, ts,
    )
    const id = Number(inserted.lastInsertRowid)
    this.trace('task.created', { entityKind: 'task', entityId: id, taskId: id, actor: context.actor, sessionId: context.sessionId, payload: { role, target, vector } })
    return { ...this.taskView(this.db.prepare('SELECT * FROM task WHERE id=?').get(id)), deduped: false }
  }

  taskView(row) {
    if (!row) return null
    return {
      ...row,
      lease_token: undefined,
      evidence_ids: parseJson(row.evidence_ids, []),
      inflight: parseJson(row.inflight, {}),
    }
  }

  taskList(filter = {}) {
    const where = []
    const params = []
    if (filter.status) {
      if (!TASK_STATUSES.includes(filter.status)) throw new Error(`未知任务状态：${filter.status}`)
      where.push('status=?'); params.push(filter.status)
    }
    if (filter.role) { where.push('role=?'); params.push(String(filter.role)) }
    if (filter.active === true) { where.push(`status IN (${ACTIVE_STATUSES.map(() => '?').join(',')})`); params.push(...ACTIVE_STATUSES) }
    return this.db.prepare(`SELECT * FROM task ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
      ORDER BY CASE WHEN status IN ('leased','running') THEN 0 ELSE 1 END, priority DESC, id DESC LIMIT ?`)
      .all(...params, limitOf(filter.limit)).map((row) => this.taskView(row))
  }

  _recoverExpired(actor = 'system') {
    const now = nowIso()
    const rows = this.db.prepare(`SELECT * FROM task WHERE status IN ('leased','running')`).all()
    const changed = []
    const heartbeatCutoff = Date.now() - FALLBACK_HEARTBEAT_SECONDS * HEARTBEAT_GRACE_MULTIPLIER * 1000
    for (const task of rows) {
      const leaseExpired = task.lease_expires_at !== null && task.lease_expires_at < now
      /* 心跳失联：有心跳但超过宽限未刷新，同样按中断回收（长任务应周期性刷心跳）。 */
      const heartbeatStale = task.last_heartbeat_at !== null
        && new Date(task.last_heartbeat_at).getTime() < heartbeatCutoff
      if (!leaseExpired && !heartbeatStale) continue

      const retry = task.attempt < task.max_attempts
      const status = retry ? 'retryable' : 'failed'
      const inflight = parseJson(task.inflight, {})
      const hadInflight = inflight && Object.keys(inflight).length > 0
      const reason = hadInflight
        ? '引擎中断：在途调用未落结果，回收后需继续任务并核对 inflight 快照'
        : (leaseExpired ? '租约过期，可重试' : '执行者心跳失联，可重试')
      this.db.prepare(`UPDATE task SET status=?,lease_owner=NULL,lease_token=NULL,lease_expires_at=NULL,
        error=?,updated_at=?,completed_at=CASE WHEN ?='failed' THEN ? ELSE completed_at END WHERE id=?`)
        .run(status, reason, now, status, now, task.id)
      this.trace('task.interrupted', {
        entityKind: 'task', entityId: task.id, taskId: task.id, actor,
        payload: { status, attempt: task.attempt, leaseExpired, heartbeatStale, hadInflight, inflight },
      })
      changed.push(this.taskView(this.db.prepare('SELECT * FROM task WHERE id=?').get(task.id)))
    }
    return changed
  }

  taskRecover(context = {}) {
    return this._recoverExpired(context.actor || 'system')
  }

  taskLease(input = {}, context = {}) {
    const owner = String(input.owner || context.actor || '').trim()
    if (!owner) throw new Error('租约 owner 不能为空')
    const seconds = Math.min(3600, Math.max(1, Number(input.ttl_seconds) || DEFAULT_LEASE_SECONDS))
    const maxAgents = Math.min(DEFAULT_MAX_AGENTS, Math.max(1, Number(input.max_agents) || DEFAULT_MAX_AGENTS))
    this.db.exec('BEGIN IMMEDIATE')
    try {
      this._recoverExpired(context.actor || owner)
      const where = ["status IN ('queued','retryable')"]
      const params = []
      if (input.task_id) { where.push('id=?'); params.push(asInt(input.task_id, 'task_id')) }
      if (input.role) { where.push('role=?'); params.push(String(input.role)) }
      const task = this.db.prepare(`SELECT * FROM task WHERE ${where.join(' AND ')} ORDER BY priority DESC,id LIMIT 1`).get(...params)
      if (!task) { this.db.exec('COMMIT'); return null }
      const active = this.db.prepare(`SELECT COUNT(*) AS n FROM task WHERE status IN ('leased','running')`).get().n
      if (active >= maxAgents) throw new Error(`执行租约已达上限 ${maxAgents}，请先完成或释放现有任务`)
      const token = randomUUID()
      const expires = new Date(Date.now() + seconds * 1000).toISOString()
      this.db.prepare(`UPDATE task SET status='leased',lease_owner=?,lease_token=?,lease_expires_at=?,
        attempt=attempt+1,updated_at=?,error=NULL WHERE id=?`).run(owner, token, expires, nowIso(), task.id)
      this.trace('task.leased', { entityKind: 'task', entityId: task.id, taskId: task.id, actor: owner, sessionId: context.sessionId, payload: { expires, attempt: task.attempt + 1 } })
      this.db.exec('COMMIT')
      return { ...this.taskView(this.db.prepare('SELECT * FROM task WHERE id=?').get(task.id)), lease_token: token, lease_expires_at: expires }
    } catch (error) {
      try { this.db.exec('ROLLBACK') } catch { /* already closed */ }
      throw error
    }
  }

  taskUpdate(idValue, input = {}, context = {}) {
    const id = asInt(idValue, 'task_id')
    const task = this.db.prepare('SELECT * FROM task WHERE id=?').get(id)
    if (!task) throw new Error(`任务 #${id} 不存在`)
    const status = input.status === undefined ? task.status : String(input.status)
    if (!TASK_STATUSES.includes(status)) throw new Error(`未知任务状态：${status}`)
    if (status !== task.status && !(TRANSITIONS[task.status] || []).includes(status)) {
      throw new Error(`非法任务状态迁移：${task.status} → ${status}`)
    }
    if (['leased', 'running', 'waiting_user'].includes(task.status) || input.lease_token !== undefined) {
      if (!task.lease_token || input.lease_token !== task.lease_token) throw new Error('lease_token 无效，不能更新其他执行者的任务')
    }
    let evidenceIds = parseJson(task.evidence_ids, [])
    if (input.evidence_ids !== undefined) {
      if (!Array.isArray(input.evidence_ids)) throw new Error('evidence_ids 必须是数组')
      evidenceIds = [...new Set(input.evidence_ids.map((value) => this.assertEvidence(value)))]
    }
    if (status === 'completed' && evidenceIds.length === 0) {
      throw new Error('任务完成前必须提交 evidence_ids；没有证据时请标记 failed 或 waiting_user')
    }
    if (status === 'completed') {
      for (const evidenceId of evidenceIds) {
        const targetIp = ipv4Int(hostOfTarget(task.target))
        if (targetIp !== null) {
          const linkedAsset = this.db.prepare('SELECT a.ip FROM evidence e JOIN asset a ON a.id=e.asset_id WHERE e.id=?').get(evidenceId)
          if (linkedAsset && ipv4Int(linkedAsset.ip) !== targetIp) {
            throw new Error(`证据 #${evidenceId} 属于 ${linkedAsset.ip}，不能用于完成目标 ${task.target} 的任务`)
          }
        }
        const linked = this.db.prepare('UPDATE evidence SET task_id=? WHERE id=? AND (task_id IS NULL OR task_id=?)').run(id, evidenceId, id)
        if (linked.changes !== 1) throw new Error(`证据 #${evidenceId} 已属于其他任务`)
      }
    }
    const terminal = TERMINAL_STATUSES.includes(status)
    const summary = input.result_summary === undefined ? task.result_summary : String(input.result_summary)
    const error = input.error === undefined ? task.error : String(input.error)

    let inflight = parseJson(task.inflight, {})
    let heartbeatAt = task.last_heartbeat_at
    if (input.heartbeat === true) heartbeatAt = nowIso()
    if (input.inflight !== undefined) {
      if (input.inflight === null || typeof input.inflight !== 'object' || Array.isArray(input.inflight)) {
        throw new Error('inflight 必须是对象（tool/call_id/command/artifacts/note）')
      }
      const next = { ...input.inflight, updated_at: nowIso() }
      const snapshot = json(next)
      if (byteLength(snapshot) > MAX_INFLIGHT_BYTES) throw new Error(`inflight 快照不能超过 ${MAX_INFLIGHT_BYTES} 字节`)
      inflight = next
    }
    if (terminal) { inflight = {}; heartbeatAt = null }

    this.db.prepare(`UPDATE task SET status=?,result_summary=?,error=?,evidence_ids=?,
      last_heartbeat_at=?,inflight=?,updated_at=?,
      lease_owner=CASE WHEN ? THEN NULL ELSE lease_owner END,
      lease_token=CASE WHEN ? THEN NULL ELSE lease_token END,
      lease_expires_at=CASE WHEN ? THEN NULL ELSE lease_expires_at END,
      completed_at=CASE WHEN ? THEN ? ELSE completed_at END WHERE id=?`).run(
      status, summary, error, json(evidenceIds), heartbeatAt, json(inflight), nowIso(),
      Number(terminal), Number(terminal), Number(terminal), Number(terminal), nowIso(), id,
    )
    this.trace(`task.${status}`, { entityKind: 'task', entityId: id, taskId: id, actor: context.actor || task.lease_owner, sessionId: context.sessionId, payload: { previous: task.status, evidence_ids: evidenceIds, inflight } })
    return this.taskView(this.db.prepare('SELECT * FROM task WHERE id=?').get(id))
  }

  traceList(filter = {}) {
    const where = []
    const params = []
    if (filter.task_id) { where.push('task_id=?'); params.push(asInt(filter.task_id, 'task_id')) }
    if (filter.event_type) { where.push('event_type=?'); params.push(String(filter.event_type)) }
    const rows = this.db.prepare(`SELECT * FROM operation_trace ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
      ORDER BY id DESC LIMIT ?`).all(...params, limitOf(filter.limit))
    return rows.map((row) => ({ ...row, payload: parseJson(row.payload, {}) }))
  }

  doctor(context = {}) {
    const quick = this.db.prepare('PRAGMA quick_check').get()
    const foreign = this.db.prepare('PRAGMA foreign_key_check').all()
    const evidence = this.evidenceAudit(20)
    const counts = {}
    for (const table of ['asset', 'vuln', 'evidence', 'task', 'operation_trace']) {
      counts[table] = this.db.prepare(`SELECT COUNT(*) AS n FROM ${table}`).get().n
    }
    const tasks = Object.fromEntries(this.db.prepare('SELECT status,COUNT(*) AS n FROM task GROUP BY status').all().map((row) => [row.status, row.n]))
    const scope = Array.isArray(context.scope) ? context.scope : []
    const roles = context.roles || []
    const ok = Object.values(quick)[0] === 'ok' && foreign.length === 0 && scope.length > 0 && roles.every((role) => Number(role.bytes) > 0)
    const orphanScan = context.orphans && typeof context.orphans === 'object' ? context.orphans : null
    const orphanItems = orphanScan ? orphanScan.orphans : []
    const orphans = orphanScan ? {
      scanned: orphanScan.scanned,
      healthy: orphanScan.healthy,
      count: orphanItems.length,
      interrupted: orphanItems.filter((item) => item.kind === 'interrupted').length,
      abandoned: orphanItems.filter((item) => item.kind === 'abandoned-continuable').length,
      unreported: orphanItems.filter((item) => item.kind === 'unreported').length,
      items: orphanItems.slice(0, 50),
      sourceDir: orphanScan.sourceDir,
      missing: Boolean(orphanScan.missing),
      errors: orphanScan.errors || [],
      advice: '未闭环子代理不会被插件自动唤醒：在父会话中继续对应子代理，或用 redteam_task_recover 回收关联任务；中断的在途调用需核对台账 inflight 快照。',
    } : null
    return {
      ok,
      database: { quick_check: Object.values(quick)[0], foreign_key_violations: foreign, counts },
      scope: { configured: scope.length > 0, entries: scope, warning: scope.length ? null : '未声明授权范围；旧流程可运行，新任务无法获得可靠的范围审计。' },
      roles,
      tasks,
      evidence,
      orphans,
      generated_at: nowIso(),
    }
  }

  nextActions({ limit = 10, orphans = null } = {}) {
    const active = this.taskList({ active: true, limit: 500 })
    const activeKeys = new Set(active.map((task) => `${normalizeTarget(task.target)}|${task.vector}`))
    const actions = []
    const add = (action) => {
      if (!activeKeys.has(`${normalizeTarget(action.target)}|${action.vector}`)) actions.push({ advisory_only: true, requires_confirmation: false, ...action })
    }
    const orphanItems = orphans && Array.isArray(orphans.orphans) ? orphans.orphans : []
    if (orphanItems.length > 0) {
      const interrupted = orphanItems.filter((item) => item.kind === 'interrupted').length
      add({
        role: 'internal', target: '', scope_wide: true, vector: 'orphan-recovery', priority: 95,
        title: `回收 ${orphanItems.length} 个未闭环子代理`,
        reason: interrupted > 0
          ? `${interrupted} 个子代理中断在途调用、结果未落库；其余 ${orphanItems.length - interrupted} 个未回传收尾。在父会话中继续它们，或回收关联任务并核对 inflight 快照。`
          : `${orphanItems.length} 个子代理未回传收尾；在父会话中继续它们，或回收关联任务。`,
        orphans: orphanItems.map((item) => ({ childId: item.childId, parentId: item.parentId, label: item.label, kind: item.kind, ageMs: item.ageMs })),
      })
    }
    const audit = this.evidenceAudit(20)
    if (!audit.ok) add({
      role: 'assess', target: '', scope_wide: true, vector: 'evidence-repair', priority: 100,
      title: '补齐已确认漏洞和计分动作的证据关联',
      reason: `${audit.missing_vuln_evidence} 条漏洞、${audit.missing_score_evidence} 条计分记录尚未关联台账证据`,
    })
    const priorityWeight = { high: 20, medium: 10, low: 0 }
    const assets = this.db.prepare('SELECT * FROM asset LIMIT 1000').all()
      .sort((a, b) => (priorityWeight[b.priority] || 0) - (priorityWeight[a.priority] || 0) || a.id - b.id)
      .slice(0, 100)
    if (assets.length === 0) add({ role: 'recon', target: '', scope_wide: true, vector: 'asset-discovery', priority: 80, title: '建立首批资产事实', reason: '资产库为空' })
    for (const asset of assets) {
      const ports = this.db.prepare("SELECT port,proto FROM port WHERE asset_id=? AND state='open' ORDER BY port").all(asset.id)
      const fingerprints = this.db.prepare('SELECT COUNT(*) AS n FROM fingerprint WHERE asset_id=?').get(asset.id).n
      const candidate = this.db.prepare(`SELECT id,title FROM vuln WHERE asset_id=? AND status='candidate'
        ORDER BY CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 WHEN 'medium' THEN 2 WHEN 'low' THEN 3 ELSE 4 END,id LIMIT 1`).get(asset.id)
      const confirmed = this.db.prepare("SELECT id,title FROM vuln WHERE asset_id=? AND status IN ('confirmed','exploited') ORDER BY id LIMIT 1").get(asset.id)
      const access = this.db.prepare('SELECT COUNT(*) AS n FROM access_session WHERE asset_id=?').get(asset.id).n
      const base = priorityWeight[asset.priority] || 0
      if (asset.test_status !== 'tested') {
        add({ role: 'recon', target: asset.ip, vector: 'service-discovery', priority: 70 + base, title: `确认 ${asset.ip} 的存活和服务`, reason: `test_status=${asset.test_status || 'untested'}`, asset_id: asset.id })
      } else if (ports.length === 0) {
        add({ role: 'recon', target: asset.ip, vector: 'host-review', priority: 55 + base, title: `复核 ${asset.ip} 无开放端口的结论`, reason: '资产已测试但没有端口事实', asset_id: asset.id })
      } else if (fingerprints === 0) {
        add({ role: 'recon', target: asset.ip, vector: 'fingerprinting', priority: 60 + base, title: `识别 ${asset.ip} 的服务指纹`, reason: `${ports.length} 个开放端口尚无指纹`, asset_id: asset.id })
      }
      if (candidate) {
        add({ role: 'vuln-scan', target: asset.ip, vector: `validate-vuln-${candidate.id}`, priority: 80 + base, title: `验证候选漏洞：${candidate.title}`, reason: '候选漏洞尚未形成可核验结论', asset_id: asset.id, vuln_id: candidate.id })
      }
      if (confirmed && access === 0) {
        add({ role: 'exploit', target: asset.ip, vector: `access-validation-${confirmed.id}`, priority: 90 + base, title: `验证已确认漏洞能否形成权限`, reason: confirmed.title, asset_id: asset.id, vuln_id: confirmed.id, requires_confirmation: true })
      }
      if (access > 0) {
        add({ role: 'assess', target: asset.ip, vector: 'access-review', priority: 45 + base, title: `复核 ${asset.ip} 的权限与证据`, reason: `${access} 条权限记录可进入影响分析`, asset_id: asset.id })
      }
    }
    actions.sort((a, b) => b.priority - a.priority || String(a.target).localeCompare(String(b.target)))
    return {
      advisory_only: true,
      actions: actions.slice(0, limitOf(limit, 10)),
      active_tasks: active,
      evidence: { ok: audit.ok, missing_vuln_evidence: audit.missing_vuln_evidence, missing_score_evidence: audit.missing_score_evidence },
      generated_at: nowIso(),
      note: '这里只生成建议，不自动执行。requires_confirmation=true 的动作必须先取得用户确认。',
    }
  }
}
