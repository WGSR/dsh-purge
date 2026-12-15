/**
 * 1.2.0 作战编排工具。独立注册，避免继续膨胀 tools.js。
 * 所有写入仍走 RedteamStore，不向模型开放 SQL 或文件路径写权限。
 */
import { EVIDENCE_KINDS, TASK_ROLES, TASK_STATUSES } from './operations.js'

export function registerOperationsTools({ ctx, defineTool, storeForExec, withStructuredErrors }) {
  /* 与 tools.js 同一套返回约定：execute 回 JSON 字符串，render 再包成 content 块数组。
     注意 render 必须返回 `[{ type: 'text', text }]`——宿主拿到字符串会去调
     `content.some(...)`，直接抛 "content.some is not a function"（1.2.0 曾把 text 写成
     JSON.stringify，render 回了字符串，正是这个故障的根因）。 */
  const json = (value) => JSON.stringify(value, null, 2)
  const text = (value) => [{ type: 'text', text: typeof value === 'string' ? value : json(value) }]
  const output = { schema: { type: 'string' }, render: (_args, value) => text(value) }
  const register = (definition) => {
    /* dsh defineTool 接收「字段名 → schema」，不是标准 JSON Schema 的 properties 包装。 */
    const required = definition.parameters && Array.isArray(definition.parameters.required)
      ? definition.parameters.required : []
    const parameters = definition.parameters && definition.parameters.properties
      ? Object.fromEntries(Object.entries(definition.parameters.properties).map(([key, schema]) => [key, required.includes(key) ? { ...schema, required: true } : schema]))
      : definition.parameters
    return ctx.tools.register(withStructuredErrors(defineTool({
      ...definition,
      parameters,
      output,
    })))
  }
  const bound = (exec) => {
    /* 必须整份 exec 传下去：resolveEngagement 要按「根会话 + 父链」解析绑定，
       只给 sessionId 会让子智能体的写入落到错误靶标（或直接解析失败）。 */
    const pair = storeForExec(exec)
    if (!pair || !pair.id) throw new Error('当前会话尚未绑定靶标，请先用 redteam_engagement_open')
    return { ...pair, context: { actor: exec && exec.sessionId, sessionId: exec && exec.sessionId } }
  }

  register({
    name: 'redteam_evidence_add',
    description: '把一段可复核的原始证据写入台账并计算 SHA-256。保存真实回显/命令结果，不要只写“成功”。完成后用返回的 evidence_id 关联漏洞、得分或任务。单条最大 512KB。',
    parameters: {
      type: 'object',
      required: ['label'],
      properties: {
        label: { type: 'string' },
        kind: { type: 'string', enum: EVIDENCE_KINDS, default: 'note' },
        content: { type: 'string', description: '原始请求/响应、文件摘要或其他证据正文' },
        command: { type: 'string', description: '实际执行的命令；不主动执行' },
        result: { type: 'string', description: '真实命令输出或判定结果' },
        asset_id: { type: 'number' }, vuln_id: { type: 'number' }, task_id: { type: 'number' },
        source: { type: 'string' }, captured_by: { type: 'string' },
        metadata: { type: 'object', additionalProperties: true },
      },
    },
    async execute(args, exec) {
      const { store, id, context } = bound(exec)
      const row = store.evidenceAdd(id, args, context)
      return json({ ok: true, evidence_id: row.id, sha256: row.sha256, byte_length: row.byte_length, kind: row.kind, label: row.label })
    },
  })

  register({
    name: 'redteam_evidence_list',
    description: '按任务、资产、漏洞或类型列出台账证据；默认不展开大段正文，需要原文再用 redteam_evidence_get。',
    parameters: {
      type: 'object', properties: {
        task_id: { type: 'number' }, asset_id: { type: 'number' }, vuln_id: { type: 'number' },
        kind: { type: 'string', enum: EVIDENCE_KINDS }, limit: { type: 'number', default: 100 },
      },
    },
    async execute(args, exec) {
      const { store, id } = bound(exec)
      return json({ ok: true, items: store.evidenceList(id, args) })
    },
  })

  register({
    name: 'redteam_evidence_get',
    description: '读取一条台账证据的完整原文、命令、结果和哈希，用于复核或写报告。',
    parameters: { type: 'object', required: ['evidence_id'], properties: { evidence_id: { type: 'number' } } },
    async execute(args, exec) {
      const { store, id } = bound(exec)
      return json({ ok: true, evidence: store.evidenceGet(id, args.evidence_id) })
    },
  })

  register({
    name: 'redteam_evidence_audit',
    description: '只读审计：列出已确认/已利用漏洞和计分记录中尚未关联台账证据的条目，以及过期任务。旧记录不会被自动改成“已验证”。',
    parameters: { type: 'object', properties: { limit: { type: 'number', default: 100 } } },
    async execute(args, exec) {
      const { store, id } = bound(exec)
      return json({ ok: true, engagement: id, audit: store.evidenceAudit(id, args.limit) })
    },
  })

  register({
    name: 'redteam_task_create',
    description: '创建可恢复执行任务。role/vector/title 必填；配置了授权范围时 target 必须在范围内。相同 role+target+vector 的活动任务会去重。创建后由主会话显式 lease，不会自动执行。',
    parameters: {
      type: 'object', required: ['role', 'title', 'vector'],
      properties: {
        role: { type: 'string', enum: TASK_ROLES }, title: { type: 'string' }, target: { type: 'string' },
        scope_wide: { type: 'boolean', default: false, description: '仅当任务确实覆盖整个已授权靶标且没有单一 target 时显式置 true' },
        vector: { type: 'string', description: '稳定的动作标识，如 fingerprinting 或 validate-vuln-12' },
        priority: { type: 'number', default: 50 }, max_attempts: { type: 'number', default: 3 },
      },
    },
    async execute(args, exec) {
      const { store, id, context } = bound(exec)
      const task = store.taskCreate(id, args, context)
      return json({ ok: true, engagement: id, task })
    },
  })

  register({
    name: 'redteam_task_list',
    description: '列出任务及状态、尝试次数、证据和失败原因；active=true 只看未结束任务。租约令牌不会出现在列表里。',
    parameters: { type: 'object', properties: {
      status: { type: 'string', enum: TASK_STATUSES }, role: { type: 'string', enum: TASK_ROLES },
      active: { type: 'boolean' }, limit: { type: 'number', default: 100 },
    } },
    async execute(args, exec) {
      const { store, id } = bound(exec)
      return json({ ok: true, items: store.taskList(id, args) })
    },
  })

  register({
    name: 'redteam_task_lease',
    description: '获取一个排队任务的执行租约和随机 lease_token。默认 15 分钟、最多 3 个并发执行租约；令牌只返回给本次租用者。此操作只改变任务状态，不自动调用子智能体。',
    parameters: { type: 'object', properties: {
      task_id: { type: 'number' }, role: { type: 'string', enum: TASK_ROLES }, owner: { type: 'string' },
      ttl_seconds: { type: 'number', default: 900 }, max_agents: { type: 'number', default: 3 },
    } },
    async execute(args, exec) {
      const { store, id, context } = bound(exec)
      const task = store.taskLease(id, args, context)
      return json({ ok: true, task, hint: task ? '下一步用 redteam_task_update 置 running；完成后必须提交 evidence_ids。' : '没有可租用的排队任务。' })
    },
  })

  register({
    name: 'redteam_task_update',
    description: '推进任务状态。leased→running→completed 是常规路径；完成必须提交有效 evidence_ids。leased/running/waiting_user 任务必须携带对应 lease_token，非法跳转会被拒绝。长任务执行前可用 inflight 落一份在途调用快照（tool/call_id/command/artifacts/note），heartbeat=true 刷新心跳；引擎中断后回收会保留这份快照便于续跑。',
    parameters: {
      type: 'object', required: ['task_id', 'status'],
      properties: {
        task_id: { type: 'number' }, status: { type: 'string', enum: TASK_STATUSES },
        lease_token: { type: 'string' }, evidence_ids: { type: 'array', items: { type: 'number' } },
        result_summary: { type: 'string' }, error: { type: 'string' },
        heartbeat: { type: 'boolean', description: '仅刷新执行心跳，不改变状态；活跃任务仍需携带 lease_token' },
        inflight: { type: 'object', additionalProperties: true, description: '在途调用快照：tool、call_id、command、artifacts、note；中断回收后据此续跑' },
      },
    },
    async execute(args, exec) {
      const { store, id, context } = bound(exec)
      const task = store.taskUpdate(id, args.task_id, args, context)
      return json({ ok: true, task })
    },
  })

  register({
    name: 'redteam_task_recover',
    description: '回收已过期租约：未超过 max_attempts 的任务转为 retryable，否则 failed。只处理过期任务，不中断正常执行者。',
    parameters: { type: 'object', properties: {} },
    async execute(_args, exec) {
      const { store, id, context } = bound(exec)
      const items = store.taskRecover(id, context)
      return json({ ok: true, recovered: items.length, items })
    },
  })

  register({
    name: 'redteam_trace_list',
    description: '查看任务和证据的结构化操作轨迹。轨迹只保存状态与元数据，证据正文在 evidence 表。',
    parameters: { type: 'object', properties: { task_id: { type: 'number' }, event_type: { type: 'string' }, limit: { type: 'number', default: 100 } } },
    async execute(args, exec) {
      const { store, id } = bound(exec)
      return json({ ok: true, items: store.traceList(id, args) })
    },
  })

  register({
    name: 'redteam_doctor',
    description: '一屏只读健康检查：SQLite quick_check/外键、授权范围、角色稿字节数、任务状态、证据缺口、过期租约，以及未闭环（中断/失联）子代理清单。用于开工前和排障时，不代替 redteam_preflight 的工具链检查。',
    parameters: { type: 'object', properties: {} },
    async execute(_args, exec) {
      const { store, id } = bound(exec)
      return json({ ok: true, engagement: id, doctor: store.doctor(id) })
    },
  })

  register({
    name: 'redteam_orphans',
    description: '只读扫描宿主会话投影缓存，列出已委派但未正常收尾的子代理：interrupted=在途调用中断、结果未落库；abandoned-continuable=未回传收尾；unreported=信息不足低置信。插件不会自动唤醒父会话；回收后在父会话中继续对应子代理，或用 redteam_task_recover 回收关联任务。',
    parameters: { type: 'object', properties: {} },
    async execute(_args, exec) {
      const { store, id } = bound(exec)
      return json({ ok: true, engagement: id, orphans: store.orphans() })
    },
  })

  register({
    name: 'redteam_next_action',
    description: '根据资产状态、指纹、候选/已确认漏洞、权限和证据缺口生成下一步建议。只建议不执行；requires_confirmation=true 的利用动作必须先获得用户确认。',
    parameters: { type: 'object', properties: { limit: { type: 'number', default: 10 } } },
    async execute(args, exec) {
      const { store, id } = bound(exec)
      return json({ ok: true, engagement: id, ...store.nextActions(id, args) })
    },
  })
}
