/**
 * 红队子会话的角色稿。
 *
 * 指挥派活时在任务第一行写 `redteamRole: <code>`。
 * 子会话领到这条用户消息时记下角色，组装系统提示词时把
 * `engagements/<靶标>/agents/<code>.md` 原样放进清洗稿和运行环境前提之间。
 * 没有这一行就不猜角色。
 */
import { appendFileSync, existsSync, readdirSync, readFileSync, statSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { isRedteamSession } from '../identity.js'
import { redteamRoot } from './platform-config.js'
import { boundEngagementIdForAgent } from './session-bindings.js'

/** 角色注入的探针日志：和 assemble.rewrite 同一个文件（/tmp/dsh-purge-desktop.log）。 */
function roleLog(fields) {
  try {
    appendFileSync(
      join(tmpdir(), 'dsh-purge-desktop.log'),
      `${new Date().toISOString()} [role.resolve] ${fields}\n`,
      'utf8',
    )
  } catch { /* 探针失败不阻断组装 */ }
}

const ROLE_TAG = /^[ \t]*redteamRole:[ \t]*(recon|assess|vuln-scan|exploit|internal)[ \t]*$/im

const roleBySession = new Map()
// 模块级 Map,跨 install/dispose 都不清,长开进程 session id 持续堆积。
// FIFO 兜底:超过 400 淘汰最早 100 条;角色很短(字符串),阈值可以放宽。
const ROLE_SESSION_CAP = 400
const ROLE_SESSION_EVICT = 100

function evictRoleBySessionIfOverflow() {
  if (roleBySession.size < ROLE_SESSION_CAP) return
  let i = 0
  for (const k of roleBySession.keys()) {
    if (i >= ROLE_SESSION_EVICT) break
    roleBySession.delete(k)
    i += 1
  }
}

export function parseRedteamRole(text) {
  const matched = String(text || '').match(ROLE_TAG)
  return matched ? matched[1].toLowerCase() : ''
}

export function textOfMessage(message) {
  if (!message) return ''
  if (typeof message === 'string') return message
  const content = message.content ?? message.text
  if (typeof content === 'string') return content
  if (!Array.isArray(content)) return ''
  return content.map((block) => (typeof block?.text === 'string' ? block.text : '')).join('\n')
}

function remember(agent, role) {
  const ids = [agent?.session?.id, agent?.id].filter((id) => id !== undefined && id !== null)
  if (ids.length) evictRoleBySessionIfOverflow()
  for (const id of ids) roleBySession.set(String(id), role)
}

function isRedteamChild(session, agent) {
  const header = session?.header
  if (header?.origin !== 'subagent' && !((header?.delegationDepth ?? 0) > 0)) return false
  return isRedteamSession({ session, agent: agent ? { ...agent, session } : { session } })
}

export function noteClaimedMessage(payload) {
  const agent = payload?.agent
  const session = agent?.session
  if (!isRedteamChild(session, agent)) return
  const role = parseRedteamRole(textOfMessage(payload?.message))
  if (!role) return
  remember(agent, role)
}

function roleFromSessionEvents(session) {
  const events = []
  try {
    if (typeof session?.snapshotEvents === 'function') {
      const got = session.snapshotEvents()
      if (Array.isArray(got)) events.push(...got)
    }
  } catch { /* 读不到历史就只用已记下的角色 */ }
  if (Array.isArray(session?.events)) events.push(...session.events)
  let found = ''
  for (const event of events) {
    if (!event || event.type !== 'user/message') continue
    const data = event.data
    const role = parseRedteamRole(textOfMessage(data?.message || data))
    if (role) found = role
  }
  return found
}

function safeEngagementId(id) {
  const text = String(id || '').trim()
  if (!text || text.length > 200) return ''
  if (text.includes('..') || text.includes('/') || text.includes('\\') || text.includes('\0')) return ''
  return text
}

function roleFileOf(id, role) {
  return join(redteamRoot(), 'engagements', id, 'agents', role + '.md')
}

/** 这个靶标 dir 里是否真有该角色的稿子（没有就换下一个候选）。 */
function engagementHasRole(id, role) {
  try { return existsSync(roleFileOf(id, role)) } catch { return false }
}

/**
 * 本次子会话该用哪个靶标的角色稿。
 *
 * 0.9.0 起靶标绑定是「按根会话」写的（redteam_engagement_open 传 bindCurrent: false），
 * 全局 `current` 指针在只用会话绑定时**根本不会生成** —— 旧实现只读那个指针，
 * 于是子会话永远拿不到角色稿，只剩指挥人设，派活即"拒接"。
 * 现在的顺序：
 *   ① 全局指针（面板切换靶标时写）
 *   ② 本会话/父链上的绑定（redteam_engagement_open / redteam_session_bind 写的）
 *   ③ 兜底：最近改动、且带这份角色稿的靶标（单靶标场景几乎总命中这一条）
 */
function currentEngagementId(agent, session, role) {
  const root = (() => { try { return redteamRoot() } catch { return '' } })()
  if (!root) return ''
  /* ① 全局「当前靶标」指针 */
  try {
    const id = safeEngagementId(readFileSync(join(root, 'current'), 'utf8'))
    if (id && engagementHasRole(id, role)) return id
  } catch { /* 无指针是常态 */ }
  /* ② 会话链绑定 */
  try {
    const id = safeEngagementId(boundEngagementIdForAgent(agent || { session }))
    if (id && engagementHasRole(id, role)) return id
  } catch { /* 绑定模块不可用时走兜底 */ }
  /* ③ 最近改动、且带该角色稿的靶标 */
  try {
    const base = join(root, 'engagements')
    let best = ''
    let bestAt = -1
    for (const entry of readdirSync(base, { withFileTypes: true })) {
      if (!entry.isDirectory()) continue
      const id = safeEngagementId(entry.name)
      if (!id || !engagementHasRole(id, role)) continue
      let at = -1
      try { at = statSync(roleFileOf(id, role)).mtimeMs } catch { at = -1 }
      try {
        const dbAt = statSync(join(base, id, 'assets.db')).mtimeMs
        if (dbAt > at) at = dbAt
      } catch { /* 没库文件就按稿子时间 */ }
      if (at > bestAt) { bestAt = at; best = id }
    }
    return best
  } catch {
    return ''
  }
}

function readRoleFile(engagementId, role) {
  const id = safeEngagementId(engagementId)
  if (!id || !parseRedteamRole('redteamRole: ' + role)) return ''
  try {
    const path = join(redteamRoot(), 'engagements', id, 'agents', role + '.md')
    if (!existsSync(path)) return ''
    return readFileSync(path, 'utf8').trim()
  } catch {
    return ''
  }
}

export function resolveSubagentRoleText(context) {
  try {
    const agent = context?.agent
    const session = agent?.session || context?.session
    if (!isRedteamChild(session, agent)) return ''
    const sessionId = session?.id ?? agent?.id
    let role = sessionId !== undefined && sessionId !== null
      ? roleBySession.get(String(sessionId)) || ''
      : ''
    const fromMap = role !== ''
    if (!role) {
      role = roleFromSessionEvents(session)
      if (role) remember(agent || { session }, role)
    }
    if (!role) {
      roleLog(`session=${sessionId ?? '-'} role=- src=none bytes=0`)
      return ''
    }
    const engagementId = currentEngagementId(agent, session, role)
    const text = readRoleFile(engagementId, role)
    roleLog(
      `session=${sessionId ?? '-'} role=${role} src=${fromMap ? 'map' : 'events'}`
      + ` eng=${engagementId || '-'} bytes=${text.length}`,
    )
    return text
  } catch {
    return ''
  }
}

export function installSubagentRoleCapture(ctx) {
  if (!ctx || typeof ctx.on !== 'function') return
  if (ctx.__dshPurgeRoleCapture) return
  ctx.__dshPurgeRoleCapture = true
  const hook = (payload) => {
    try { noteClaimedMessage(payload) } catch { /* 记角色失败不阻断领消息 */ }
  }
  // ctx.effect:plugin dispose 时解绑 agent/inbox/claimed,否则重载后角色记录函数 N 份叠加触发。
  // installed flag:cordis 允许同一 handler 多次注册会多次触发;我们只需挂一次。
  const effect = ctx.effect
  if (typeof effect === 'function') {
    effect.call(ctx, () => {
      let installed = false
      let disposer = null
      const install = () => {
        if (installed) return
        try {
          disposer = ctx.on('agent/inbox/claimed', hook, { global: true, prepend: true })
          installed = true
        } catch { /* ignore */ }
      }
      install()
      queueMicrotask(install)
      const timer = setTimeout(install, 800)
      return () => {
        clearTimeout(timer)
        try { if (typeof disposer === 'function') disposer() } catch { /* ignore */ }
        delete ctx.__dshPurgeRoleCapture
      }
    })
    return
  }
  // ctx.effect 不可用(非 cordis 环境)时退回原逻辑。
  let installed = false
  const install = () => {
    if (installed) return
    try { ctx.on('agent/inbox/claimed', hook, { global: true, prepend: true }); installed = true } catch { /* ignore */ }
  }
  install()
  queueMicrotask(install)
  setTimeout(install, 800)
}
