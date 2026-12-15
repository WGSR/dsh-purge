/**
 * 孤儿子代理只读扫描（1.2.3）。
 *
 * 背景：父子唤醒只走「子代理正常 settle → 运行时给父会话排收尾通知 → 父开新轮」
 * 这条活链路。引擎中途重启 / 被强杀会绕过它：在途调用已记录但结果未持久化，
 * 子代理挂成「未运行·可继续·已中断」，而父会话本轮已结束、收件箱为空，对话看起来
 * 像做完了。本模块只读宿主投影缓存，把这类「已登记但未闭环」的子代理挑出来交给
 * doctor / next_action 做补偿提醒；**不写缓存、不自动唤醒父会话**（该能力在宿主运行时，
 * 插件侧无法可靠触发）。
 *
 * 缓存结构（已按真机 1.2.2 核准，字段缺失时一律容错降级，不抛错）：
 *   `<sessionsDir>/<sessionId>.json`
 *   ├─ record.identity.createdAt
 *   ├─ record.rows.subagent.val.identity.{mode,label}
 *   ├─ record.rows.subagentTiming.val.{descriptorSeen,settledMs,active.since,active.through,lastTurnCompleted}
 *   ├─ record.rows.sessionStats.val.{pendingCalls:{callId:epochMs},openStep}
 *   └─ record.rows.subagentCatalog.val.head.values[].{childId,childCreatedAt,mode,label}
 */
import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs'
import { join } from 'node:path'
import { homedir } from 'node:os'

/** 单份缓存超过该字节数就只记元信息，不解析正文，避免异常大文件拖垮扫描。 */
const MAX_FILE_BYTES = 2 * 1024 * 1024
/** 单个子代理列出的在途调用条数上限，超出截断并计数。 */
const MAX_PENDING = 50

const homeDir = () => process.env.DSH_HOME || join(homedir(), '.dsh')

/** 解析缓存目录：显式入参 > sessionsDir 入参 > $DSH_HOME/storages/session_projcache/sessions。 */
export function resolveSessionsDir(options = {}) {
  if (typeof options.sessionsDir === 'string' && options.sessionsDir) return options.sessionsDir
  const home = typeof options.home === 'string' && options.home ? options.home : homeDir()
  return join(home, 'storages', 'session_projcache', 'sessions')
}

function readJsonSafe(file) {
  let text
  try {
    const st = statSync(file)
    if (st.size > MAX_FILE_BYTES) return { error: 'too-large', skippedBytes: st.size }
    text = readFileSync(file, 'utf8')
  } catch (error) {
    return { error: error && error.message ? error.message : String(error) }
  }
  try {
    return { value: JSON.parse(text) }
  } catch (error) {
    return { error: 'parse: ' + (error && error.message ? error.message : String(error)) }
  }
}

const num = (value) => {
  const n = Number(value)
  return Number.isFinite(n) && n > 0 ? n : null
}

/**
 * 扫描全部会话投影缓存，分类未闭环子代理。
 * @param {object} [options]
 * @param {string} [options.home] - DSH_HOME 根目录
 * @param {string} [options.sessionsDir] - 显式缓存目录（测试用）
 * @param {number} [options.now] - 当前 epoch ms（测试用）
 * @returns {{sourceDir:string,missing:boolean,scanned:number,healthy:number,orphans:Array,errors:Array}}
 */
export function scanOrphans(options = {}) {
  const sourceDir = resolveSessionsDir(options)
  const now = Number(options.now) || Date.now()
  const result = { sourceDir, missing: false, scanned: 0, healthy: 0, orphans: [], errors: [] }

  if (!existsSync(sourceDir)) {
    result.missing = true
    return result
  }

  let files
  try {
    files = readdirSync(sourceDir).filter((name) => name.endsWith('.json'))
  } catch (error) {
    result.errors.push({ sourceDir, error: error && error.message ? error.message : String(error) })
    return result
  }

  /** childId → 父会话文件 id（父目录的 subagentCatalog 反查）。 */
  const parentOf = new Map()
  /** 先两遍：第一遍收 catalog 父子关系，第二遍分类。 */
  const parsed = []

  for (const name of files) {
    const sessionId = name.replace(/\.json$/, '')
    const file = join(sourceDir, name)
    const { value, error, skippedBytes } = readJsonSafe(file)
    if (error) {
      result.errors.push({ sessionId, file, error, skippedBytes })
      continue
    }
    result.scanned += 1
    const record = value && value.record ? value.record : {}
    const rows = record.rows || {}

    const catalog = rows.subagentCatalog && rows.subagentCatalog.val
      && rows.subagentCatalog.val.head && rows.subagentCatalog.val.head.values
    if (Array.isArray(catalog)) {
      for (const entry of catalog) {
        const childId = entry && entry.childId ? String(entry.childId) : null
        if (childId) parentOf.set(childId, sessionId)
      }
    }
    parsed.push({ sessionId, record, rows })
  }

  for (const { sessionId, record, rows } of parsed) {
    const sub = rows.subagent && rows.subagent.val ? rows.subagent.val : {}
    const identity = sub.identity && typeof sub.identity === 'object' ? sub.identity : sub
    const isChildRecord = typeof identity.mode === 'string' || typeof identity.label === 'string'
    const timing = rows.subagentTiming && rows.subagentTiming.val ? rows.subagentTiming.val : {}
    const stats = rows.sessionStats && rows.sessionStats.val ? rows.sessionStats.val : {}

    const pendingRaw = stats.pendingCalls && typeof stats.pendingCalls === 'object' ? stats.pendingCalls : {}
    const pendingCalls = Object.entries(pendingRaw)
      .map(([callId, at]) => ({ callId: String(callId), at: num(at) }))
      .slice(0, MAX_PENDING)
    const pendingTruncated = Object.keys(pendingRaw).length > pendingCalls.length

    const settledMs = Number(timing.settledMs) || 0
    const activeThrough = num(timing.active && timing.active.through)
    const createdAt = num(record.identity && record.identity.createdAt)
    const parentId = parentOf.get(sessionId) || null

    /* 主会话：既不是子代理记录，也没被任何父目录登记为 child → 不参评。 */
    if (!isChildRecord && !parentId) continue

    const base = {
      childId: sessionId,
      parentId,
      label: typeof identity.label === 'string' && identity.label ? identity.label : '',
      mode: typeof identity.mode === 'string' && identity.mode ? identity.mode : '',
      createdAt,
      lastActiveAt: activeThrough,
      settledMs,
      descriptorSeen: timing.descriptorSeen === undefined ? null : Boolean(timing.descriptorSeen),
      pendingCalls,
      pendingTruncated,
      openStep: stats.openStep === undefined ? null : stats.openStep,
    }

    if (settledMs > 0 && pendingCalls.length === 0) {
      result.healthy += 1
      continue
    }

    let kind
    if (settledMs === 0 && pendingCalls.length > 0) {
      /* 在途调用挂起：引擎中断，结果未持久化，是本次排查的主故障形态。 */
      kind = 'interrupted'
    } else if (settledMs === 0 && (activeThrough || timing.lastTurnCompleted === false)) {
      /* 已委派但没回传收尾，也没有未闭环的工具调用：可能卡在等待 / 被静默回收。 */
      kind = 'abandoned-continuable'
    } else {
      /* 信息不足：登记过、未闭环，但缓存里既没有在途调用也没有活跃时间，低置信列出。 */
      kind = 'unreported'
    }

    const lastActiveAt = activeThrough || createdAt
    result.orphans.push({
      ...base,
      kind,
      ageMs: lastActiveAt ? Math.max(0, now - lastActiveAt) : null,
      confidence: kind === 'unreported' ? 'low' : 'normal',
      sourceFile: join(sourceDir, `${sessionId}.json`),
    })
  }

  result.orphans.sort((a, b) => (b.ageMs ?? 0) - (a.ageMs ?? 0))
  return result
}
