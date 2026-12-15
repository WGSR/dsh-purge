/**
 * 会话 → 靶标绑定表（tools.js 写，role-section.js 读）。
 *
 * 单独一个模块的理由：子会话角色稿注入（role-section）需要知道「本会话链绑在哪个靶标」，
 * 但那份绑定只存在 tools.js 的模块级 Map 里。放到这里双方共用一份，避免
 * role-section 为了一个只读查询去 import 整个工具集（那会拉起 dsh-tools 解析等重依赖）。
 *
 * 约定：绑定键是**根会话 id**（一路沿 `session.header.parentSession` 走到顶层），
 * 子智能体因此天然继承父会话的靶标；不同主会话之间互不串写。
 */

const bindings = new Map()

const BINDINGS_CAP = 500
/**
 * FIFO 上限：长会话里失效的 session id 会一直堆积，最老的淘汰（近似 LRU）。
 * @param m - 目标 Map（就地替换 set）
 * @param cap - 上限
 */
function capMap(m, cap) {
  const origSet = m.set.bind(m)
  m.set = (k, v) => {
    if (!m.has(k) && m.size >= cap) {
      const first = m.keys().next().value
      if (first !== undefined) m.delete(first)
    }
    return origSet(k, v)
  }
}

capMap(bindings, BINDINGS_CAP)

export { bindings }

/**
 * 一次调用的会话解析结果。
 * @param exec - 工具执行上下文（只用到 `exec.agent.session`）
 * @returns `{ id, parentId, session }`；无会话时返回空对象
 */
export function sessionInfoOf(exec) {
  const agent = exec && exec.agent
  const session = agent && agent.session
  if (session === undefined || session === null) return {}
  const id = session.id === undefined ? undefined : String(session.id)
  let parentId
  try {
    const header = session.header
    parentId = header && header.parentSession !== undefined && header.parentSession !== null
      ? String(header.parentSession)
      : undefined
  } catch { parentId = undefined }
  return { id: id, parentId: parentId, session: session }
}

/**
 * 解析"根会话"：一路沿 parentSession 走到最顶层的会话 id。
 * @param session - 起始会话
 * @returns `{ rootId, chain }`；chain 是沿途会话 id（含自身）
 */
export function resolveRootSession(session) {
  const chain = []
  let cur = session
  let guard = 0
  while (cur !== undefined && cur !== null && guard < 64) {
    const info = sessionInfoOf({ agent: { session: cur } })
    if (info.id === undefined) break
    chain.push(info.id)
    if (info.parentId === undefined || info.parentId === '') break
    let parent
    try {
      const store = cur.store
      parent = store && typeof store.get === 'function' ? store.get(info.parentId) : undefined
    } catch { parent = undefined }
    if (parent === undefined || parent === null) {
      /* 父会话不在内存里（被回收 / 冷启动）：父 id 本身就是稳定的根键 */
      return { rootId: info.parentId, chain: chain.concat([info.parentId]) }
    }
    cur = parent
    guard += 1
  }
  return { rootId: chain.length > 0 ? chain[chain.length - 1] : undefined, chain: chain }
}

/**
 * 绑定键 + 会话链。
 * @param exec - 工具执行上下文
 * @returns `{ rootId, sessionId, chain }`
 */
export function bindingKeyOf(exec) {
  const info = sessionInfoOf(exec)
  if (info.id === undefined) return { rootId: undefined, sessionId: undefined, chain: [] }
  const resolved = resolveRootSession(info.session)
  const rootId = resolved.rootId === undefined ? info.id : resolved.rootId
  return { rootId, sessionId: info.id, chain: resolved.chain }
}

/**
 * 只读查询：某个 agent 顺着会话链绑在哪个靶标。
 * 只读 bindings，不写状态、不回退全局「当前靶标」指针 —— 那是 resolveEngagement 的职责。
 * @param agent - 任意带 session 的 agent（子会话会顺着 parentSession 找到父会话的绑定）
 * @returns engagementId，未绑定时返回 ''
 */
export function boundEngagementIdForAgent(agent) {
  try {
    const { rootId, sessionId, chain } = bindingKeyOf({ agent })
    const keys = Array.from(new Set([rootId, sessionId, ...chain].filter(Boolean)))
    for (const key of keys) {
      const bound = bindings.get(key)
      if (typeof bound === 'string' && bound.length > 0) return bound
    }
  } catch { /* 会话不可读时交给调用方兜底 */ }
  return ''
}
