# dsh-purge 1.2.0 升级、验证与回滚

## 这版改了什么

1.2.0 增加的是作战数据和任务编排能力，不新增扫描器、漏洞载荷或自动利用动作：

- `evidence`：原始证据台账，带 SHA-256 和来源。
- `task`：可租约、可去重、可恢复的任务状态机。
- `operation_trace`：任务和证据的结构化状态轨迹。
- `vuln.evidence_id`、`score_hit.evidence_id`：旧记录与台账证据的可选关联。
- 12 个模型工具：证据增查与审计、任务创建/租约/更新/恢复、轨迹、健康检查和下一步建议。

`redteam_next_action` 只生成建议，不执行动作。`redteam_task_lease` 只租用一个工作项，不自动派生或启动子智能体；真实子智能体仍受原来的 `redteam_agent_slot` 限制。

## 升级前备份

插件代码与靶标数据分开备份。至少保留每个 engagement 的 `assets.db`，以及本仓库副本。Windows PowerShell 示例：

```powershell
Copy-Item "$env:DSH_HOME\redteam\engagements\<靶标>\assets.db" "$env:DSH_HOME\redteam\engagements\<靶标>\assets.db.pre-1.2.0"
```

Linux / proot 示例：

```sh
cp "$DSH_HOME/redteam/engagements/<靶标>/assets.db" "$DSH_HOME/redteam/engagements/<靶标>/assets.db.pre-1.2.0"
```

不要在宿主正在写库时复制唯一一份备份。先结束执行任务并正常重启或停止宿主，再复制。

## 数据库迁移

打开 engagement 时自动执行，可重复运行：

- 新建 `evidence`、`task`、`operation_trace` 及索引。
- 给 `vuln` 和 `score_hit` 增加可空 `evidence_id`。
- 把已有 HTTP 证据、截图、攻击步骤按引用补入台账；已经补过的记录不会重复。
- 不删除旧表、旧列或旧证据正文。

旧漏洞和旧计分不会因为升级就变成“证据完整”。使用 `redteam_evidence_audit` 查看缺口，再逐条关联真实证据。

## 新任务闭环

推荐顺序：

1. `redteam_doctor`：检查范围、角色稿、数据库和证据缺口。
2. `redteam_next_action`：读取只读建议，由主会话和用户决定是否执行。
3. `redteam_task_create`：创建任务。单一目标必须在 engagement 授权范围内；全范围任务显式传 `scope_wide=true`。
4. `redteam_task_lease`：取得租约和随机 `lease_token`，再置为 `running`。
5. 子智能体执行后，用 `redteam_evidence_add` 保存真实回显。`redteam_http_evidence_add`、`redteam_shot_add`、`redteam_chain_add` 会自动返回台账 `evidence_id`。
6. 主会话复核后用 `redteam_task_update` 标 `completed`，同时提交 `evidence_ids`。
7. 中断后先运行 `redteam_task_recover` 和 `redteam_task_list`，不要凭聊天印象重复执行。

合法主路径：

```text
queued → leased → running → completed
                         ↘ waiting_user → running
                         ↘ retryable → leased
                         ↘ failed
```

完成状态必须带证据。错误令牌、越权目标、重复活动任务、跨 IP 证据、非法状态跳转都会被拒绝。

## 本地验证

需要 Node.js 22 或更高版本（测试使用 `node:sqlite` 与 `node:test`），不需要连接任何目标：

```sh
npm test
npm run test:syntax
```

测试数据只使用临时目录和文档保留地址/私网示例，不执行网络扫描。

## 回滚

代码回滚到上一版前，先正常停止宿主并备份当前数据库。恢复代码后，旧版会忽略新增表和列；已写入的新表保留，不自动删除。

如果需要回到升级前的数据状态：

1. 停止宿主与所有执行任务。
2. 再次复制当前 `assets.db`，保留升级后现场。
3. 用 `assets.db.pre-1.2.0` 覆盖当前库。
4. 恢复上一版插件代码并启动。
5. 检查资产、漏洞和计分数量。

不要直接删除新表来“回滚”：这会丢失升级后的任务与证据记录，也不是代码回滚的必要条件。

## 数据安全

证据台账可能包含口令、Token、Cookie、内网地址和原始响应。它属于敏感作战数据：

- 不提交 `assets.db`、`knowledge.db`、engagement 目录、导出报告或原始证据到 Git 仓库。
- 不把真实凭据写进测试 fixture、issue、日志或发布说明。
- 对外报告先脱敏；需要复核时保留受控的原始证据，而不是重新编造请求或回显。
