# 发布就绪检查表

[English](../release-readiness-checklist.md) | **简体中文**

本检查表是发布审查与证据契约，本身不执行构建发布、部署、回滚、切流或绕过审批流程。任一必需门禁处于 `fail`、`blocked` 或缺少证据时，均不得放行发布。

## 自动化质量门禁

GitHub Actions 工作流（`.github/workflows/ci.yml`）是本仓库的权威自动化门禁，拟审查的精确提交必须全部通过以下检查：

| 门禁 | 必需证据 | 本地校验命令 |
| --- | --- | --- |
| 锁定依赖准备 | 离线门禁前完成锁定依赖预拉取 | `cargo fetch --locked` |
| 离线锁定依赖图 | `Cargo.lock` 在零网络下完整解析 | `CARGO_NET_OFFLINE=true cargo metadata --locked --offline --format-version 1` |
| 代码格式 | 零格式化漂移 | `cargo fmt --all -- --check` |
| 单元与集成测试 | 全部 target 通过 | `CARGO_NET_OFFLINE=true cargo test --all-targets` |
| 文档测试 | 公开示例可编译通过 | `CARGO_NET_OFFLINE=true cargo test --doc` |
| 静态分析 | Clippy 零告警 | `CARGO_NET_OFFLINE=true cargo clippy --all-targets --all-features -- -D warnings` |
| Release 编译 | 优化产物在锁定依赖图下编译通过 | `CARGO_NET_OFFLINE=true cargo build --release` |
| Diff 卫生检查 | 无尾随空白或补丁损坏 | `git diff --check` |
| Go Search Gateway `sqlc` 漂移检查 | 使用 `sqlc@v1.32.0` 重新生成后，`internal/store/db` 下无修改、删除或新增未跟踪文件 | `cd services/search-gateway && sqlc generate && test -z "$(git status --porcelain internal/store/db)"` |
| Go Search Gateway 与部署脚本检查 | `gofmt`、`go vet`、竞态测试、构建、`--check-config` 与 `bash -n deploy/docker/*.sh` 全部通过 | `cd services/search-gateway && gofmt -l . && go vet ./... && go test -race ./... && go build ./cmd/search-gateway` |
| Web Console BFF 与 SPA 检查 | BFF 格式/静态/竞态测试/构建与 SPA Lint/类型/单测/构建全部通过 | `cd services/web-console/bff && go vet ./... && go test -race ./...` 与 `cd services/web-console/web && npm run lint && npm run typecheck && npm test && npm run build` |
| Kubernetes 清单渲染 | `base`、`overlays`、独立 `db-migrate` Job 与 `addons` 全部渲染清洁 | `kubectl kustomize deploy/k8s/{base,overlays/staging,overlays/prod,jobs/db-migrate,addons/*}` |

`cargo fetch --locked` 是仓库 CI 中唯一允许访问 Cargo Registry 的步骤；此后的全部 Rust 门禁强制开启离线模式，不调用外部模型、数据库、密钥库或部署 API。联网依赖漏洞、License、SBOM 与密钥扫描须在批准的安全流水线中执行并留存证据。

## 安全门禁

| 门禁 | 验收条件 | 证据 |
| --- | --- | --- |
| 身份认证 | 凭据校验与签发边界经审查，无匿名高危路径 | 认证评审与负向测试 |
| 租户隔离 | ACL 下推与跨租户拒绝测试全部通过 | 检索适配契约报告 |
| 密钥安全 | 代码、日志、链路、审计与公开错误中零明文凭据 | 密钥扫描与脱敏报告 |
| 出站与 SSRF | HTTP/工具目标精确白名单且按需阻断私网访问 | 适配器安全测试报告 |
| 提示词注入 | 召回内容无法篡改策略、工具权限或系统指令 | 对抗样例测试报告 |
| 工具越权 | 写确认、风险分级、幂等与审计不可绕过 | 工具安全契约报告 |
| 数据治理 | 分类分级、脱敏投影、保留、删除与驻留要求已审批 | 数据合规审查记录 |
| 依赖供应链 | License、漏洞、溯源与 SBOM 无未决阻断项 | 安全流水线产物 |

## 可靠性门禁

- 慢依赖测试验证截止时间、取消传播、有界响应与资源清理无泄漏。
- 并发与压测验证活跃请求计数、任务租约、连接池与缓冲区无泄漏。
- 重启与重复请求测试验证至少一次执行且不产生重复下游副作用。
- 检索相关性与 Grounding 评测满足目标业务线的 Recall、MRR/NDCG、引用与降级阈值。
- 对应 SLO 的指标、链路、审计、就绪探针、告警路由与应急手册就绪。

## 人工审批门禁

以下卡点必须由具名审批人确认，禁止由脚本或 Agent 自动跳过：

- 生产配置与批准的密钥注入路径审查通过。
- 数据保留、访问、删除、上游模型驻留与审计访问审查通过。
- 预发（Staging）环境端到端验证在成本与 SLO 预算内通过。
- 灰度发布计划、观察窗口、回滚预案与值班责任人已登记。
- 已按组织变更流程获得发布审批。

## 当前状态

仓库已通过 GitHub Actions（`.github/workflows/ci.yml`）覆盖 Rust 全套离线门禁、`search-gateway` 与 `web-console/bff` 的 Go `-race` 门禁、前端 ESLint/TypeScript/Vitest/Vite 门禁以及 7 组 Kustomize 清单渲染校验。正式生产放量前，仍须补充外部安全/SBOM 扫描、压测/Fuzz、数据治理签字、真实集群端到端验收与人工发布审批。
