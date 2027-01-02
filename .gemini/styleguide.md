# Aginix Code Review Style Guide

## 语言与风格
- 所有 PR 摘要和 Review 评论统一使用**简体中文**。
- 聚焦正确性、安全边界、并发一致性、资源释放与兼容性，忽略已被 `cargo fmt`、`clippy`、`gofmt`、`eslint` 覆盖的纯格式问题。
- 每条评论需给出具体触发路径和可落地的修改建议；跳过已忽略的自动生成文件（如 `internal/store/db/**`）。

## Rust 核心库与服务端（`src/`, `tests/`）
- **三层架构边界**：核心领域层不得反向依赖边缘适配器（HTTP/RPC/OAuth/Redis/OTel）；生产路径统一走 `AsyncAgentRuntime`，本地 `src/runtime.rs` 需与 `src/async_runtime.rs` 保持语义同步。
- **安全与 Panic 防护**：严禁引入 `unsafe`；发布构建使用 `panic = "abort"`，对不可信输入、配置或网络响应禁止使用 `unwrap()`、`expect()`、未检查下标或可能溢出的算术运算。
- **密钥与 PII 脱敏**：持有密钥、Token、OAuth Code/State、原始查询或 PII 的类型不得 `#[derive(Debug)]`，必须手动脱敏；禁止明文落盘或日志输出；AES-GCM 需绑定 AAD，标识脱敏需使用 keyed HMAC-SHA256。
- **资源清理**：并发槽位、配额、租约和活跃请求计数在 `?` 或提前 `return` 路径上必须通过 Guard / `Drop` 释放。
- **离线测试契约**：核心测试必须在 `CARGO_NET_OFFLINE=true` 下无外网依赖通过。

## Go 服务（`services/search-gateway`, `services/web-console/bff`）
- **SQL 与事务规范**：`search-gateway` 的业务 SQL 统一放在 `sql/queries/*.sql` 并由 `sqlc` 生成，禁止在业务代码中新增手写 SQL（仅 `migrate.go` 除外）；事务统一通过 `execTx` 执行，确保上下文取消或 panic 时使用独立超时上下文安全回滚。
- **鉴权与安全边界**：Bearer Key / CSRF Token 校验必须使用常量时间比较（`crypto/subtle`）；错误响应返回稳定错误码，不直接透出内部 `err.Error()`；租户隔离（`tenant_id` / `allowed_scopes`）与乐观锁 CAS（`revision`）不得被绕过。
- **并发与隔离**：独立业务域的并发信号量（search / ingest / audit）不得混用；后台 goroutine 统一使用 `sync.WaitGroup.Go` 并在优雅停机时正确收敛。

## 前端（`services/web-console/web`）
- 保持 TypeScript 严格类型与 `zh-CN` / `en-US` 双语 i18n 一致性；不把密钥或内部实现细节暴露在前端状态或用户报错文案中。

## 测试要求
- 涉及 Bug 修复、安全加固或状态机变更的 PR，需包含针对异常输入、边界条件、并发或部分失败路径的负向测试。
