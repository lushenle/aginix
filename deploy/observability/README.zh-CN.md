# Aginix 可观测栈与可分发 Grafana 模板

[English](README.md) | **简体中文**

本目录提供本地可观测栈（OpenTelemetry Collector、Grafana Tempo、开启 Exemplars 与 SLO 告警规则的 Prometheus 及 Grafana）以及可分发的 Grafana 模板大盘。

## 本地全栈部署

1. 在本地服务配置文件（`deploy/docker/server.toml`、`deploy/docker/gateway.toml`、`deploy/docker/console.toml`）中开启 OTLP 链路导出：

   ```toml
   [observability]
   otlp_endpoint = "http://otel-collector:4318/v1/traces"
   ```

2. 启动包含 Web 控制台与可观测栈的全部服务：

   ```bash
   docker compose \
     -f docker-compose.yml \
     -f docker-compose.console.yml \
     -f docker-compose.observability.yml \
     --env-file deploy/docker/.env \
     --profile console \
     --profile observability \
     up -d
   ```

   > **可选 `ingest` profile 说明**：`docker-compose.observability.yml` 默认挂载空的 `ingest-agent` 抓取目标列表，避免未启用 `--profile ingest` 时触发 `IngestAgentDown` 误报。本地同时启用 `--profile ingest` 时，请在环境变量中设置 `PROMETHEUS_INGEST_TARGETS_FILE=./deploy/observability/targets/ingest-agent.enabled.yml`（生产 `docker-compose.prod.yml` 已默认挂载启用文件）。

3. 本地访问端点：
   - Grafana：`http://127.0.0.1:3000/d/aginix-overview`
   - Prometheus：`http://127.0.0.1:9090`
   - Tempo API：`http://127.0.0.1:3200`
   - OTel Collector OTLP HTTP / gRPC：`http://127.0.0.1:4318` / `http://127.0.0.1:4317`

## 分发与导入 Grafana 模板大盘

`grafana/dashboards/aginix-overview.json` 采用**无硬编码数据源 UID** 的可移植模板设计：

- **`Prometheus`（`$datasource`）**：`type: "datasource"`（`query: "prometheus"`），自动列出目标 Grafana 实例中的全部 Prometheus 数据源，跨环境切换无需修改 JSON。
- **`Tempo`（`$tempo_datasource`）**：`type: "datasource"`（`query: "tempo"`），驱动分布式链路检索面板，支持在不同 Tempo 实例间无缝切换。
- **筛选变量**：`Aginix Instance`（`$aginix_instance`）、`Stage`（`$stage`）、`LLM Model`（`$model`）与 `Rate Window`（`$rate_interval`）。

导入到其他 Grafana 环境的步骤：

1. 通过 **Dashboards -> New -> Import** 上传或粘贴 `deploy/observability/grafana/dashboards/aginix-overview.json`（或通过 Grafana 文件预置 / Kubernetes ConfigMap 挂载）。
2. 在顶部模板下拉框中选择目标 **Prometheus** 与 **Tempo** 数据源。
3. 如需从指标 Exemplar 一键跳转 Trace 详情，请在 Prometheus 数据源上配置 `exemplarTraceIdDestinations`（`name: trace_id`）指向对应的 Tempo 数据源。
