# Aginix Observability Stack & Distributable Grafana Template

**English** | [简体中文](README.zh-CN.md)

This directory contains the local observability stack (OpenTelemetry Collector, Grafana Tempo, Prometheus with Exemplars + SLO alert rules, and Grafana) and the distributable Grafana dashboard template.

## Local Full-Stack Deployment

1. Enable OTLP trace export in your local service configs (`deploy/docker/server.toml`, `deploy/docker/gateway.toml`, `deploy/docker/console.toml`):

   ```toml
   [observability]
   otlp_endpoint = "http://otel-collector:4318/v1/traces"
   ```

2. Start all services including Web Console and the Observability stack:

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

   > **Optional `ingest` profile**: `docker-compose.observability.yml` mounts an empty `ingest-agent` scrape target list by default so deployments without `--profile ingest` do not trigger false `IngestAgentDown` alerts. When starting locally with `--profile ingest`, also set `PROMETHEUS_INGEST_TARGETS_FILE=./deploy/observability/targets/ingest-agent.enabled.yml` (production `docker-compose.prod.yml` mounts the enabled file automatically).

3. Local endpoints:
   - Grafana: `http://127.0.0.1:3000/d/aginix-overview`
   - Prometheus: `http://127.0.0.1:9090`
   - Tempo API: `http://127.0.0.1:3200`
   - OTel Collector OTLP HTTP/gRPC: `http://127.0.0.1:4318` / `http://127.0.0.1:4317`

## Distributing & Importing the Grafana Dashboard Template

`grafana/dashboards/aginix-overview.json` is built as a portable template with **no hardcoded datasource UIDs**:

- **`Prometheus` (`$datasource`)**: `type: "datasource"` (`query: "prometheus"`) — automatically lists every Prometheus datasource in the target Grafana instance so operators can switch clusters/environments without editing JSON.
- **`Tempo` (`$tempo_datasource`)**: `type: "datasource"` (`query: "tempo"`) — powers the distributed trace search panel and switches seamlessly between Tempo instances.
- **Filter variables**: `Aginix Instance` (`$aginix_instance`), `Stage` (`$stage`), `LLM Model` (`$model`), and `Rate Window` (`$rate_interval`).

To distribute the dashboard to another Grafana environment:

1. Upload or paste `deploy/observability/grafana/dashboards/aginix-overview.json` via **Dashboards -> New -> Import** (or mount it via Grafana file provisioning / Kubernetes ConfigMap).
2. Select the target **Prometheus** and **Tempo** datasources from the top template dropdowns.
3. For Exemplar-to-Trace jump links, configure `exemplarTraceIdDestinations` (`name: trace_id`) on your Prometheus datasource pointing to your Tempo datasource.
