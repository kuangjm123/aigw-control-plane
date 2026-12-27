<p align="center">
  <img src="./assets/readme/hero.svg" width="100%" alt="aigw-control-plane 多租户 AI 网关控制面与 Web 控制台">
</p>

<p align="center">
  <strong>AIGW 的多租户管理中心、纯 Delta ADS 配置引擎与用量/账本服务。</strong><br>
  开箱即用的 Web 控制台 + REST API + K8s CRD，统一管理团队、厂商凭证、智能路由、逐条 User Prompt 用量审计与复式计费账本。
</p>

---

<p align="center">
  <img src="./assets/readme/control-loop.svg" width="100%" alt="aigw-control-plane 配置下行 Delta ADS 推送与上行 Kafka 用量/账本双闭环">
</p>

## 快速开始

### 1. 本地开发启动（内置内存存储，零外部依赖）

```bash
go run ./cmd/aigw-control-plane -c configs/control-plane.yaml
```

启动后访问内置 Web 控制台：`http://127.0.0.1:18080`

### 2. Docker Compose 启动（含 PostgreSQL）

```bash
docker compose -f deploy/docker-compose.yml up -d --build
```

### 3. Kubernetes Helm 部署

```bash
helm upgrade --install aigw ./deploy/helm \
  --namespace aigw-system --create-namespace
```

> **依赖说明**：本仓库的 `go.mod` 通过 `replace go-voy => ../go-voy` 引用数据面共享 Proto 与账本包，建议从父仓库 [`aigw`](https://github.com/kuangjm123/aigw) 一并克隆使用。

## 核心能力

- **一站式内置 Web 控制台**：单二进制内嵌零构建前端，涵盖概览、团队与 VirtualKey 管理、模型提供方自动探测、RouteGroup 智能路由编排、在线 Playground / WebChat、用量明细与定价管理。
- **纯 Delta ADS 增量推送引擎**：基于单聚合 `govoy.aigw.v1.Resource` TypeURL、`xxHash64` 无状态版本、Debounce + `PushQueue` 连接级脏键合并去重与并发限流；支持断线 `initial_resource_versions` 零增量恢复、`MaxConnectionAge` 优雅重平衡，以及结构化 JSON NACK/Warning 逐条状态回写。
- **企业级安全与多租户隔离**：支持 OIDC SSO + JWT Refresh Token + 细粒度 API Token 权限、AES-256-GCM KMS 信封加密与在线密钥轮换、内置 SPIFFE CA 自动签发证书，以及 `mTLS + NodeGrant` 按节点最小权限裁剪配置与 Secret。
- **用量、用户 Prompt 审计与复式计费**：支持 Kafka 与 gRPC 双通道消费数据面上报，提供模型定价目录与实时费用重算、整数 micros 双分录账本（预扣/结算/释放/过期巡检），并在控制台支持按关键词检索与弹窗查看每条 AI 调用的用户 Prompt。
- **云原生 GitOps 与 K8s CRD**：内置 8 套 Kubernetes CRD + Gateway API Controller，同时支持声明式 GitOps 同步与配置版本回滚。

## 默认服务端口

| 端口 | 服务 | 用途 |
| :--- | :--- | :--- |
| `18080` | Web 控制台 & Admin REST API | 管理界面、`/api/v1/*`、`/healthz`、`/readyz`、`/metrics` |
| `18010` | Delta ADS (gRPC) | 向 `go-voy` 集群推送单 TypeURL 增量配置 |
| `18011` | Usage Ingest (gRPC) | 接收数据面异步用量与 User Prompt 明细（可切换 Kafka） |
| `18012` | Billing Ingest (gRPC) | 接收数据面复式账务事件（可切换 Kafka） |
| `18013` | Internal SPIFFE CA (gRPC) | 为 `govoy-agent` 签发与轮换短期 mTLS 证书 |

## 环境要求

- **Go 1.26+**（纯 Go 实现，零 CGO 依赖）
- PostgreSQL 15+ / Kafka 仅在生产持久化与消息队列部署时需要
