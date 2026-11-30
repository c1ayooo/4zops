# 4zops

4zrcin 的远程操作引擎：一个 Go module，提供拿到凭据之后对 SSH 主机与数据库的操作通道。
操作永远在承载运行的节点上执行，目标看到的是节点的出口地址；凭据只在封存台账与节点执行体的
内存里存在，控制台的接口面永远不回显。

第一版三类通道：SSH 终端、数据库客户端、SFTP 文件上传下载。本仓当前是协议库这一层：连接
模型、唯一一份校验、封存与拨号接口、SSH 客户端；数据库客户端、文件传输、节点执行体与前端
在后续工单里加。

## 在 4zrcin 里的位置

- 外壳 [4zrcin](https://github.com/c1ayooo/4zrcin) 只 import `ops/`：连接台账、封存、范围检查、
  指令通道与页面都建立在它的连接模型、校验和 SSH 客户端上。
- 引擎 cyber-harness 经 `extension/` 装配节点侧执行体。协议库不依赖 harness；`extension/`
  才依赖引擎 fork，并用 `replace` 指向同级检出的 `../cyber-harness`。本仓还没有 `extension/`。
- 前端在 4zweb 的「远程操作」页签里，不进这个模块。

## 目录结构

```text
ops/                    协议库，只依赖标准库、golang.org/x/crypto/ssh 与 github.com/pkg/sftp
  connection.go         连接模型（类型、主机、端口、用户名、认证、库名、指纹、来源、写开关、修订号）
  credential.go         凭据块与凭据校验
  errors.go             错误分类与字段错误
  sealer.go             Sealer 与 Dialer 接口（由使用方注入，本仓不带实现）
  ssh.go                探测主机指纹、口令与私钥拨号、指纹变化拒绝
  directory.go          带预算的 SFTP 目录读取
  key.go                ed25519 密钥对生成
  revision.go           修订号冲突判定
  internal/sshtest/     测试用的本机回环 SSH/SFTP 假服务，不执行任何命令
docs/                   能力范围、接口与已知限制
```

## 构建与测试

```sh
go build ./...
go vet ./...
go test ./...
go test -race ./...   # 需要 C 工具链
```

测试用本机临时生成的密钥与回环假服务，不需要外部 SSH 服务，也不使用任何真实凭据或真实主机。
回环监听不可用时相关用例以 `SKIP` 说明跳过；`-short` 跳过需要假服务的用例。协议库跨平台
构建（含 Windows）。

## 文档

- [docs/ops.md](docs/ops.md) — 连接模型、校验、接口、SSH 行为、支持的数据库类型与已知限制
- [AGENTS.md](AGENTS.md) — 给编码 agent 的硬规则

## 许可

本仓不带 LICENSE 文件，随 4zrcin 以 AGPL-3.0 发布。SSH 客户端、目录读取、密钥对生成与测试
假服务搬自旧项目 4zreco（2026-09-15 快照，Apache-2.0），同一作者；这些代码随本仓以 4zrcin 的
AGPL-3.0 发布。包注释与 [docs/ops.md](docs/ops.md) 注明。
