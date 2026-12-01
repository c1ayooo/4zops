# 4zops

4zrcin 的远程操作引擎：一个 Go module，提供拿到凭据之后对 SSH 主机与数据库的操作通道。
操作永远在承载运行的节点上执行，目标看到的是节点的出口地址；凭据只在封存台账与节点执行体的
内存里存在，控制台的接口面永远不回显。

第一版三类通道：SSH 终端、数据库操作、SFTP 文件上传下载。本仓现在有协议库（连接模型、
唯一一份校验、封存与拨号接口、SSH 与数据库半边含只读/写查询、目录级文件操作、分块传输帧）
和引擎适配 `extension/`（节点执行体装配，操作词表 `probe`/`catalog`/`browse`/`query`/`list`/
`mkdir`/`rename`/`delete`，以及 PTY 桥上的 `ssh` 终端源与 `file` 传输源）；前端在外壳仓。

## 在 4zrcin 里的位置

- 外壳 [4zrcin](https://github.com/c1ayooo/4zrcin) 只 import `ops/...`：连接台账、封存、范围
  检查、指令通道与页面都建立在它的连接模型、校验、SSH/数据库客户端和探测执行体上。
- 引擎 cyber-harness 经 `extension/` 装配节点执行体（`ops` 命令）。协议库源码不依赖
  harness；`extension/` 才依赖引擎 fork，并用 `replace` 指向同级检出的 `../cyber-harness`。
- 前端在 4zweb 的「远程操作」页签里，不进这个模块。

## 目录结构

```text
ops/                    协议库，只依赖标准库、golang.org/x/crypto/ssh、github.com/pkg/sftp
                        与必要的数据库驱动
  connection.go         连接模型（类型、主机、端口、用户名、认证、库名、指纹、来源、写开关、修订号）
  credential.go         凭据块与凭据校验
  errors.go             错误分类与字段错误
  sealer.go             Sealer 与 Dialer 接口（由使用方注入，本仓不带实现）
  ssh.go                探测主机指纹、口令与私钥拨号、指纹变化拒绝
  directory.go          带预算的 SFTP 目录读取
  fileops.go            路径校验、目录列表、建目录、重命名、删除与文件错误分类
  key.go                ed25519 密钥对生成
  revision.go           修订号冲突判定
  db.go / db_rows.go    数据库目录、浏览、只读查询与版本探测
  probe/                节点侧执行体核心：Task/Receipt、封闭操作词、错误码
  transfer/             分块上传下载的帧协议、任务校验、大小上限与失败码
  drivers/              五种数据库驱动（按类型注册）与一次性全量注册入口
  proxydial/            可选 HTTP CONNECT 拨号器
  internal/dbutil/      SQL 词法助手
  internal/sshtest/     测试用的本机回环 SSH/SFTP 假服务，不执行任何命令
extension/              引擎适配：ops 命令、节点 PTY 的 SSH 终端源与 file 传输源（依赖引擎 fork）
docs/                   能力范围、接口与已知限制
```

## 构建与测试

```sh
go build ./...          # extension/ 需要同级检出的 ../cyber-harness
go build ./ops/...      # 协议库单独构建，不需要引擎
go vet ./...
go test ./...
go test -race ./...     # 需要 C 工具链
```

测试用本机临时生成的密钥与回环假服务，不需要外部 SSH 服务，也不使用任何真实凭据或真实主机。
回环监听不可用时相关用例以 `SKIP` 说明跳过；`-short` 跳过需要假服务的用例。协议库跨平台
构建（含 Windows）。

## 文档

- [docs/ops.md](docs/ops.md) — 节点支持矩阵、连接模型、校验、接口、SSH 行为、数据库类型与已知限制
- [AGENTS.md](AGENTS.md) — 给编码 agent 的硬规则

## 许可

本仓不带 LICENSE 文件，随 4zrcin 以 AGPL-3.0 发布。SSH 客户端、目录读取、密钥对生成与测试
假服务搬自旧项目 4zreco（2026-09-15 快照，Apache-2.0），同一作者；这些代码随本仓以 4zrcin 的
AGPL-3.0 发布。包注释与 [docs/ops.md](docs/ops.md) 注明。
