# 远程操作协议库

本仓是 4zrcin 的远程操作引擎。`ops/` 是协议库：连接模型、唯一一份校验、封存与拨号接口、
SSH 客户端。台账、范围检查、记账、节点指令通道与页面属于外壳；节点侧执行体、数据库客户端与
文件传输在后续工单里加。核心约束：**操作在节点上执行**，目标看到的出口是承载运行的节点的
地址；凭据只在封存台账与执行体内存里短暂存在。

## 第一版的三类通道

| 通道 | 本仓现在有什么 | 后续工单 |
| --- | --- | --- |
| SSH 终端 | 探测主机指纹、口令/私钥拨号 | 交互流（08）、节点执行体（05） |
| 数据库 | 连接模型与校验覆盖 MySQL、PostgreSQL、SQL Server、Redis、MongoDB | 协议库（02）、执行体与操作（05、06） |
| 文件 | 带预算的 SFTP 目录读取 | 上传下载与执行体（07、09） |

## 连接模型

一条连接由 `ops.Connection` 表示，字段是封闭集合或经校验的文本：

| 字段 | 规则 |
| --- | --- |
| `kind` | `ssh`、`mysql`、`postgres`、`mssql`、`redis`、`mongodb` 之一 |
| `host` | IP 或 DNS 主机名；拒绝未指定/组播/链路本地地址、控制字符、`host:port`、方括号 IPv6 |
| `port` | 1..65535；当前必须显式填写，各类型的默认端口由数据库半边的工单实现 |
| `username` | `ssh`/`mysql`/`postgres`/`mssql` 必填；`redis`/`mongodb` 可空；≤128，无控制字符 |
| `auth` | `password` 或 `key`；`key` 只用于 `ssh` |
| `database` | `ssh` 必须为空；数据库类 ≤128，无控制字符 |
| `fingerprint` | `ssh` 可选，`SHA256:` 加 43 位 base64；数据库类必须为空 |
| `source` | `fact`（带事实编号）或 `manual`（带操作员），两者互斥 |
| `allow_write` | 只用于数据库类，默认 `false`；`ssh` 必须为 `false` |
| `revision` | ≥0，乐观并发 |

一条连接只有一个类型和一台主机，不存在「既是 SSH 又是数据库」的记录。`Connection` 的字段
不导出，只能经 `NewConnection(ConnectionSpec)` 构造；JSON 解码也走同一个校验，所以台账文件
里不合法的组合载入时直接报错，而不是变成一条活连接。

长度上限：主机 253（单个标签 63）、用户名 128、库名 128、来源文本 200；所有文本字段拒绝
控制字符（口令与私钥按秘密原样处理，只限长度，见下节）。

`ops.CheckRevision(stored, expected)` 是修订号乐观并发的判定：不一致返回 `ErrConflict`
（「连接已被别人改过，请重新读取后再保存」）。存储、递增与「谁改过」属于外壳的台账。

## 凭据块

凭据是单独的一块 `ops.Credential`：`password`、`private_key`、`passphrase`。它不随连接
序列化，整体封存后进台账。

- `password` 认证不接受私钥或私钥口令；`key` 认证不接受口令。
- `key` 认证的私钥必须能解析；有口令保护的私钥必须给 `passphrase`，没有保护的私钥必须留空。
- 长度上限：口令 16384 字节、私钥 65536 字节、私钥口令 16384 字节。
- `mysql`/`postgres`/`mssql` 的口令必填；`redis`/`mongodb` 允许空口令（匿名访问）。
- `Credential.String()` 只输出 `ops.Credential{redacted}`，避免 `%v` 把秘密带进日志；
  `json.Marshal` 直接拒绝序列化凭据，封存与传输实现必须显式编码三个字段。

## 校验

校验只有一份，在协议库：

- `NewConnection(spec)`：连接形状。
- `Credential.Validate(kind, auth)`：凭据与所选认证方式。
- `Validate(spec, credential)`：两半一起跑；模型的声明、操作员的手工填写、指令通道上的操作
  都调它。

失败返回 `*FieldError`（`Field` + `Reason`），消息点名是哪个字段、为什么，并 unwrap 到
`ErrInvalid`，调用方用 `errors.Is(err, ErrInvalid)` 判定即可。文本字段只去掉首尾空白，其余
不静默改写：端口越界、认证方式与类型不配、SSH 连接带库名或写开关这类组合都会报错。

## 接口

两个接缝都由使用方注入，本仓不带实现：

- `Sealer`：`Seal(connectionID, credential)` / `Open(connectionID, sealed)`。连接编号作为
  关联数据，封存块不能挪到另一条连接。外壳用实例签名密钥派生的密钥实现；实例密钥轮换后
  旧块解封失败，如实回「请重新登记」，不做兜底。
- `Dialer`：`DialContext(ctx, network, address)`，签名与 `net.Dialer` 一致。使用方决定出网
  方式（直连、代理、隧道），协议库不参与选路。

## SSH 客户端

- `Probe(ctx, dialer, conn)` 只完成握手，在给出口令或私钥之前从主机密钥算出 `SHA256:` 指纹，
  然后主动中止。台账没有指纹时是首次信任：操作员确认探测结果后写入台账。台账已有指纹且与
  主机密钥不符时返回 `ErrHostKeyChanged`（「主机指纹变了」）；要重新信任，必须先显式清掉
  记录再探测。
- `Dial(ctx, dialer, conn, credential)` 要求台账已有指纹：为空返回 `ErrTrust`（先探测）；
  与主机密钥不符返回 `ErrHostKeyChanged`，文案是「主机指纹变了」。主机密钥核对在认证之前
  完成，不符时不发任何凭据。
- 口令与私钥（含私钥口令）两种认证都支持。
- 握手上限 15 秒，调用方的 context 只能缩短不能延长；取消时关闭底层连接。
- 拨号失败是 `ErrDial`；握手或认证失败是 `ErrCredential`；非 SSH 连接交给 SSH 客户端会在
  `kind` 字段上报错。
- 客户端版本串固定为 `SSH-2.0-OpenSSH_9.6`，沿用旧项目的行为。
- `ReadDirBounded(ctx, client, path)` 用独立的 SFTP subsystem 读一层目录：最多 1000 条
  （`MaxDirectoryEntries`）、1 MiB 线缆数据、单包 256 KiB。超限返回已读条目并置
  `truncated=true`，不枚举剩余目录。
- `GenerateKeyPair()` 生成 ed25519 密钥对：返回 authorized_keys 形式的公钥与 PEM 私钥，
  私钥交给调用方封存。

## 支持的数据库类型与认证方式

| 类型 | 认证 | 用户名 | 数据库名 |
| --- | --- | --- | --- |
| `mysql` | 口令 | 必填 | 选填 |
| `postgres` | 口令 | 必填 | 选填 |
| `mssql` | 口令 | 必填 | 选填 |
| `redis` | 口令（可为空） | 选填 | 选填 |
| `mongodb` | 口令（可为空） | 选填 | 选填 |

数据库类型不接受私钥认证。默认端口的填充、库表目录、分页浏览与只读查询由数据库半边的
工单实现；本仓只保证这些连接能被合法地描述、校验、封存与落账。

## 已知限制

- 本仓目前只有协议库的 SSH 半边：数据库客户端、SFTP 上传下载、SSH 终端交互流与节点执行体
  尚未实现。
- 协议库不提供任何封存、代理或直连实现；`Sealer` 与 `Dialer` 必须由使用方注入。
- 主机指纹只认 OpenSSH 的 `SHA256:` 格式，不保存 MD5。
- 目录读取的预算是 1000 条 / 1 MiB / 单包 256 KiB；超出部分不返回。
- 没有 SSH 跳板、端口转发、代理转发；并发会话上限与空闲超时属于节点执行体。
- SSH 与文件通道在 Windows 节点上的落地待核实（V4）：协议库本身可跨平台构建；节点终端的
  伪终端由引擎的进程注册表提供（ConPTY、WinPTY 或管道回退），是否满足交互流的需求要在
  执行体与终端桥的工单里验证。

## 来源与许可

SSH 探测与拨号、带预算的目录读取、密钥对生成与 `ops/internal/sshtest` 假服务搬自旧项目
4zreco（2026-09-15 快照，Apache-2.0），同一作者；这些代码随本仓以 4zrcin 的 AGPL-3.0 发布。
没有搬运：自带的存储表与主密钥文件管理、系统代理拨号器、HTTP 处理器、数据库客户端。本仓
不带 LICENSE 文件，随 4zrcin 以 AGPL-3.0 发布。
