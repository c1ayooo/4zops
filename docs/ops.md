# 远程操作协议库

本仓是 4zrcin 的远程操作引擎。`ops/` 是协议库：连接模型、唯一一份校验、封存与拨号接口、
SSH 客户端、目录级文件操作，以及数据库半边（五种类型的校验、库表目录、分页浏览、只读/写
查询与按类型注册的驱动）。台账、范围检查、记账、节点指令通道与页面属于外壳；SSH 终端交互
流与文件分块传输由本仓的引擎适配提供，前端在外壳仓。核心约束：**操作在节点上执行**，目标
看到的出口是承载运行的节点的地址；凭据只在封存台账与执行体内存里短暂存在。

## 第一版的三类通道

| 通道 | 本仓现在有什么 |
| --- | --- |
| SSH 终端 | 探测主机指纹、口令/私钥拨号、节点 PTY `ssh` 会话源 |
| 数据库 | 五种类型的默认端口与校验、库表目录、分页浏览、只读查询、Redis/MongoDB 专门处理、按类型注册的驱动 |
| 文件 | 目录读取、建目录、重命名、删除；分块上传下载协议与节点 PTY `file` 会话源 |

## 节点支持矩阵

连接本身不记节点：每条操作在承载运行的节点上执行，同一个连接可以在不同节点上使用。

| 通道 | Linux 节点 | Windows 节点 | 隧道节点 |
| --- | --- | --- | --- |
| 探测、数据库目录/浏览/查询、文件目录 list/mkdir/rename/delete | 支持 | 理论可用；真实 Windows 运行时未验收 | 支持：启动器的指令循环直接调用 `ops/probe`，不依赖 AOP 终端端点 |
| SSH 终端（`kind=ssh` PTY 源） | 支持 | 理论可用（`ShapeExtern`，不依赖本地伪终端）；真实 Windows 运行时未验收 | 没有 AOP 终端端点，控制面回 400，不假装建立会话 |
| 文件上传下载（`kind=file` PTY 源） | 支持 | 理论可用；真实 Windows 运行时未验收 | 没有 AOP 终端端点，控制面回 400 |

ops 执行体从承载节点的网络直连目标：代理是执行体的显式输入（`extension.Config.Proxy`），默认空即直连。它不借用引擎面向模型工具的 egress endpoint——那个代理要求每次调用携带 lease，ops 任务没有；操作员配置的节点出网代理对 ops 也不生效（已知边界）。只有嵌入式使用方显式设置 `Proxy` 时才经 `ops/proxydial` 走 HTTP CONNECT。隧道节点没有自己的代理配置，请求同样从节点主机网络出网。Windows 跳过票据的 POSIX 权限位，依赖 case 目录 ACL。

## 连接模型

一条连接由 `ops.Connection` 表示，字段是封闭集合或经校验的文本：

| 字段 | 规则 |
| --- | --- |
| `kind` | `ssh`、`mysql`、`postgres`、`mssql`、`redis`、`mongodb` 之一 |
| `host` | IP 或 DNS 主机名；拒绝未指定/组播/链路本地地址、控制字符、`host:port`、方括号 IPv6 |
| `port` | `1..65535`；数据库类型可填 `0` 表示用 `DefaultPort(kind)`（3306/5432/1433/6379/27017），拨号时 `DialPort`/`Address` 取默认；SSH 必须显式端口 |
| `username` | `ssh`/`mysql`/`postgres`/`mssql` 必填；`redis`/`mongodb` 可空；≤128，无控制字符 |
| `auth` | `password` 或 `key`；`key` 只用于 `ssh` |
| `database` | `ssh` 必须为空；各数据库类型见下节；空表示未指定（服务端级；Redis 空即 0 号库） |
| `fingerprint` | `ssh` 可选，`SHA256:` 加 43 位 base64；数据库类必须为空 |
| `source` | `fact`（带事实编号）或 `manual`（带操作员），两者互斥 |
| `allow_write` | 只用于数据库类，默认 `false`；`ssh` 必须为 `false` |
| `tls` | 只用于 `mongodb`：`off`（默认，直连）、`verify`（校验证书）、`skip-verify`（不校验证书，自签靶场）；其它类型必须为空或 `off`，见下文 |
| `revision` | ≥0，乐观并发 |

一条连接只有一个类型和一台主机，不存在「既是 SSH 又是数据库」的记录。`Connection` 的字段
不导出，只能经 `NewConnection(ConnectionSpec)` 构造；JSON 解码也走同一个校验，所以台账文件
里不合法的组合载入时直接报错，而不是变成一条活连接。

长度上限：主机 253（单个标签 63）、用户名 128、来源文本 200；库名上限按类型（MySQL 64、
PostgreSQL 63、SQL Server 128、MongoDB 64、Redis 是 0..255 的数字库号）；所有文本字段拒绝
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
- `DBRequest.Validate()` 与 `BrowseTarget.Validate(kind)`：数据库操作前的连接/凭据与
  库/模式/表标识符；`ValidateDatabaseName(kind, name)` 单独校验库名。

失败返回 `*FieldError`（`Field` + `Reason`），消息点名是哪个字段、为什么，并 unwrap 到
`ErrInvalid`，调用方用 `errors.Is(err, ErrInvalid)` 判定即可。文本字段只去掉首尾空白，其余
不静默改写：端口越界、认证方式与类型不配、SSH 连接带库名或写开关这类组合都会报错。

## 接口

两个接缝都由使用方注入，本仓不带实现：

- `Sealer`：`Seal(connectionID, credential)` / `Open(connectionID, sealed)`。连接编号作为
  关联数据，封存块不能挪到另一条连接。外壳用实例签名密钥派生的密钥实现；实例密钥轮换后
  旧块解封失败，如实回「请重新登记」，不做兜底。
- `Dialer`：`DialContext(ctx, network, address)`，签名与 `net.Dialer` 一致。使用方决定出网
  方式（直连、代理、隧道），协议库不参与选路。`ops/proxydial` 是可选的 HTTP CONNECT 实现，
  不含全局配置，也不被 `ops` 核心 import。
- `DBDriver`：数据库半边按类型注册的驱动接口（见下节）；`ops` 不 import 任何实现。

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

## 文件操作（请求类）

只做目录级请求，大文件读写留给交互流；所有函数先过 `ValidatePath`：

- `ListDirectory(ctx, client, path)`：一层目录，名称/大小/权限字符串/修改时间/是否目录；
  点目录项省略；超过 `MaxDirectoryEntries=1000` 置 `truncated` 并写 note。
- `MakeDirectory(ctx, client, path)`：只建一层，目标已存在时 `exists`，不覆盖、不 `-p`。
- `RenamePath(ctx, client, from, to)`：目标已存在时 `exists`，错误说明「重命名会覆盖目标，未执行」；
  源不存在 `not_found`。
- `RemovePath(ctx, client, path)`：文件直接删；目录先看是否为空，非空返回 `not_empty` 并说明
  「不做递归删除」；读取被预算截断且无法确认空时返回 `failed`，不删。
- 路径必须绝对且已是 clean 形式：拒绝 `.`/`..`、重复或末尾斜杠、控制字符、超过 4096 字节；
  错误是 `*FieldError`（字段 path/target）并 unwrap 到 `ErrInvalid`。
- 失败是 `*FileError`，`Failure` 为 not_found/permission/not_empty/exists/unsupported/timeout/
  network/failed；SFTP 状态码 2/3/8 分别映射不存在/权限/不支持，其他未知归 failed。

## 数据库半边

数据库操作走 `DBRequest{Connection, Credential, Dialer}`：`Dialer` 为 nil 时驱动用直连，
非 nil 时所有原始 TCP 都经它出站（`ops/proxydial` 提供 HTTP CONNECT 实现）。

### 驱动按类型注册

`ops` 核心不 import 任何数据库驱动。使用方显式注册需要的那几种：

```go
ops.RegisterDBDriver(mysql.Driver())
ops.RegisterDBDriver(postgres.Driver())
```

驱动包在 `ops/drivers/{mysql,postgres,mssql,redis,mongodb}`。没注册的类型在调用时返回
`ErrDriverMissing`（如实说不支持），不会静默回退；没 import 的驱动不进入最终二进制。
同一类型重复注册或注册非数据库类型会 panic，这是装配期的编程错误。

### 目录、浏览与只读查询

- `Databases(ctx, req)` 返回可连接的数据库（Redis 是 `INFO keyspace` 里的非空逻辑库；
  MongoDB 是 `ListDatabaseNames`）。
- `Tables(ctx, req, database, schema)` 返回表（SQL）或集合（MongoDB）。MySQL 没有独立的
  schema 层级，传非空 schema 会被点名拒绝；PostgreSQL/SQL Server 按 schema 过滤；行数是
  服务端估算。Redis 没有表层级，返回 `ErrUnsupported`。
- `Columns(ctx, req, database, schema, table)` 返回列名、类型与可空性；MongoDB 没有固定列，
  从最多 50 条文档采样顶层字段并注明“采样字段”，集合为空时不编造字段；Redis 没有列层级，
  返回 `ErrUnsupported`。
- `Browse(ctx, req, BrowseTarget{Database, Schema, Name}, limit, offset)` 读一页：默认 50 行，
  上限 `BrowseRowCap=200`；单元格保留 `BrowseCellCap=512` 字节，超出追加 `…` 并置
  `CellsTruncated`；行数超出置 `RowsTruncated`，两种情况都写进 note。Redis 的 `Name` 是键
  模式（空为 `*`），按 `SCAN` 采样，`offset` 用跳过前 N 个键实现（SCAN 顺序不保证稳定），
  TTL 与值按类型取前 10 项；MongoDB 的 `Name` 是集合，按文档字段并集展示。
- 标识符只接受简单 ASCII：SQL 是字母/数字/下划线/`$`、以字母或下划线开头；MongoDB 集合还
  允许点和连字符。带路径、引号、反引号、方括号、分号、空白的名字在进入驱动前就被拒。
- `ReadOnlyQuery(ctx, req, text)` 只跑单条只读 SQL：
  - MySQL/PostgreSQL 接受 SELECT/SHOW/DESCRIBE/EXPLAIN/WITH，拒绝多语句、INTO、加锁子句与
    写关键字；语句在**只读事务**里执行（MySQL `START TRANSACTION READ ONLY`、PostgreSQL
    `BEGIN READ ONLY`），所以即使 CTE 里夹带写操作也不会落地。
  - SQL Server 没有只读事务，只接受 SELECT/WITH，并对写关键字、SELECT INTO 与
    UPDLOCK/HOLDLOCK/XLOCK/TABLOCKX 等锁提示逐词拒绝；数据库登录本身的只读权限仍是最后一道
    边界。
  - Redis/MongoDB 没有 SQL，返回 `ErrUnsupported`。
  - 写语句在这个接口的任何路径都不会被执行；拒绝文案会说明写操作需要连接打开写开关并走
    `ExecuteQuery`。
- `ExecuteQuery(ctx, req, text)` 执行一条语句：只读语句走上面的只读路径；写语句只有连接
  的 `allow_write` 为真时才执行，否则返回 `ErrReadOnly`。判定在驱动里，接口层没有另一个
  开关可以绕过。写路径返回 `QueryResult{Affected}`（零也是真实结果），读路径返回
  `QueryResult{ReadOnly:true, Rows}`；`*QueryError` 的 `Failure` 为
  database_missing/permission/syntax/timeout/network/failed，供执行体点名。空语句与多语句
  在进入数据库前被拒（`ErrInvalid`）。Redis/MongoDB 没有 SQL 查询。

### 错误

`ErrDriverMissing`（驱动未注册）、`ErrReadOnly`（写语句但连接没有打开写开关）、
`ErrUnsupported`（该类型没有这个层级/操作）；`*QueryError` 分类数据库执行失败；字段错误
仍是 `*FieldError`，unwrap 到 `ErrInvalid`。

## 探测与节点执行体

- `ProbeDatabase(ctx, DBRequest)` 取数据库版本（MySQL `SELECT VERSION()`、PostgreSQL
  `SHOW server_version`、SQL Server `SELECT @@VERSION` 首行、Redis `INFO server`、MongoDB
  `buildInfo`）。失败是 `*ProbeError`，`Failure` 为 auth/network/timeout/unsupported/failed，
  节点执行体据此点名原因。
- `ops/probe` 是节点侧执行体核心：`Task`（request_id、op、not_after、connection、
  credential + 按操作的 catalog/browse/limit/offset/statement/path/target）与 `Receipt`（ok、
  fingerprint、trust、version、catalog、rows、query{read_only,affected,rows}、
  listing{path,entries,truncated,note}、error{code,message}）。操作词表是封闭集合：
  `probe`、`catalog`、`browse`、`query`、`list`、`mkdir`、`rename`、`delete`；每种操作有
  自己的字段校验。SSH 探测先取指纹：无记录时 `trust=first_trust` 且不发凭据；已有记录且匹配
  时再拨号验证认证，`trust=trusted`；指纹变化返回 `trust_changed`。文件操作要求已信任的
  指纹（`ops.Dial` 的既有语义），没有指纹时回 `trust_changed`。
- `extension/` 是引擎适配：贡献一个不在模型发现里的 `ops` 命令
  （`ops <op> --task <file>`）。执行体只接受引擎结构性标记的操作员直连命令通道（模型 bash
  会话没有这个标记，不靠会话标题）；任务票据在运行前删除。隧道节点由启动器的指令循环直接
  调用 `ops/probe`。
- `ops/drivers` 注册五种数据库驱动；协议库本身仍不 import 驱动。
- 凭据交接：本地/直连节点由控制面在 case 目录写一次性任务票据（0600，执行体读后即删）；
  隧道节点把同一个 `Task` 放在认证的指令体里（`/node/next` → `/node/ops-result`）。
- 节点出网：ops 执行体从节点自己的网络直连，默认不使用任何代理。引擎的 egress endpoint
  是模型工具的 lease 代理，ops 不借用；操作员配置的节点出网代理对 ops 不生效（已知边界）。
  只有嵌入式使用方显式设置 `extension.Config.Proxy` 时才经 `proxydial` 走 HTTP CONNECT。
  隧道启动器没有自己的代理配置，探测同样从节点主机网络直连。

## SSH 终端交互流

- 控制面把连接与解封后的凭据写成 case 目录的一次性任务票据（0600），然后经引擎的 PTY 桥以
  `kind=ssh`、`Name=ops-terminal-<连接id>`、`Singleton=true` 打开；票据路径是唯一的 Open 参数。
  节点执行体（`extension/term.go`）读后即删，用 `ops.Dial` 完成主机指纹核对、认证和 PTY 请求，
  把 SSH 通道包装成引擎的 `extern` 会话源：输入写 stdin，stdout/stderr 合并为输出，resize 映射
  `WindowChange`，Wait 返回远端退出。口令/私钥只在这张票据与执行体内存里出现，绝不经过终端
  字节流。
- 重附着由 `Singleton` + 同一个 name 完成：浏览器断开会话流时控制面保留 AOP 流，节点会话仍
  活着；再次打开同名会话直接 attach，输出从引擎的会话缓冲回放。会话在节点侧有上限
  （每目标 `MaxSSHTerminals=4`，每节点 `MaxSSHTerminalsPerNode=16`），超限回「SSH 终端忙」，不排队、不踢旧会话；空闲
  `SSHTerminalIdle=30m` 由 `Live` 关闭。
- 命令记账在控制面按回车切分：`ops_ssh_command` 写命令原文（截断）与自上次回车以来的输出
  字节数，不写输出正文。终端打开/附着/断开/关闭各有动作。
- 会话源不依赖本地伪终端（`ShapeExtern`），Windows 节点只需能编译并出站 SSH；ConPTY/WinPTY
  只与本地 shell 类会话有关。真实 Windows 节点运行时仍待验收。
- 终端需要节点的 AOP 终端端点；本地/直连 AOP 节点可用，隧道节点目前没有终端端点，接口会
  如实回答「节点没有 AOP 终端端点」，不假装建立会话。

## 文件传输流

- 协议在 `ops/transfer`：一张任务票据带方向（`upload`/`download`）、绝对路径、上传声明字节数、
  连接与执行体凭据。帧头是 1 字节类型加 big-endian uint32 长度；单帧上限 `MaxFramePayload=256 KiB`，
  单文件上限 `MaxFileBytes=64 MiB`。上传读 `Begin`/`Data`/`Finish`/`Abort`，两个方向都写
  `Meta`/`Progress`/`Done`/`Error`；`Abort` 可带一个 `Failure` JSON 说明取消原因，节点在清理
  成功时沿用它、清理失败时仍回 `residual`。Error 帧的错误码是封闭集合：`invalid`、`too_large`、
  `not_found`、`permission`、`auth_failed`、`network`、`timeout`、`aborted`、`residual`、
  `failed`。`residual` 表示临时文件未能删除，Error 正文里带它的路径。
- 节点执行体（`extension/file.go`）以 `kind=file`、非 singleton 打开，票据路径是唯一 Open 参数；
  票据 0600、读后即删（Windows 跳过 POSIX 权限位，依赖 case 目录 ACL）。每节点并发上限
  `MaxFileTransfers=4`，超限回「文件传输忙」，不排队。拨号与 SFTP 在会话启动后异步进行：
  引擎先收到 Opened，不会因为目标拨号慢而用已删除的票据重试；拨号/SFTP 失败以
  `auth_failed`/`network`/`timeout` 等 Error 帧回到控制面。
- 上传先在目标同目录创建 `.zrcin-<随机>.part`，逐帧写入并同时按声明大小与单文件上限校验；
  `Finish` 时才 `posix-rename@openssh.com` 改名（服务端不支持时退回标准 rename），目标已存在而
  标准 rename 拒绝时保持目标不变。`Abort`、输入 EOF 或会话断开都会删除临时文件；删除失败回
  `residual` 并在 `Error` 帧里点名残留临时路径，供操作员用 07 的删除接口清理。下载先 `Stat`
  并拒绝目录、非普通文件与超过上限的文件，再按 `Meta` + 数据帧流出；读完会核对总字节数与
  `Stat` 大小，不一致按失败收尾；目标文件不会被修改。两个方向都在每个数据帧后（最多
  `MaxFramePayload` 间隔）写 `Progress`，并在 `Done` 前写一次最终进度。
- 文件内容只走帧；`probe.Task`/`Receipt` 不携带内容或字节流。凭据只在这张票据和执行体内存里，
  不进入任何帧。

## 支持的数据库类型与认证方式

| 类型 | 默认端口 | 认证 | 用户名 | 数据库名 |
| --- | --- | --- | --- | --- |
| `mysql` | 3306 | 口令 | 必填 | 选填；简单标识符 ≤64 |
| `postgres` | 5432 | 口令 | 必填 | 选填；简单标识符 ≤63 |
| `mssql` | 1433 | 口令 | 必填 | 选填；简单标识符 ≤128 |
| `redis` | 6379 | 口令（可为空） | 选填 | 0..255 的数字库号（也可写 `db0`）；空即 0 |
| `mongodb` | 27017 | 口令（可为空） | 选填 | 选填；字母/数字/下划线/连字符 ≤64 |

数据库类型不接受私钥认证。默认端口只给前端预填；也可把端口留 0，拨号时取 `DefaultPort`。

### MongoDB 的 TLS

`tls` 是封闭三值，缺省与 `off` 等价；`NewConnection` 会把空值归一成 `off`，所以旧台账里
没有这个字段的行载入后就是直连：

| 值 | 行为 |
| --- | --- |
| `off`（默认） | 直连，不启用 TLS |
| `verify` | 启用 TLS，用系统根证书校验证书与主机名（驱动从拨号地址补 `ServerName`） |
| `skip-verify` | 启用 TLS，但不校验证书；只用于自签证书靶场，必须由操作员显式选中 |

其它数据库类型带非 `off` 的 `tls` 会被点名拒绝（`tls` 字段错误），因为它们驱动侧没有这个
开关，接受了也不会生效。非法取值同样点名拒绝。

真实库验证：`./scripts/verify-db.sh` 用 Docker 起临时 `zrcin-ops02-mysql` /
`zrcin-ops02-postgres`，跑 `TestRealMySQL` / `TestRealPostgres`，结束后删除容器并检查没有
残留。平时 `go test` 在 `OPS02_*` 环境变量未设置时跳过这两个用例并说明原因。

## 已知限制

- 数据库的目录、浏览、查询与写操作已实现；查询历史与接口落在外壳（case 目录的
  `.ops/query-history.jsonl`），写开关的每次切换记在连接台账行内。目录级文件操作（列目录、
  建目录、重命名、删除）、SSH 终端交互流与文件上传下载已实现；前端在外壳仓。
- 文件上传的改名优先用 OpenSSH 扩展；目标服务器只实现标准 SFTP rename 且目标已存在时，
  上传会如实失败并清理临时文件，不会先删除旧目标。
- 协议库不提供封存与直连代理实现；`Sealer` 与 `Dialer` 必须由使用方注入。`ops/proxydial`
  是可选包，支持明文 HTTP CONNECT，不支持 HTTPS 代理 TLS 与 SOCKS。
- 数据库驱动必须显式 import 并注册；没注册的类型返回 `ErrDriverMissing`。`ops` 核心本身
  不依赖任何驱动。
- MySQL 注入拨号器时，每次打开句柄都会在 go-sql-driver 的进程级网络表里注册一个名字（驱动
  没有注销 API）；句柄有界且长生命周期，直连句柄不注册。
- TLS 选项只覆盖 MongoDB；MySQL/PostgreSQL/SQL Server/Redis 仍沿用驱动的明文默认
  （PostgreSQL `sslmode=disable`、SQL Server `encrypt=disable`），这些类型需要 TLS 时暂不能
  通过连接字段配置。
- PostgreSQL 跨库列目录/浏览会为目标库另建连接；MongoDB 以连接里的库作为认证源，查询按参数
  里的库选择。
- SQL Server 没有只读事务：只读屏障是语句分类器，最终边界是数据库登录自身的只读权限。
- 标识符只支持简单 ASCII；带引号、Unicode 或路径的名字会被拒。目录不做条目上限；浏览行数
  上限 200，单元格保留 512 字节后追加省略号。
- Redis 的键浏览是 `SCAN` 采样（不是快照），`offset` 靠跳过前 N 个键实现，顺序不保证稳定；
  每个键的值最多取 10 项。MongoDB 的列是文档采样字段，不是固定 schema。
- 主机指纹只认 OpenSSH 的 `SHA256:` 格式，不保存 MD5。
- 目录读取的预算是 1000 条 / 1 MiB / 单包 256 KiB；超出部分不返回。
- 没有 SSH 跳板、端口转发、代理转发；并发会话上限与空闲超时属于节点执行体。
- SSH 终端与文件传输在 Windows 节点上的运行时仍待验收：协议库与执行体可跨平台构建，
  终端源与传输源都注册为 `ShapeExtern`、不依赖本地伪终端；Windows 跳过票据的 POSIX 权限位，
  依赖 case 目录 ACL。真实 Windows 节点上的 ConPTY/管道回退与长连接行为还没有实测。

## 来源与许可

SSH 探测与拨号、带预算的目录读取、密钥对生成、`ops/internal/sshtest` 假服务、数据库五类的
校验/目录/浏览/只读查询与 `ops/proxydial` 的 HTTP CONNECT 拨号搬自旧项目 4zreco
（2026-09-15 快照，Apache-2.0），同一作者；这些代码随本仓以 4zrcin 的 AGPL-3.0 发布。
没有搬运：自带的存储表与主密钥文件管理、系统代理选路、HTTP 处理器。本仓不带 LICENSE 文件，
随 4zrcin 以 AGPL-3.0 发布。
