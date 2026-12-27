# 依赖协议与顺序回放

## 目标与边界

新增依赖协议时，实现协议识别、增量解码、请求响应关联、会话状态与编码。
连接管理、预读、缓冲上限、录制归属、编号、持久化、并发等待、交付回执和失败收敛由框架负责。
本轮依赖实现覆盖 HTTP、Redis、MySQL。HTTP 主入口沿用普通请求、SSE 与 Socket.IO 的真实传输驱动。

Memcached、Kafka、Motan 的内置录制与 Replay 驱动已移除，Motan 主入口 gateway、就绪探测及配置命令也已移除。
旧的 `motan_gateway` 配置会被拒绝。历史依赖记录在准备回放时必须找到实际安装的 Provider，否则返回缺少实现的错误。
恢复这些协议通过注册独立实现接入通用原生记录路径，证据事件名由实际 Provider 持有。
历史报告的格式解码仍用于读取既有审计结果，当前会话报告只创建已启用协议的执行状态。

抽象的必要性来自这些通用职责已经跨协议重复出现。仅包装一个识别函数无法建立完整边界。
协议库必须能独立解释字节和协议状态，框架才能在增加存储或调度能力时复用同一条执行路径。
HTTP 的增量解析采用 Hyper，Redis 与 MySQL 采用类型化帧解码器。应用组合层负责将原生事件交给统一录制与 Replay 生命周期。

### 生成值的请求引用

`DependencyProvider::generated_fields` 是可选能力。实现
`traffic_protocol::generated::RequestFields` 时，`register` 把协议自己的选择器解码为严格类型，返回字段编号。
同一字段上的多个摘要可以共用编号。`visit` 只接收已选中的请求，向回调提供编号和借用的候选字符串。
只从完整且语义明确的请求取值，错误和诊断中不得包含原文。协议无需读取录制目录、选择 Case 或管理消费次数。
独立实现见 [fixture-rpc](../protocol-fixture/src/generated.rs)。

录制器接收 `generated_value.reference` 时检查协议安装和选择器。
回放按录制时明确接纳请求的 Case 和协议分组，一次投影所有协议的请求与主响应。
已有纠正项通过冻结的 `evidence_seq` 指定证据，引擎批量解析这些事件的依赖编号。
同一条请求可供多个字段使用，响应载荷保持未加载。引擎核对摘要、完整格式、所属任务和消费次数。
[事件及纠正项示例](../plugins/ai-engine/skills/be-replay/references/generated-inputs.md#referencing-protected-inputs)

## 安装与录制路由

协议库实现 `traffic_protocol::DependencyProvider`，给出 `name`、可选的 `aliases`、
`tcp_detection`、`recognize`、`create_session`、`native_protocol` 和 `evidence`。
按需实现 `generated_fields` 和 `report_codec`。在 `traffic-protocol-catalog` 声明可选依赖、
feature 和一次安装即可。嵌入端可克隆 `default_providers()` 对应的实例，调用
`register(Arc::new(Provider))`，将同一实例交给 `AppConfig::from_yaml_with_providers`、
`AppState::new_with_providers` 与 `run_replay_with_providers`。用 `replace` 替换同名实现。
配置不会把外部字符串提升为静态标识。`auto` 和 `raw` 留给传输选择。

独立测试协议通过 `traffic-protocol-catalog/protocol-fixture` 安装。以下录制配置中的两个名称来自同一实现。

```yaml
capture:
  ingress: [http]
  dependencies: [fixture-rpc]
tcp_gateway:
  protocol_detection:
    port_hints:
      fixture-rpc: [7400]
    overrides:
      - host: fixture.test
        port: 7401
        protocol: fixture-wire
```

- `capture.dependencies` 接受已安装实现的主名和别名，同一实现只能声明一次。
  入口使用 HTTP 网关。`https` 是 HTTP 的 TLS 传输别名，依赖声明按 HTTP 归并。
- 主机名忽略 ASCII 大小写和末尾的点。精确覆盖优先于识别，即使关闭自动识别仍生效。
  `raw` 强制透传。端口提示只用于信息不足的前缀，明确不匹配的字节不会被强行解码。
- `port_hints` 按实现替换默认列表，`[]` 只关闭该实现的端口提示。
  旧的单协议 `*_port_hints` 键会被拒绝。默认 Redis 端口 6379 和初始 TLS 拒绝策略由 Redis 声明。
  MySQL 的握手后 TLS 升级仍由 MySQL 会话处理。
- 重复主机和端口、冲突的端口提示、未安装的协议须在创建录制目录和 CA 前失败。
  多个实现同时识别同一前缀时，错误包含方向和实现名，不带载荷。
- 历史报告解码器仅用于未安装的协议。注册、替换及别名变更在同一实例上原子生效，
  别名共享报告所有者，不能重复计入报告或承担第二份消费义务。

Case 依赖清单根据注册的事件类型读取 `EvidenceAdapter::case_target`。
默认实现使用 `interaction` 中的端点和操作名。需要展示握手等非业务事件或
支持按连接精确查询时，返回 `CaseTarget` 和可选的 `CasePosition`。
操作名应是无敏感值的命令类别，避免将请求参数拼入名称。协议名使用注册主名，
只提供别名或其他协议名会报错。查询只读，位置不授予匹配或消费权限。
`traffic_rewrite_evidence::case_dependencies::query_with_providers` 接受实例自己的
注册表。[测试实现](../rewrite-evidence/src/case_dependencies/tests/providers.rs) 展示了
与历史记录同名的协议如何使用另一种事件结构定位请求。

原生报告的 `dependency_protocols.<name>.unmatched` 自动参与归属排查。
若 provider 另有存储布局，使用 `ReportCodec::diagnostics` 声明 `section` 和
`fields`，用 `Field::unmatched("请求数组名")` 标明未匹配请求。归属查询只取指定
Case 的 `target_observation_id`。未支持、未消费和已配对的值差异不计入。
`traffic-e2e diagnose global-dependencies` 使用已完成报告的 `global_evidence`
键名，详细规则见 [Global 分页](global-dependencies.md)。

## 连接与执行流

录制时框架持有应用侧连接与真实依赖侧连接。Replay 时框架持有应用侧连接，协议编码器生成模拟依赖的响应。
依赖可以复用连接、使用流水线或由服务端主动发送消息，因此连接与依赖调用分别编号。

```mermaid
sequenceDiagram
    participant Caller as HTTP 调用方
    participant Target as 被录制应用
    participant Framework as 连接与事件框架
    participant Provider as HTTP Provider
    participant Server as 真实 HTTP 依赖
    participant Store as 录制存储
    Caller->>Target: HTTP 入口请求
    Target->>Framework: 建立依赖连接并发送请求
    Framework->>Provider: 同一份有界预读前缀
    Provider-->>Framework: Match / NeedMore / Reject
    Framework->>Provider: 增量解析请求
    Provider-->>Framework: 类型化请求及原生关联信息
    Framework->>Framework: 归属与统一依赖编号，记录 Started
    Framework->>Server: 转发请求
    Server-->>Framework: 响应头与响应内容
    Framework->>Provider: 解析协议边界
    Provider-->>Framework: Headers / Part / End 或终止
    Framework->>Framework: 执行已编译 response rewrite
    Framework-->>Target: 写入并 flush 实际响应
    Framework->>Store: 有序交付事件与 RecordedDependency
    Target-->>Caller: HTTP 响应或持续流
```

识别采用增量预读。Provider 返回 `NeedMore` 时，框架继续在字节上限和超时内读取。
读满固定长度会阻塞短请求与服务端先发协议。MySQL greeting 从服务端方向识别，TLS 升级边界保留原始字节。
多个 Provider 同时识别成功属于歧义，框架返回明确错误。

### Target SDK 的 Replay 连接模式

Redis 的普通命令可以在同一条物理连接上并发。提供 FIFO 回复的协议接入 Replay 时，驱动可以连续读取完整请求，按到达顺序提交，并通过同一个 writer 按序回包。认证、切库、事务及订阅等改变连接状态的操作必须等前面的回复写完，再按新状态解释后续命令。

如果多个独立调用共用一条 Target FIFO 连接，先发的调用可能还在等自己的 Source 队首，而已经匹配的后发调用又在等这条 Target 连接的队首回包。SDK 的 Replay 模式应让重叠的独立调用各自收到回复。对于 RESP，可以在原连接忙时按需借用另一条物理连接，完成后复用。显式 pipeline 整批留在同一连接上。使用 `brz-redis` 的 Target 在构建 Replay 镜像时启用 Cargo feature `brz-redis/replay`。接入 Memcached 等 FIFO 协议时也应验证首个调用仍在等待、第二个独立调用已能收到回复的场景。

Source 当前期望 A，某条 Target 连接已经送来 X、Y、A。确认 A 后，只有这条连接排在 A 前面的 X、Y 可以到有界的 Source 窗口中查找录制请求。每个请求通过常规值策略比较并独占一个 Source exchange 后，依次回 X、Y、A。引擎暂按并发处理这一段，其他连接的请求各自等待。录制进度在原事件位置核销实际写出的回执。同一录制没有可用匹配或真实写入失败时，回放不能通过。

## 核心 contract

### Policy、codec 与协议的依赖方向

Policy 的输入是标准 value、逻辑位置与独立观察到的上下文。适用性、比较、变换和证据分析由注册的 Policy 实现提供。
相同的实现通过位置绑定应用到 HTTP、Redis、MySQL，以及 JSON、Protobuf 等不同的值表示。
逻辑字段类型由 `traffic-value::schema` 定义，codec 提供这些类型信息，Policy 据此验证自身适用性。

协议拥有请求与响应的原生位置、录制负载、解码、会话约束和服务端 framing。
Codec 拥有字节识别、结构遍历、类型与 presence，以及保留原始数据的重编码。
绑定层组合协议位置、codec 声明、逻辑字段与 Policy 定义。共享执行层使用这些接口准备值、执行 Policy、收集结果并交付。
录制、Replay 和 API 状态机通过标准观察与能力接口驱动相同的实现，应用入口负责安装具体协议、codec 和 Policy。

### 安装值 codec

1. 在独立库实现 `traffic_value::codec::CodecProvider`。用稳定的名称和版本标识配置语义。
   `recognize` 只解释 Source 和元数据，`prepare` 校验选项并返回可复用的 `ValueCodec`。
   对同一位置可选中多个声明时，`merge` 接收整组去重后的配置。
2. `ValueCodec::bind_field` 返回逻辑字段类型和实际存储位置。两个逻辑名指向同一字段时，
   让 `fields_overlap` 在准备阶段拒绝多重归属。动态树可使用默认的 JSON Pointer 规则。
   `ValueDocument` 保留原始字节、逻辑视图和未选字段的比较证据。写回时限制到授权位置。
   只有明确支持 Simple `byte[]` 的格式才接受 `simple_byte_array`。新协议自己的帧头由协议处理。
3. 在 `traffic-extensions` 增加可选依赖、feature 和 `build_codecs` 中的注册。
   嵌入端可用自己的 `CodecRegistry` 构造 `BindingRegistry`。把位置、逻辑指针和契约
   组成 `RuleBinding`，按协议和消息方向注册。静态布局随该实例保存，签名包含 codec 版本。
   即时或延迟准备、请求比较、响应写回和跳过路径使用同一实例。
4. 主响应使用 [API 绑定](content-policy-layout.md#codec-bindings-and-generated-headers)。
   编译将实现与选择器放在同一份计划里。预检和运行期共用它。状态报告保留 codec 名，
   不复制选项或敏感值。`docx`、`hessian2`、`unknown`、`exact_bytes` 在此入口为保留名。

参考 [独立请求与响应 codec](../replay-runtime/src/adapters/native_protocol_tests/isolated_codec.rs)、
[字段归属](../policy-compiler/tests/field_ownership.rs) 和
[独立主响应 codec](../engine-verification/src/primary_protocol/assertion/native/tests/registered.rs)。
现有的 SQL 选择器、旧协议专用字段声明和响应改写的嵌套 JSON/YAML 路径仍有各自的入口。
通用注册只覆盖上述能力。新格式需要专用诊断或新的原生操作时，在对应实现中扩展能力。

### 接入验收

先单独安装候选 feature，避免其他默认实现意外补齐依赖。下面分别只安装
测试协议和 Protobuf codec。新增实现时将对应的 feature 换成自己的名称。

```bash
cargo test --locked -p traffic-protocol-catalog --no-default-features --features protocol-fixture --lib
cargo test --locked -p traffic-extensions --no-default-features --features codec-protobuf --lib
```

再按改动范围验证完整路径。下面三条依次覆盖真实 TCP 上的录制和两种加载方式、
主响应规则编译与比较、Case 诊断位置投影。

```bash
cargo test --locked -p traffic-replay-runtime --lib adapters::native_protocol_tests::
cargo test --locked -p traffic-engine-verification --lib private_response_codec
cargo test --locked -p traffic-rewrite-evidence --lib case_dependencies::tests::providers::
```

用[回环用例](../replay-runtime/src/adapters/native_protocol_tests.rs)接入新实现时，
在相同录制上核对即时和延迟加载的结果、实际写回字节与交付回执。再分别改变未授权
字段、漏发一次请求、换掉注册表，验证拒绝、未消费和旧索引失效。诊断用例中名为
`memcached` 的 provider 只验证同名历史格式的替换和精确查询，没有实现网络命令。

### 原生服务与录制数据

MySQL 的 `server` 模块拥有命令循环、原生 session、预处理语句标识与参数类型，以及文本和二进制结果的输出选择。
`ServerHost` 提供请求选择、交付、语句元数据与观察回调。应用绑定持有 Case、事务归属、证据和有限消费，实际输出使用共享交付流程。
HTTP 的 `recorded` 模块验证原生响应、完整流与取消前缀，并还原录制代理实际交付的失败响应。
应用提供认证过的清理许可和延迟负载状态。

已交付值的位置由协议生成不透明的 `ValueOrigin`。HTTP 交换、Redis 存储值和 MySQL 物理列的规范化与组成由各自协议库定义。
共享 provenance 存储使用位置指纹与逻辑字段验证因果关系。协议库保持既有位置指纹，保护历史录制数据的对应关系。

`traffic-protocol` 提供 `DependencyProvider`、`FrameDecoder`、`EventHandler<Message>` 和共享缓冲读取。
`recognize(Probe)` 接受方向及只读前缀。`decode` 消费框架提供的 `BytesMut`，`encode` 输出原生帧。
`parse` 把类型化消息交给 `EventHandler`。`read_size` 表达下一步帧读取需求，MySQL 使用该接口保护 SSLRequest 边界。

`DependencyProvider` 使用对象安全的 `name(&self)`、`recognize(&self, Probe)` 和 `create_session(&self)`。
`ProviderRegistry` 持有 `Arc<dyn DependencyProvider>`，启动组装时注册或替换实现，各个录制与回放实例持有自己的不可变注册表。
公共 `Session` 保存原生会话接口，协议适配器在连接建立时完成一次类型绑定。
MySQL 与 Redis 使用 `Box<dyn FrameDecoder<Frame = ...>>`，HTTP 使用 `Box<dyn HttpConnectionSession>` 配置 Hyper 原生连接驱动。
公共缓冲器支持 `dyn FrameDecoder` 和 `dyn EventHandler`，帧解析保留原生 Rust 类型及现有字节引用。
HTTP 的请求、body、upgrade 和流式状态由 Hyper 驱动，配置后的连接继续使用原有具体类型。

`traffic_e2e::protocols` 是应用组装入口。调用方可以克隆默认注册表并替换某个 Provider，随后通过
`AppState::new_with_providers` 或 `run_replay_with_providers` 注入实例。
默认入口使用同一套动态注册与会话创建流程。协议识别通过实例注册表执行，原生读取器按连接复用会话。

HTTP Provider 使用 Hyper 的原生 HTTP/1 connection driver，保留流式 body 与 upgrade。
MySQL Provider 还提供逻辑结果边界识别，列定义整体对应 Headers，每个逻辑行对应 Part。
物理 continuation packet 的数量由编码层处理。

Session Replay 对 MySQL 多行结果按连续行分批。进程内所有连接共享并发上限
`max(2, 可用逻辑 CPU 数 / 2)`，除法向下取整。每个结果集最多分成并发上限的 4 倍批次。
只有 1 个可用 CPU、结果不足两行或编解码器需要完整原生结构作为识别依据时，沿用串行路径。
写后回读先在完整结果集上判断键是否唯一。各批次共享同一组时钟、策略与 ID 映射，
使用录制中的绝对行列号处理字段。引擎按原行序合并各批的修改与校验证据，检查跨批 ID 一致性。
任何批次失败时都不发送部分结果。连接仍负责整个结果集的封包、顺序发送和交付回执。

协议负载使用具体 Rust 类型。框架持久化 `RecordedDependency<T>` 时只要求负载满足序列化规则。
请求方法、URL、SQL、Redis 参数、MySQL 列等信息保留在各自类型内。
框架自有的关联字段、归属、完整性、编号及 outcome 位于统一 envelope。

应用层的 `DependencyRequestAdapter` 接入共享 observe/select/wait/cancel 执行过程。
原生 adapter 提供本协议的请求投影、值规则匹配、会话约束和交付证据。
普通有限依赖通过共享 `Lifecycle` 和 `ClaimTicket` 完成 once-only 消费。
响应与真实终止均由实际 I/O 回执推进。

`ProtocolMessage` 投影原生结构和物理值，并通过 `locate` 解析协议自己的位置选择器。
`ValueRule` 只描述字段语义，`RuleBinding` 分别绑定原生位置、codec 与逻辑指针。
共享 `PreparedMessage` 执行规则、严格比较未选字段并生成身份对应提案，交付修改通过相同规则和 codec 校验后交回原生编码器。
`evidence` 由协议提供证据视图。HTTP 路径段与 body、Redis key/field/value、MySQL 参数与 SQL 字面量已覆盖同一身份规则的接口测试。
现有 HTTP、Redis、MySQL 的完整执行路径仍在接入这些能力，旧路径中的具体协议状态和分派还需要继续迁移。

注册标识 `ProtocolId` 接受协议库声明的名称。应用注册表同时保存原生能力和协议无关的值规则绑定。
`NativeProtocol` 提供录制会话、服务会话、Source 交换投影及原生 endpoint 提取。
延迟加载时，`EvidenceAdapter::startup_indexes` 声明建连或订阅状态需要预读的索引组，默认不预读。多个组指向同一行时只读取一次，位置冲突会中止加载。
只有协议能从 `proof_selector` 还原准确目标时才实现 `NativeProtocol::indexed_endpoint`。当主机、端口和协议均与已有索引一致时，监听器发现可跳过读取整行。缺失、冲突或未实现时仍由 `recorded_endpoint` 读取完整证据。这个捷径不用于认领或交付响应。
`CaptureSession` 通过 `CaptureHost` 申请录制许可，并在实际输出 flush 后提交输出回执。
`ServerSession` 持有传输，可处理握手、TLS 升级与原生会话控制。
它把业务请求交给 `RequestHost`，通过框架提供的 `ResponseDelivery` 执行实际响应交付。
框架执行 Source 候选选择、规则校验、有界等待和有限消费，协议会话提供原生 framing。

共享 `ExchangeInventory` 按协议标识、endpoint、归属和原生结构建立 postings。
录制原生字段由协议解释，框架使用 capture UUID 解析有限尾部义务。
Case 流水线采用独立的请求接纳与交付屏障，会话级 lane 继续要求前置真实交付。
派生响应在实际交付前读取已接纳的共享身份，按当时的独立观察时钟生成并校验。
绑定签名包含原生位置、codec、字段语义、运行期时间锚点和显式重编码许可，并参与保护证据的策略身份。

开发用 `traffic-protocol-fixture` 通过正常 TCP 入口录制真实请求和响应，随后封存并进入正常 Replay 入口。
测试覆盖即时和延迟加载、共享身份规则、原生响应编码、真实交付、未选字段拒绝及未消费核算。
该协议使用自己的证据负载和 endpoint 格式，扩展实现集中在独立协议库与应用注册处。

`EvidenceRegistry` 由 Provider 安装原生证据能力，同一事件类型具有唯一注册者。
录制清单与 Replay 准备使用同一份能力注册表。每次改变 lookup、proof selector、启动索引或原生证据解释时，要同步更新 `EvidenceAdapter::schema`。
Case 片段、整次录制的汇总索引、proof、Global 和语义清单缓存都区分 provider 名称、schema 和角色。只读历史适配器与可执行 provider 即使同名同版本也不能共用缓存。
若已封存的 Case 片段与运行时注册表不符，Replay 直接读取该 Case 的原始记录。需索引的查询在本机私有目录重建，不修改录制。
`ProtocolRef` 保存协议名和原生身份字段，既有 HTTP/MySQL/Redis 引用保持原来的序列化结构。

`CaptureEvidence` 提供原生引用、完整性、控制观察与语义义务。
ledger 使用这些事实执行统一的生命周期、归属与封存，HTTP/MySQL/Redis 的原生完整性和控制判断由协议库实现。
序列化检查在分配兜底依赖编号之前完成，原生负载保留自己的字段，框架写入统一录制 envelope。
自定义事件测试覆盖共享 ledger、封存清单与 scope 索引，并验证未注册的语义义务继续计入 unsupported inventory。

录制写入队列接收通用 `CapturedEvent`，原生事件在入队时完成负载和 capture facts 的快照。
`EvidenceAdapter` 提供通用流量观察与原生摘要聚合器，进程流量汇总按注册能力调用。
Redis snapshot 计数器属于 Redis 协议库。框架通过开放的摘要字段保存结果，既有摘要字段继续可读。
自定义事件通过正常写入队列生成原生摘要的测试也覆盖了这条接口。

MySQL 的录制 FIFO、continuation 组装、预处理语句状态、逻辑响应边界和终止前缀验证由协议库维护。
Redis 的录制会话控制、认证字段脱敏、已确认订阅及原始订阅锚点也由协议库维护。
HTTP 协议库提供有界 body capture、Content-Encoding 解码与 header 脱敏。
框架使用相同的操作分类事实执行录制访问策略，保存请求原来的归属，并在实际 I/O 后发布回执。

协议无关的 transport 接口提供 FIN/RST 观察、单调终止时钟与解析失败后的透明转发。
MySQL 的录制投影通过 `RecordSource` 读取自身原生结果格式，存储实现负责认证原来的文件位置与内容。
延迟加载继续保留列信息、行形状与会话事实，真实响应交付按需加载完整原生结果。

`CaptureFacts` 显式提供统一 outcome，协议实现把自己的原生状态转换为框架的结果事实。
Snapshot 校验共享传输约束及信封一致性，ledger 据此写入统一 envelope。
`EvidenceAdapter` 解释协议自己的安全字段，包括既有协议的 `replay_safe`。
共同的录制完整性仍由证据注册表检查。

MySQL 协议库根据原来的有序录制位置分析 session control、只读前缀、完整事务及有界失败原因。
调用方提供已经解析的原生交换迭代器和共享归属范围，框架安装这些事实并执行实际 Target 接纳与交付覆盖。
协议分析复用同一套 endpoint、用户名、database 和原生状态转换事实。

原生事务与隔离级别约束通过只读 `SessionContext` 获取录制交换、接纳和真实交付事实。
MySQL 协议库维护同一连接的事务成员顺序、首读等价组、隔离级别基线与恢复约束。
Replay 提供输入时间窗口、共享规则的完整比较结果和实际发送回执，负责更新有限消费状态与报告。
`RecordSource::byte_len` 由存储实现提供认证长度，原生有界证据投影据此控制读取预算。

MySQL 录制的连接入口、TLS 协商、认证、FIFO、逐包 flush 和终止处理由协议库的完整连接驱动执行。
应用组装入口实现其宿主接口，提供访问策略、证书、归属、持久化和交付回执。
拒绝请求与无响应命令的完成凭据在实际 flush 后提交，写入失败时保留未完成录制义务。

`MessageEncoder::output` 提供原生输出流，协议声明有限的 Headers、Part、End 边界并编码分块。
共享 Replay 交付器执行实际 write/flush、序列屏障与连续 Part 回执，调用方提交最后的 wire 回执和语义消费。
MySQL 普通响应、结果集、PREPARE 元数据和 continuation 使用该接口，已注册的自定义协议使用同一执行路径。
协议可以把一个逻辑输出事件拆成多个字节块。框架在完整事件写入成功并达到所需的 flush 边界后推进序列。

## 录制结构

| 结构 | 单位 | 内容 |
| --- | --- | --- |
| Recording manifest | 一次录制 | schema、recording/run 身份、Source 与网络信息、Case 清单、完整性与索引 |
| `RecordedCase` | 一个入口 Case | Case ID、录制路径、完成状态，依赖归属由冻结索引解析 |
| `RecordedDependency<T>` | 一次依赖调用 | 统一 capture metadata、outcome、capture complete 和协议负载 |
| `RecordedEvent<E>` | 一个观察事件 | 全局事件 sequence、单调 offset 和类型化事件 |

同一次录制中的 Global、Case 和暂未归属依赖共用 `RecordingClock`。
`(recording_id, dependency_sequence)` 标识一次依赖调用，`exchange_id` 提供独立 UUID。
事件 sequence 使用另一套单调计数，表达不同依赖间的交错。
请求起始事件与依赖编号在同一临界区分配，分配发生在观察点并先于异步存储。

`dependencies.jsonl` 保存 Replay 所需的语义依赖。
`dependency-lifecycle.jsonl` 保存 Started、协议绑定、输出开始与交付完成、真实终止、入口输入与封存事件。
框架在字节可见前预留输出开始序号，实际 flush 后提交开始事实并分配交付完成序号。
Replay 在输出开始时允许 I/O，交付回执按录制顺序提交。前一次完成回调延迟时，后续请求仍可按真实交错接纳。
`dependencies-debug.jsonl` 承载可选协议调试信息。
HTTP rewrite 的规则身份、策略指纹、原始与交付 body digest、原始解码 body 随 capture metadata 保存。

## Replay 与 Fast

准备阶段认证 Source，建立一次共享 `SequenceCatalog`，并按冻结归属编译 `SequencePlan`。
Case 使用自己的有限依赖投影。会话级依赖按初始化单元与 Source task 保留 cursor，跨 Case 继续消费。
同一 Source task 的各次 invocation 继续遵守录制事件顺序。
两者使用同一份录制事件编号，并保持各自有效 Source 范围内的原始顺序。
显式 native repeat、state observation 与 coalescing 规则保留其 Source 证明、覆盖核算和真实交付 owner。

Fast 会话中，主 HTTP 请求到达 Source seq 且满足前置事件和 timer 约束后即可派发。

普通有限请求先与当前 Source 请求比较。提前到达的请求进入有界 pending，总上限为 256 个请求与 64 MiB。当前 Source 请求推进时重新检查等待者。支持并发读取的 FIFO 驱动使用上述同连接前序回包规则。
在托管会话中，当前请求需要新增 ID 映射时，引擎按协议、endpoint 和请求结构查找随后 100 ms 录制时间内的候选，包含边界上的请求，最多检查 32 个候选。每条有物理连接标识的 Source 连接只贡献第一条尚未匹配的请求。即使下一条的值更接近，只要这条连接还有更早的请求未匹配，它也不能让当前匹配等待。精确匹配和仅复用已有映射的请求可以立即认领当前 seq。
若后续候选通过值比较且无需新增 ID 映射，引擎为当前 seq 共享最多 100 ms 的实际等待时间。协议可识别并单独关联回调的 RPC 也允许等待所需新增映射更少的候选，例如两条调用都生成了新的请求 ID，但只有一条与录制的业务值匹配。更合适的 Target 请求到达即可推进。到期先检查已挂起的请求，再按当前合法匹配回退。实际认领、依赖读写、事务和回包遵循各自的顺序约束。
MySQL 请求需要新增 ID 映射时，即使录制后方没有候选，也会为当前 seq 留出同样的等待时间。
每次要建立新映射时，同一资源上已经到达且满足当前事务及连接约束的 Target 请求也参与比较，包括同一条 FIFO 连接上已经解码、等待认领的请求。其中能精确匹配当前 Source 请求的可以立即认领。候选取消时，引擎会唤醒等待者。

Fast 模式等待 Source 队首请求时，可以提前回复另一条独立 Source 连接上的读取。引擎检查已经精确匹配但尚未开始写回复的读取，也检查已到达并精确匹配另一条连接队首的请求。读取与当前请求必须在录制中重叠，且各自连接的前序请求须已收到交付回执。待匹配的请求按结构索引查找，最多检查 32 个候选。提前回复的范围最多为 4096 个录制事件和 1 秒 Source 时间。跨过的操作必须有独立读取的证明。若当前连接的上一次读取恰好与候选相同，两次完整回复及相关会话状态也必须等价。每个 Target 请求各自消耗一笔录制交换，回复按实际写出的列头、行和结束包分别核销。Target 使用 FIFO 时，提前回复还必须轮到这条 Target 连接的队首。

Fast 模式下，同一个 Source 请求等待满 3 ms 时，引擎会重新检查已到达且尚未回包或尚未回完的依赖请求。两笔录制请求完全相同即可触发提前回复，包括同一条 Source 连接上此前已回完的请求。引擎用匹配到的那一笔录制回包，不比较两次回包，也不按中间命令的类型判断。对尚未匹配的重复请求，引擎先尝试常规的提前回复路径。进入等待后的重复请求回包路径时，引擎按 Source seq 选择第一笔符合条件的交换。没有原生会话步骤的交换可以在同一 Source 连接的前序仍待交付时提前回包。提前回复继续遵守 Target 回包顺序和 Source 时钟计时器边界，允许跨过其他请求的 `before_request` 等待点。每条请求在自己的等待点放行后才能认领，提前回包按实际写入登记，Source 游标按录制顺序推进。

协议实现通过 `ProtocolMessage` 声明可并发的读取，通过 `MessageEncoder` 校验读取的完整结果。MySQL 支持可证明无副作用的普通表查询，Redis 支持已知 key 的读取。引擎统一检查连接顺序、实际重叠、事务、计时器和回执。接入其他协议时沿用同一接口，缺少证明的操作留在原 seq 匹配。

缺失前置请求等待 250 ms 后形成当前归属版本下的去重诊断。
输出屏障使用独立通知，HTTP 分片推进会唤醒正在等待输出的任务。
请求到达索引在首次观察时分配，重试复用同一次 Target 观察。

```text
Source  a.request, b.request, a.part, b.end, a.end
Target  b 提前到达 → pending
        a 到达并匹配 → a admitted
        b 重试并匹配 → b admitted
        a.part flush → 推进
        b.end flush → b consumed
        a.end flush → a consumed
```

`SequenceRuntime` 使用 dense slots、当前 cursor 和 generation-bound delivery ticket。
匹配与交付分离。输出先 reserve，成功 write/flush 或观察到指定终止后 publish，语义提交成功后完成消费。
已完成的 I/O 回执可以等待其事件位置，其他连接继续接纳请求，调度器在前置事件完成后自动提交已到达回执。
丢弃、取消或失败的交付会使 claim 失败并唤醒等待方。

Fast 跳过完整响应的录制耗时，并压缩允许跳过的流式间隔。
错误响应与服务端发起的 FIN/RST 同样压缩等待，响应前缀成功交付后才执行服务端终止。
客户端取消仍需由真实客户端发起，录制的 FIN/RST、关闭方向和作用域参与验证。
Socket.IO 原生输入、通知和 ACK 驱动保留实际输入与交付证据，HTTP close timeline 保留实际关闭屏障。

Redis 的连接 reader 可以在首个响应等待期间继续接纳同连接的后续请求，writer 保持 RESP 回复顺序。
MySQL 回放连接使用 16 KiB 的写缓冲。无间隔回放的 Fast Session 中，普通完整结果集的列头和行在写入缓冲成功后推进各自的录制事件，包括中间穿插其他连接事件的情况。结果集在 EOF 显式 flush，成功后才确认整条回包。若下一输出边界仍在等待满 3 ms，引擎先 flush 已写入的前缀，让依赖这些数据的客户端继续。按录制时序回放、游标结果和多结果集使用各自的交付边界。
批量发布只覆盖连续同依赖 Part，遇到其他请求、依赖或 terminal 时停止。
已发出列头的结果集满足 Fast 停滞回包条件时，引擎一次预留剩余行和结束包，连续写出并 flush 后登记回执。已发出的行继续在各自的 Source 位置核销。
Fast Session Replay 在完整结果集的所有行写出后，可立即向同一连接发送最终 EOF。
成功 flush 后，连接就能接收下一条请求。调度器在原录制位置核销这次 EOF 回执。
列定义结束、游标和后续结果集、SQL 成功或错误应答各自保留原有的交付顺序。

MySQL 的写后读按 endpoint、库、物理表、行键和列关联。单行 UPDATE 可从等值条件取得行定位。
表策略可用 `row_key` 声明唯一键或复合键，也可用来定位单行 INSERT 中显式提供的键值。
直接赋值通过请求匹配且收到成功写回执后，本事务可读回实际 Target 值，提交后其他连接可见，回滚丢弃未提交写入。
单表查询的结果必须包含行键，且录制单元格的值必须等于先前的 Source 写入。自连接、行键有歧义或缺少写入证据时使用普通结果交付。缓存容量有界。

## HTTP response rewrite 与规则

响应改写使用声明式文档规则。规则编译发生在启动与规则准入阶段。
框架负责 HTTP 选择、压缩解码、字节限制、DNS/路由注册、真实交付和 provenance。
纯内核负责文档解析、选择、地址发现、显式内容变换与 materialize。

规则支持 request query 和响应 JSON `when` 条件、嵌套 JSON/YAML、通配路径、递归地址字段。
地址格式包括 URL、`host:port`、IPv4 与其 sibling port field。
URL 改写保留原 authority 的端口语义以及 credentials、path、query、fragment 的原始文本。
`remove`、`set`、`take` 明确声明拓扑变换。
这些操作与普通地址替换分别记录在可审查的策略中。

```yaml
http:
  response_rewrite:
    - host: config.example.test
      method: GET
      path: /config/lookup
      documents:
        - query: {action: [lookup]}
          when: {/code: 200}
          decode: [{path: /body/nodes/*/value, codec: yaml}]
          fields:
            - {path: /*/master, format: host_port, protocol: redis, recursive: true}
            - {path: /*/slave, format: host_port, protocol: redis, recursive: true}
```

服务发现和地址改写只有在项目配置显式声明规则后才会启用。Kubeconfig 所需的进程、临时凭证文件与路由生命周期仍由框架现有 owner 负责。
规则变化通过现有 Source proof、plan/apply 和新录制义务进入验证。
Replay 的值规则复用现有类型化值 contract，并独立保留 native 会话与有限消费约束。

## Session 调度与连接初始化

录制时，协议通过 `EvidenceAdapter::session_scope_facts` 从同一执行范围的事实生成调度项。
Replay 读取封存的调度表，一次收集驱动初始化和事务复核所需的锚点。调度表在一个读取批次的字节预算内时，
Replay 直接复用解析结果。更大的表在推进时重新打开并顺序读取，避免保留整份调度项。

需要核对连接前缀的协议通过 `session_setup` 声明每条连接在两份记录中各自的读取上限、可证明的
`DriverPrelude` 和验证逻辑。MySQL 在这里声明 SQLAlchemy/PyMySQL 初始化命令与后续第一条操作。
驱动补充证明不得占用定时器保留的请求。事务复核结果优先，其次使用封存的调度项，最后使用补充证明。
缺少对应准入事件的调度项会使 Replay 失败。

## Workspace 与迭代拆分

| lib | 主要职责 |
| --- | --- |
| `traffic-model` | 录制身份、归属、完整性、outcome、事件 envelope |
| `traffic-protocol-catalog` | 按 feature 安装协议，配置与运行时共用 |
| `traffic-extensions` | 按 feature 安装 codec 和策略，供编译与执行共用 |
| `traffic-protocol` | Provider contract、识别注册与统一有界帧读取 |
| `traffic-protocol-http-rules` | HTTP 路径、请求和响应头声明、查询参数定位与静态校验 |
| `traffic-protocol-http` | Hyper connection driver、响应流模型和媒体类型识别、body capture 与 content coding |
| `traffic-protocol-http-client` | 按已录制输入驱动 Target HTTP 流、WebSocket 和 Socket.IO，会话调度只依赖共享时序与反馈接口 |
| `traffic-protocol-http-recording` | 录制上游代理、转发、连接终止观测、增量流捕获和实际写回执 |
| `traffic-protocol-mysql` | MySQL wire、continuation、SQL 解析、录制 FIFO、结果投影与原生响应边界 |
| `traffic-protocol-redis-rules` | 容器与键的静态选择、脚本声明、发布消息条件和校验 |
| `traffic-protocol-redis` | RESP framing、命令解释、录制会话及确认后的订阅状态 |
| `traffic-recorder` | 共用录制时钟、发号、捕获队列与持久化 |
| `traffic-recording-store` | 已封存 Source 的认证读取与派生索引 |
| `traffic-replay` | 编译事件计划、通用候选索引、有限 claim、请求等待执行、pending 与真实回执 |
| `traffic-value` | 逻辑值、字段类型、codec 注册和已准备的实现 |
| `traffic-codec-protobuf-schema` | Protobuf 字段声明、逻辑别名与物理位置校验、不可变字段布局 |
| `traffic-codec-*` | 各格式的识别、字段布局、解码、比较视图和重编码 |
| `traffic-contract` | codec 声明和计划、字段契约类型、时间运算与共享身份提案和状态 |
| `traffic-response-rewrite` | 纯声明式文档改写内核 |

根 crate 组合配置、存储、网络、规则准入、Recorder/Replay runtime 与 be-replay 工作流。
下层 lib 的依赖方向指向模型与协议 contract。
后续按已稳定的责任继续提取 semantic capture、存储索引与值规则执行，逐次迁移正常入口并运行 workspace 验证。

## 验收

运行 workspace fmt、test、Clippy 与代码组织检查。
重点验证提前请求、缺失前置、流水线、流式分片、真实 flush、取消、FIN/RST、MySQL TLS 和 rewrite 规则。
性能验证覆盖十万依赖调度以及大结果集分段交付。
发布引擎镜像后，在目标仓库更新 tag/digest，构建录制容器、真实录制、正常停止封存，再以新录制执行正式 API Fast 回归。
