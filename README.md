# 产销通知的 SMTP 传输保护与待投管理

邮件演练资料描述信封、已观察的 DNS、伙伴政策和合成 SMTP 连接响应，不含实际邮件文本。
本仓库在 Node.js 22 中提供一个可反复运行的本地投递服务：按“通知 × 收件人”独立调度，
用**当前域约定 + 实际 MX + 本次连接握手**决定线路，并把等待、待核实和人工处置都留在
原信封下可查。

使用 Node.js 22.23.4。无外部依赖。

```sh
npm test                                  # 资料、策略、传输与投递流程测试
npm run data                              # 查看数据源及记录数
npm run data -- mail                      # 只输出这个来源的记录

node src/cli.mjs simulate                 # 在本地收件端上跑一遍基线演练
node src/cli.mjs simulate --scenario reply-lost
node src/cli.mjs envelopes                # 逐封查看收件人状态
node src/cli.mjs audit dispatch           # 收件端逐人核对传输证据
```

## 输入资料

每个来源使用 UTF-8 NDJSON，每行一个对象。id 为源内的记录或业务标识，是否可重复由来源定义决定。
多来源记录按各自时间字段解释。

- `data/mail.ndjson`。可用字段为 `id class recipients`。recipients 格式为模拟邮箱，只用于演练信封。
- `data/rules.ndjson`。可用字段为 `id domain since protected allowed`。protected 为要求经验证 TLS 的类别，allowed 为策略准许的 MX 身份。
- `data/dns.ndjson`。可用字段为 `id at domain mx preference`。preference 越小越优先。同一 domain、at 下的记录组成同一次完整观测，下一次完整观测可移除先前的 MX。
- `data/transport.ndjson`。可用字段为 `id at mx tls peer certValid`。peer 是演练邮件端观察的证书身份。
- `data/attempts.ndjson`。可用字段为 `id at mail transport recipients`。transport 引用这次 SMTP 事务的连接观察，recipients 是这次提交的信封收件人。
- `data/responses.ndjson`。可用字段为 `id at mail recipient mx code attempt`。code 为 accepted、timeout、temporary 或 confirmed，confirmed 为收件方的事后回证。attempt 是回证声明对应的事务编号。观察含可解析但不一定匹配的声明。

`src/data.mjs` 按来源读取并交叉校验资料，`src/policy.mjs` 解释约定、DNS 与线路证据。
每一轮 `run` 前都会重新装载资料，因此队列等待期间更新的约定和 DNS 观测立即生效。

## 投递语义

每条决策只看本信封下的一个收件人，其他收件人的等待不阻塞他：

1. **当前约定**：取该域在逻辑时间 `at` 生效的 `rules` 版本。`protected` 里的类别必须走
   经验证 TLS 的线路；其他类别可以走伙伴准许的常规线路。
2. **当前 DNS**：取该域在 `at` 之前最近一次完整观测。新一轮观测里没有的 MX 视为撤下，
   不再作为候选。
3. **当前握手**：真正发送前，对候选 MX 逐台建立 SMTP 连接。受保护类别要求 STARTTLS
   成功、证书链有效，并且**证书身份就是本次连接的 MX**。只在一台 MX 上观察到的加密不会
   被拿来证明另一台，也不会因为 `transport.ndjson` 里有过旧观察就跳过握手。
4. **同信独立**：一封通知里有人等待（例如没有安全线路），不会拦住其他已有安全路径的
   收件人；已确认送达的收件人永远不会被重投。

### 应答与最终回证

- `accepted` 是这次连接上的最终接受。
- `temporary` 是收件端明确可再试的失败；`rejected`（运行时的 5xx）是明确拒收。
- `timeout` 只表示没拿到最终应答，收件方**可能已经接收**。服务因此把该事务留在
  `awaiting`（待核实），不会换一台 MX 自动重投，避免给同一个人送两次。
- `confirmed` 是事后回证。它只更新它声称的那一笔事务，并且必须同时对上：该事务存在、
  属于同一封通知、回证的 MX 等于该事务连接的 MX、收件人在该事务的信封收件人里、
  回证时间不早于事务。同一收件人在同一 MX 上可能有多笔尝试，旧尝试的回证不会更新
  较新的尝试，更不会把较新尝试的等待改写成送达。
- 对不上事务的回证仍保留在 `anomalies` 里供人工核对，但不会改变任何事务的结论。
  更早尝试被确认送达、而较新尝试仍在等待时，会同时给出 `duplicateRisk` 提示。
- 收件端回证来源（`pullReceipts`）只按收件端自己记录的事务标识与连接对应，
  客户端丢掉的应答不会被当成回证。

### 人工处置

待核实（`awaiting`）与回证冲突（`unresolved`）都不会自动重投。值班员可以：

- `delivered`：确认已投递，此后该收件人不再发送；
- `undelivered`：明确未投，下一次 `run` 只按当前约定补投仍未送达的人；
- `awaiting`：维持待核实，继续保留等待原因。

## 文件

- `src/data.mjs`：资料读取与交叉校验。
- `src/policy.mjs`：域约定、DNS 观测、连接证据与线路规划（纯函数）。
- `src/transactions.mjs`：把事务、应答和回证汇总为逐收件人状态（纯函数）。
- `src/pki.mjs`：无外部依赖的演练 PKI，用于模拟 MX 证书身份。
- `src/smtp-client.mjs`：SMTP/STARTTLS 客户端；事务意图在正文写出前落盘。
- `src/smtp-server.mjs`：模拟收件端，逐连接记录握手、信封收件人与最终应答。
- `src/store.mjs`：可重复装载的状态与追加日志。
- `src/service.mjs`：调度、补登回证、人工处置、收件端核对。
- `src/simulate.mjs`、`src/cli.mjs`：本地演练与命令行入口。

运行状态默认写入 `var/state`（不要提交）。`queue.json` 保存信封、等待原因和人工处置，
`runtime.ndjson` 追加运行时的事务、连接与回证记录，重新装载时按 id 去重。
