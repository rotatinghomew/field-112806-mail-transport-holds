# 产销通知的 SMTP 传输保护与待投管理

邮件演练资料描述信封、已观察的 DNS、伙伴政策和合成 SMTP 连接响应，不含实际邮件文本。

使用 Node.js 22.23.4。运行 `npm test` 检查资料，运行 `npm run data` 查看数据源及记录数。
`npm run data -- mail` 只输出这个来源的记录。

## 输入资料

每个来源使用 UTF-8 NDJSON，每行一个对象。id 为源内的记录或业务标识，是否可重复由来源定义决定。多来源记录按各自时间字段解释。

- `data/mail.ndjson`。可用字段为 `id class recipients`。recipients 格式为模拟邮箱，只用于演练信封。
- `data/rules.ndjson`。可用字段为 `id domain since protected allowed`。protected 为要求经验证 TLS 的类别，allowed 为策略准许的 MX 身份。
- `data/dns.ndjson`。可用字段为 `id at domain mx preference`。preference 越小越优先。同一 domain、at 下的记录组成同一次完整观测，下一次完整观测可移除先前的 MX。
- `data/transport.ndjson`。可用字段为 `id at mx tls peer certValid`。peer 是演练邮件端观察的证书身份。
- `data/attempts.ndjson`。可用字段为 `id at mail transport recipients`。transport 引用这次 SMTP 事务的连接观察，recipients 是这次提交的信封收件人。
- `data/responses.ndjson`。可用字段为 `id at mail recipient mx code attempt`。code 为 accepted、timeout、temporary 或 confirmed，confirmed 为收件方的事后回证。attempt 是回证声明对应的事务编号。观察含可解析但不一定匹配的声明。

`src/data.mjs` 提供按来源读取原始对象的入口，`data/format.json` 保存导出字段和引用的对应关系。
