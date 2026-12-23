// ============================================================================
// help.js —— CLI 帮助文本（纯静态，零依赖）
//
// 从 bin/cli.js 抽离，[拆上帝对象 2026-09-14]。这是单函数最长的一块，但内容是纯文本；
// 抽出来是为了让 cli.js 的「流程」与「文案」分开，改帮助不影响主流程的阅读。
// 注：bin/ 不在 arch-guard 的 console 检查范围内 —— CLI 用 stdout 输出是本职。
// ============================================================================

// [D68 2026-10-14] 帮助文本提为可查询数据：readme-consistency 门禁要比对
// 「README 是否收录了全部 CLI 旗标」，靠 import 本常量（零子进程、零 console 捕获）。
export const HELP_TEXT = `sqli-scanner CLI（对标 sqlmap 的 Node 引擎命令行入口）

用法:
  单目标  node bin/cli.js -u <url> [选项]
  请求文件 node bin/cli.js -r request.txt [选项]
  批量    node bin/cli.js -m <urls.txt> [选项]
  OpenAPI node bin/cli.js --openapi <spec.json|http://.../openapi.json> [选项]

子命令:
  mcp                        MCP server 模式（[D43] 对标 dalfox mcp / semgrep mcp）：stdio NDJSON，
                             供 AI 代理宿主（Cursor / Claude Code / VS Code 等）直连。工具集：
                             run_scan / get_scan_status / wait_for_scan / get_findings / get_report /
                             save_report / list_scans / stop_scan / pause_scan / resume_scan /
                             preflight（零 payload 侦察）。
                             与 REST 同一配置白名单与 SSRF/scope 护栏——MCP 不是旁路。
                             宿主配置示例（claude_desktop_config.json / .mcp.json）：
                             {"command":"node","args":["<repo>/server/bin/cli.js","mcp"]}

选项:
  -r, --request-file <file>  导入请求（对标 sqlmap -r）。支持的来源：
                             · Burp/curl 文本报文   · Burp XML 导出   · HAR（浏览器 F12 / Charles）
                             · Postman 集合(v2.x)   · OpenAPI/Swagger（JSON 与 YAML 均可）
                             提取 URL/method/headers/body，覆盖 -u/--method/--body/--cookie/--header
                             集合文件含多个请求时只取第 1 个（会打印共几个，不静默）
  -l, --log-file <file>      从代理/Burp 日志文件批量扫描（对标 sqlmap -l）：
                             支持 Burp XML 导出与纯文本多请求日志，逐请求复用 -r 的字段映射
  -u, --url <url>            目标 URL
  --engine <name>            扫描引擎：builtin（默认，内置引擎）| sqlmap（调用本机 sqlmap 桥）。
                             sqlmap 模式仅支持单目标（-u 或 -r），复用 --level/--risk/--technique/
                             --method/--body/--cookie/--header/--http-timeout/--out/--format；
                             报告支持 json|markdown|md|html；命中退出码 2、无命中 0、失败/超时 1。
                            例：node server/bin/cli.js --engine sqlmap -u "http://127.0.0.1:8140/product?id=1"
  --sqlmap-args <args>      [D425][--engine sqlmap] 附加原始 sqlmap 参数（空格分隔、可带引号）：
                            已收录 sqlmap 1.10.12 全量 274 组/283 个旗标，如 --dbs / --tables / --passwords /
                            --dump-format / --proxy-file / --level / --base64；会按目录校验并分级门控 ——
                            目标替换/辅助 URL/爬虫/元模式/宿主写文件/--alert 直接拒绝；
                            OS/文件读写/SQL 任意执行/注册表/UDF/清理需 EXPLOIT_ENABLED=1；
                            --eval/--preprocess/--postprocess 需 SQLMAP_ALLOW_EVAL=1 + API 鉴权。
                            例：--sqlmap-args "--dbs --dump-format SQLITE"
  -m, --batch <file>         批量扫描文件。两种来源，自动识别（会打印识别结果，不静默）：
                             · URL 列表：每行一个 http(s) 地址
                             · 请求集合：Burp XML 导出 · HAR · Postman 集合(v2.x) ·
                               OpenAPI/Swagger（JSON / YAML；YAML 走零依赖子集解析器，
                               遇锚点·别名·块标量等构造会如实报"解析不了"并建议转 JSON）
                               ⇒ 展开成 N 个目标，逐个保留 method/headers/body
                               （对标 sqlmap 2.0 的 OpenAPI 目标生成）
                             ⚠ OpenAPI 是**接口定义**不是抓包：参数值取自 example/default，
                               缺失处是占位 '1'，扫之前请自行核对
  --openapi <file|url>       [D428] 从 OpenAPI/Swagger 规范生成批量目标（对标 sqlmap --openapi）：
                             本地文件或 http(s) URL 均可；支持 JSON/YAML、文档内 $ref、
                             root/path/operation servers、tags 过滤、path/query/header/cookie/
                             formData 参数与 JSON/urlencoded body；每个 operation 导出 1 个样例请求。
                             与 -u/-r/-m/-l/-d 互斥；拉取 URL 规格走统一 SSRF/代理/TLS 出口
  --openapi-base <url>       为无 host 或相对 servers 的规范提供基址（不覆盖绝对 servers/host；
                             仅配 --openapi 或 -m 的 OpenAPI 文件使用）
  --openapi-tags <tags...>   只取声明了任一 tag 的 operation（逗号或空格分隔；未命中不扫全量）
                             ⚠ 与 OpenAPI 同源：缺 example/default 处用占位 '1'
  --method <GET|POST|...>    请求方法（默认 GET；支持 PUT/PATCH/DELETE）
  --body <json>              POST body（JSON 对象字符串）。通道判定：嵌套对象 → 按 JSON 扫描；
                             扁平对象默认按 urlencoded（保持表单目标的行为），但**声明了
                             Content-Type: application/json 时按 JSON 扫描**（[D155]：只吃
                             JSON 的目标收到 urlencoded 会 415/400 ⇒ 静默 0 检出）
  --xml-body <xml>           XML / SOAP body 原文（注入点取叶子路径，如 soap:Envelope.soap:Body.GetUser.id）
  --xml-body-file <path>     同上，从文件读（多行 SOAP 信封用这个）
  --graphql-body <query>     [D422] GraphQL 裸查询 body 原文（Content-Type: application/graphql，非 JSON 包裹）：
                             只替换查询串里的双引号字面量、骨架原样保留；-r 抓包声明了
                             application/graphql 时自动识别。变量传参仍走 JSON body 的 query + variables
  --cookie <str>             认证 Cookie 串（透传 config.auth.cookie，非注入点）
  --load-cookies <file>      [D198] 从 cookie 文件载入会话（对标 sqlmap --load-cookies）：
                             支持 Netscape/wget cookies.txt、浏览器扩展导出的 JSON 数组
                             （也接受 {"cookies":[…]} 包装）、或一段 Cookie: 头文本；
                             只发送 domain 匹配目标主机的条目（secure 条目不发给 http、
                             过期条目不发）。与 --cookie 同名时**显式 --cookie 优先**（会提示）；
                             一条都没匹配会如实告警（不静默裸跑）。格式识别不了直接拒绝启动
  --live-cookies <file>      [D198] 每请求前重读该 cookie 文件、用最新值覆盖同名会话 cookie
                             （对标 sqlmap --live-cookies）：短时效 token（前端每次刷新都换）
                             的目标不给它 = 后半程全 401，而那些 401 在报告里长得像「没洞」。
                             按 mtime+size 缓存，不是每请求打一次盘；被当作注入点的 cookie 键
                             自动排除（不会把 payload 顶回原值）。读不到文件时如实告警并沿用
                             原值（目标侧照样 401 ⇒ 结论是不确定，不是「未检出」）
  --header <k:v,k:v>          额外请求头（冒号分隔，逗号分隔多组）
  --technique <BEUSTQ>       检测技术子集（union/error/boolean/time/stacked/oob/inline/second_order，逗号分隔；缺省=默认 4 类）
  --no-sql                   [2026-10-12 §A2] 开启 NoSQL 注入通道（nosql/graphql/ssti 三类，默认关）。
                             ★ 与 --technique 正交：technique 决定「测不测」，本开关决定「通道起不起」——
                             此前 UI/REST 可达而 CLI 完全无入口（连 --config 档案都被未知键硬拒）。
                             子键（noSql.kinds / noSql.concurrency）走 --config 档案：
                             {"noSql":{"enabled":true,"kinds":["nosql"]}}
  --ldap                     [D203] 开启 LDAP 注入检测（非 SQL 补充趟，收窄 noSql.kinds=['ldap']，默认关）。
                             过滤器真/假条件对 + 二次确认；不做「解析报错即漏洞」的弱判据。
                             与 --no-sql 同给时以显式选中的类别为准；档案可写 {"noSql":{"enabled":true,"kinds":["ldap"]}}
  --xpath                    [D203] 开启 XPath 注入检测（同上，收窄 noSql.kinds=['xpath']，默认关）。
                             字符串闭合 / 节点轴 union 两类真/假探针，复用 NoSQL 通道的误报防线。
                             两个旗标同给则两类都跑；对外结论须带「无真靶场 A/B」边界
  --oob                      [2026-10-12 §A2] 开启 OOB 带外通道接收端（默认关；即使 --technique 含 oob，
                             接收端不起也拿不到回调 —— defaults.js:292 明示）。子键走 --config 档案：
                             {"oob":{"enabled":true,"callbackBase":"your.domain:8899","dnsOob":true,"dnsDomain":"your.domain"}}
                             本地模式要求**目标能回连扫描器**（callbackBase 需目标可解析）
  --oob-background           [D108] 背景 OOB 哨兵（对标 Collaborator Everywhere）：收尾阶段向
                             「选定技术没覆盖的面」（被跳过点/未生成的请求头/配置的常见头）播撒
                             OOB token，任一回连即确认无回显注入。隐含开启 oob；预算与等待窗口
                             走 --config 档案 {"oob":{"background":{"maxRequests":24,"timeoutMs":10000}}}
  --oob-interactsh           [D87] 改用外部协作端隧道（interactsh 协议）：只要求**扫描器能出网**，
                             不要求目标入站可达 —— 目标是云上/NAT 后/跨网段时的唯一可行形态。
                             开时一并开启 oob 总开关。子键走 --config 档案：
                             {"oob":{"enabled":true,"interactsh":{"enabled":true,"server":"oast.pro"}}}
                             ⚠ 默认用公共协作端（回连记录交给其运营方，真实项目建议自建）；
                             ⚠ 仅回带 token 不回带数据本身；仅在已授权范围内使用
  --level <1-5>              检测等级（1 默认，5 最深，对应注入点边界/子句变体）
  --risk <1-3>               风险等级（1 安全，2 标准，3 含 OR 变体）
  --test-filter <str>        仅运行 id 匹配的测试（逗号分隔子串，大小写不敏感，对标 sqlmap --test-filter）
  --test-skip <str>          跳过 id 匹配的测试（逗号分隔子串，大小写不敏感，对标 sqlmap --test-skip）
  -p, --test-param <p1,p2>   只测指定参数（[D41] 对标 sqlmap -p；参数名精确匹配，大小写不敏感。
                             复测/CI 定向回归用：大 body 只测可疑参数，不再全量投 payload。
                             一个都没匹配到时拒绝启动并列出可用点位 —— 0 点扫描=「没测」，不许伪装成「未检出」）
  --param-exclude <regex>    按正则排除参数（[D41] 对标 sqlmap --param-exclude，大小写不敏感）：
                             会话/CSRF/风控噪声参数一个表达式全排除（如 --param-exclude "ses|csrf"）。
                             排除到 0 点时同样拒绝启动
  --param-filter <place,...> 按位置筛选注入点（[D41] 对标 sqlmap --param-filter）：
                             url/query/get、body/post/form、header、cookie、path（大小写不敏感）。
                             例：--param-filter body —— 只测 body 参数（query 已签名/已被 CDN 固定时）
  --second-req <file>        二阶触发页整请求文件（[D42] 对标 sqlmap --second-req）：从 Burp/curl
                             抓包导入 URL/method/headers/body（与 -r 同一解析器）。触发页需要
                             POST + 认证头 + Cookie 时 --second-order <url> 表达不了——认证触发页
                             不带会话必 401，二阶必漏。方法仍过幂等门：productionMode 下 POST 触发
                             读取需 --allow-second-order-writes
  --abort-code <c1,c2>       命中指定 HTTP 状态码即中止整场剩余检测（[D380] 对标 sqlmap --abort-code，100-599；
                             结论标 aborted、不可信；风控/封禁早停）
  --ignore-code <c1,c2>      忽略指定 HTTP 错误码（[D42] 对标 sqlmap --ignore-code，100-599）：
                             这些状态码不再计入「拦截/会话失效/服务器错误」可信度判定（响应内容
                             照常参与比对）。注入点确实坐在 401/500 后面的目标（单点鉴权接口）
                             不配它，结论会被拖成 blocked/session_expired 而不是照常检测
  --randomize <p1,p2>        每条注入请求随机化指定参数的值（[D42] 对标 sqlmap --randomize）：
                             长枚举/拖库时防止反爆破计数把出口 IP 锁死。覆盖 URL query / Cookie /
                             请求头 / 表单伴随字段；注入点自身永不随机化；JSON/XML body 不覆盖
  --dump-format <fmt>        拖库数据独立产物格式（[D42] 对标 sqlmap --dump-format，csv/sql/html/json）：
                             有拖库数据时产出 dump.<ext>（一键扫描目录内）。只影响独立产物，
                             报告内嵌的拖库区不变。非法格式拒绝启动
  --dump-file <path>         拖库独立产物的落盘路径（[D245] 对标 sqlmap --dump-file）：绝对路径直接用，
                             相对名落在 --out 目录内。缺省仍是 dump.<ext>
  --csv-del <ch>             CSV 导出分隔符（[D245] 对标 sqlmap --csv-del）：单字符，或 \t 表示制表符
                             （Excel 本地化场景常用分号）。只影响拼接字符，单元格内的逗号清洗不变
  --data-dir <path>          台账（扫描索引 / 报告留痕 / 拖库产物）落盘目录：[DATADIR] 优先级高于
                             SQLI_LEDGER_DIR 与形态默认值（SEA 单文件引擎默认 <exe 目录>/data/ledger）；
                             相对路径按当前工作目录解析
  --no-truncate              导出时长字段不截断（[D243] 对标 sqlmap --no-truncate）：默认
                             evidence/description 截到 4000 字符，取证时用它会丢掉长 payload /
                             长响应。只影响导出渲染，内存报告与台账口径不变
  --no-verify                关闭盲注提取复核（[D42]；默认开：每字节收敛后等值确认 + 完整值
                             整体复验，失败自动重测——弱网/限速目标的拖库假字符防线，开销约
                             +1 请求/字节）。--verify 显式开启（与默认一致，幂等）
  -t, --traffic-file <file>  原始 HTTP 流量落盘（[D240] 对标 sqlmap -t）：每行一次最终往返
                             （NDJSON：请求方法/URL/头/body + 响应状态/头/body），用于复现与审计。
                             只记最终一次往返——重定向中间跳与重试失败轮不在内；body 默认截断 8KB。
                             ⚠ 文件含完整请求头（Cookie/Authorization），按凭据文件保管
  --traffic-max-body <n>     单条 body 截断上限（字节，0 = 不截断；默认 8192）[D240]
                             不截断时「大页面 × 数千请求」会把盘写满，这不是能力而是事故
  --fetch-using <gt|between> 盲注提取比较算子（[D50]，默认 gt=历史行为）：> / < 被 WAF 过滤
                             而 BETWEEN 仍放行的目标上，between 把长度/字节二分换成
                             x BETWEEN lo AND mid 窄化（cls 字符类探测本就只用 BETWEEN）。
                             探测次数与 gt 同阶；提取结果经等值复验后应一致。'in' 不支持
                             （IN 为假时无法定位区间）。非法值拒绝启动
  --test-headers             把显式传入的请求头（--header 或 -r 请求文件中的头，如 Cookie / X-Forwarded-For）
                             作为注入点测试（默认关闭：保持现有行为，头仅作会话透传）。授权的渗透测试中，
                             服务端按请求头取值拼 SQL 的场景（如 SELECT ... WHERE id=\${x_forwarded_for}）必须开启才能检出
  --test-path               把 URL path 中的「数据段」作为注入点测试（[D154] 口径）：
                             ① 末段必测（无论是否含数字）；② 中间段只测含数字的数据段
                             （纯路由段 api/v1/users 不烧请求预算；要精确指定就测某段请用既有
                             的 URL 段尾 * 标记）；③ .json/.xml/.do/.action/.csv/.yaml/.yml
                             后缀段只换前缀、后缀保留（/api/item/5.json）；④ 静态资源
                             （.js/.css/.png…）与未知后缀跳过。每目标最多 6 个路径点。
                             （默认关闭：保持现有行为。服务端按 path 段取值拼 SQL 的场景必须开启才能检出）
                             [P0-FIX 2026-09-16] 曾因「404 页回显 URL → payload 自带关键词被误读为
                             数据库报错」导致非 200 端点误报（7 个安全点中 6 个），已修复：
                             匹配前先做 HTML 实体 + URL 解码归一化并剔除被回显的 payload。
                             验证：安全点误报 6/7 → 0/7，真阳性保持命中，同点连跑 5 次无偶发。
                             详见 README「已知问题与修复记录」与 e2e/blackbox-lab/
  --test-param-names        把**参数名本身**作为注入点（D93；D103 起含 JSON body 键名，D105 起含
                             XML body 元素名，D106 起补 ORDER BY 固定后缀形态，D166 起含 multipart
                             表单字段名）：服务端把键名/元素名当列名拼进 SQL（如 WHERE <键名> = ?、
                             ORDER BY <列名> DESC）时，值被参数化 ⇒ 值注入扫不到，只有改名能打。
                             默认关闭：开启后每个参数多一个点位（请求量约 +1 倍）。XML 元素名受
                             NameChar 约束，检测用算术位移（tag-0/tag-1）而非布尔载荷，且仅数值语境
                             列可判（字符串列为诚实假阴性）；ORDER BY 位置用序数差分
                             （<键名>, 1 vs <键名>, 9999）；multipart 字段改名时**内容原样保留**；
                             参数名点不做闭合探测
  --param-mine               参数挖掘（2026-10-02 竞品吸收，对标 Arjun 参数发现；默认关闭零回归）：
                             对目标 URL 主动探测字典参数（分组发送+反射定位+二分收敛，请求预算硬顶
                             150），发现的隐藏参数（如 ?debug=1 才触发 SQL 拼接的参数）自动加入注入点。
                             仅支持 GET/HEAD query 与 POST urlencoded 载体；JSON/XML/multipart 目标跳过
  --crawl-browser            headless 浏览器爬取（2026-10-02 实战 P1-4；默认关闭零回归）：用 Playwright
                             （msedge/chrome/自带 chromium 自动探测）渲染页面，收集 SPA 的 XHR/fetch
                             接口与 JS 动态链接为注入点——React/Vue 等前端渲染目标 HTTP 爬虫看不见
                             /api/*，此开关补齐。需安装 playwright（devDeps 已含）；不可用时自动
                             降级为 HTTP 爬虫。深度沿用 --crawl=<depth>（0=只渲染入口页）
  --login-url <url>          登录编排最小版（2026-10-02 实战 P1-6；默认关闭）：标准表单登录自动提交
                             （GET 登录页探测用户名/密码输入框名 + hidden/CSRF 透传 → POST 凭据），
                             会话过期（401/403/登录跳转）自动重登一次并重试原请求。凭据用
                             --auth user:pass；字段名可用 --login-user-field/--login-pass-field 覆盖。
                             诚实边界：SAML、验证码、JS 加密提交不支持——此类目标
                             请人工取 cookie 走 --cookie 静态注入。
                             API 侧的 Bearer/Token 过期不在此列，用下面的 --refresh-url
  --refresh-url <url>        Bearer/Token 自动续期（2026-10-10 实战 P0-2；默认关闭）：请求吃
                             401/403 时 POST 该地址换新 access token，成功后重试原请求一次
                             （并发只刷一次；拿到新 token 之前不动你从抓包带来的 Authorization）。
                             access token 半小时过期的目标上不给它 = 后半程全 401 ⇒ 那些参数
                             全被判「不可注入」，而报告写的是「未检出」。续期失败会把结论降级为
                             inconclusive 并在 reason 里给出失败原因与响应顶层键名
  --refresh-token <token>    刷新凭据（不填则依赖会话 Cookie，多数实现如此）
  --refresh-field <path>     续期响应里取 token 的字段路径（如 data.access_token）；
                             不填按 access_token / token / data.token 等常见形态探测
  --use-registry             启用声明式 payload 注册表（检测器改用 PAYLOAD_REGISTRY 筛选，受 level/risk/test-filter/test-skip 控制）
  --dump                     启用数据提取（拖库，默认关闭对标 sqlmap 显式 opt-in）
  --dump-all                 全库拖库（对标 sqlmap --dump-all）：枚举所有库后逐库逐表拖，
                             忽略 -D/-T；默认排除系统库（--no-exclude-sysdbs 关闭）
  --blind-dump               盲注 opt-in 拖库（[D300]）：boolean/time 命中后逐字节提
                             current_user()/database()/version() 标量，填进拖库数据区
                             （单值上百请求，默认关；可与任一枚举模式叠加，也可单独传）。
                             二阶命中自动走「存储→触发页」拖库，不受此开关约束
  --common-tables            字典爆破表名（对标 sqlmap --common-tables）：
                             information_schema 被 WAF 拦 / 权限不足 / 非 MySQL 时的枚举出路
  --common-columns           字典爆破列名（对标 sqlmap --common-columns）：配合 -D/-T 使用
  --where <cond>             拖库条件过滤（对标 sqlmap --where）：如 --dump -D db -T t --where "id>100"
                             仅 --dump / --dump-all 生效；条件原样拼入 SQL，不做转义（与 sqlmap 一致）
  --dbs                      枚举数据库（对标 sqlmap --dbs，自动排除系统库，--no-exclude-sysdbs 关闭）
  --tables -D <db>           枚举指定库的表（对标 sqlmap --tables -D）
  --columns -D <db> -T <t>  枚举指定表列（对标 sqlmap --columns -D -T）
  --dump -D <db> [-T <t>] [-C c1,c2]  拖库，可限定表/列（对标 sqlmap --dump -D -T -C）
  --current-db              当前数据库（对标 sqlmap --current-db）
  --current-user            当前用户（对标 sqlmap --current-user）
  --users                   枚举数据库用户（对标 sqlmap --users；需 mysql.user 等高权限）
  --passwords               枚举用户凭据哈希（对标 sqlmap --passwords；需高权限，失败返回 null）
                            哈希破解需离线进行：MySQL 用 hashcat -m 300，MSSQL 用 -m 1731，
                            PG 用 -m 12（sqlmap 同样不内置破解）
  --hostname                枚举数据库主机名/地址（对标 sqlmap --hostname）
  --is-dba                  判断当前用户是否为 DBA（对标 sqlmap --is-dba，返回 1/0）
  --audit                   只读安全配置审计（[D181] 对标 sqlmap --audit）：连上库后额外查
                            版本/连接身份/超管/建角色/口令加密/public 可写/文件读权限等，
                            结果进报告 audit 段与 summary.audit。**仅直连模式（-d）有效**；
                            全程只读（只发 SELECT/SHOW/PRAGMA），查不到的项标 unknown 并说明原因
                            （不等于通过）。HTTP 目标给本开关会如实写「需要直连」而不是静默跳过
  --schema -D <db> -T <t>   枚举表结构/列定义（对标 sqlmap --schema）
  --privileges              枚举当前用户权限（对标 sqlmap --privileges；失败返回 null）
  --roles                   枚举当前用户角色（对标 sqlmap --roles；失败返回 null）
  --count -D <db> -T <t>    表行数统计（对标 sqlmap --count）
  --search <keyword>        按关键字搜索包含该词的库/表/列名（对标 sqlmap --search；自动限 3 库×10 表防请求爆炸）
  --exclude-sysdbs          枚举时排除系统库（默认 true；--no-exclude-sysdbs 关闭）
  -b, --banner              数据库横幅/版本串（[D46] 对标 sqlmap -b）：方言版本表达式与盲注指纹
                            同源；不支持的结构性方言诚实返回 null
  --statements              当前正在执行的 SQL 语句（[D46] 对标 sqlmap --statements）：应用侧侦察
                            （第二注入点/表名）。MySQL processlist / PG pg_stat_activity /
                            MSSQL dm_exec_requests / Oracle v$sql，硬上界 20 条；
                            其余方言结构性不支持（诚实降级）
  --procs                   存储过程/函数清单（[D46] 对标 sqlmap --procs）：提权侦察 + 可注入
                            过程入口。information_schema.ROUTINES / pg_proc /
                            INFORMATION_SCHEMA.ROUTINES / ALL_OBJECTS，硬上界 100 条
  -U, --user <name>         用户过滤（[D46] 对标 sqlmap -U）：仅 --users/--passwords 模式生效，
                            从聚合结果中筛出该用户的条目（客户端侧过滤，大小写不敏感）。
                            --privileges/--roles 只覆盖当前用户，-U 对它们不适用（显式报错）
  --exclude <db,db>         枚举时排除指定库（[D46] 对标 sqlmap --exclude，最多 16 个）：
                            跳过已知巨大的/噪声库；与 --exclude-sysdbs 正交（点名排除优先）
   --start <n>               拖库起始行偏移（对标 sqlmap --start，0 起）
   --stop <n>                拖库结束行号（对标 sqlmap --stop，绝对行号，0=不限）
   --safe-url <url>          保活 URL：扫描期间定期 GET 维持会话（对标 sqlmap --safe-url）
   --safe-freq <n>           每 n 个请求触发一次保活访问（默认 1，配合 --safe-url）
   --safe-post <data>        保活请求体（urlencoded），给了即改发 POST（对标 sqlmap --safe-post）
   --csrf-url <url>         CSRF 取页 URL：扫描前 GET 提取 token，每请求自动携带（对标 sqlmap --csrf-url）
   --csrf-token <name>      anti-CSRF 字段名（缺省自动探测常见名：csrf_token/_csrf/token 等）
   --csrf-method <m>        取页方法（默认 GET）
   --csrf-refresh <n>       每 n 个请求刷新一次 token（默认 50）
   --csrf-data <data>       取 CSRF token 的附加表单体（urlencoded，配合 --csrf-method POST）
   --csrf-retries <n>       取 token 失败/页面无 token 时的重试次数（0-10，默认 0=只取一次；
                            对标 sqlmap --csrf-retries）
   --skip <params>          排除指定参数不测（逗号分隔参数名，对标 sqlmap --skip）
  -D, --db <dbname>         数据库（枚举目标）
  -T, --table <tablename>   表（枚举目标）
  -C, --columns-list <c1,c2>  列子集（配合 --dump -T）
  --tamper <name,name>       tamper 插件链（逗号分隔，对标 sqlmap --tamper）；传 .js 文件路径可加载自定义插件
  --payload-file <file.json>  追加自定义检测条目（与 registry.json 同 schema，见 docs/自定义检测条目.md）；
                             只追加、不允许覆盖内置条目；不传即与内置基线完全一致
  --request-script <file.js>  自定义请求变换脚本（签名/加密参数接口）：扫描/检测阶段每条出站请求
                             的最后一环调用其 transform(req) 重算 sign / 重新加密整包
                             （含保活/CSRF 取页/登录；注入点发现阶段的爬虫请求不经此层）。
                             目标带签名或加密参数时
                             不带本开关的结果是「未检出」，而那**不等于没有洞**——注入值破坏了签名，
                             从未抵达 SQL。脚本必须位于环境变量 REQUEST_SCRIPT_DIR 指定的目录内
                             （出口层的代码注入面，故不给自由路径）；加载/执行失败一律硬失败，
                             不会退化成「发没签名的原始请求」。用法见 docs/请求变换脚本.md
  --postprocess <file.js>     自定义响应解密脚本（加密/编码响应体；与 --request-script 对偶）：
                             扫描/检测阶段每条响应体的最内层调用其 transform(res) 解密/解码，
                             之后检测/提取/可信度守卫看到的都是明文（含保活/CSRF 取页/登录；
                             爬虫请求不经此层）。目标把响应加密封装时
                             不带本开关的结果是「未检出」——真/假条件的差异被加密抹平，
                             而那**不等于没有洞**。脚本只允许替换 data（响应体文本），
                             status/headers 不可改；必须位于环境变量 RESPONSE_SCRIPT_DIR
                             指定的目录内（入口层的代码注入面）；加载失败扫描不启动，
                             执行失败时该响应按失败处理（宁漏不误，绝不用密文继续比对）
  --time-baseline-every <n>  时间提取的基线漂移重采样间隔（个探针，默认 16，0=关闭）。
                             时间判定阈值 = 目标自身耗时 + --time-threshold，目标在一条
                             提取链（60~80 探针）期间变慢时，原先只在开头测一次的基线
                             会被吃掉余量 ⇒ 任何条件都判真 ⇒ 产出看着像数据的错值。
                             本开关让判假探针的耗时当免费 RTT 样本连续喂回基线；连续 n
                             个探针没拿到干净样本（已恒判真/请求失败）才补发一次基线请求
                             ⇒ 健康提取零额外请求。请求失败不入样（异常瞬时返回会压低阈值）
  --identify-waf             仅识别 WAF 厂商并给出推荐 tamper 链，不发起注入检测
                             （对标 sqlmap --identify-waf；用于扫描前先摸清对面是什么 WAF）。
                             两阶段：被动指纹（62 厂商签名 + 通用拦截页）→ 无果时多向量主动探测
                             （[D44] wafw00f 式：sqli-union/sqli-quote/xss/lfi 四向量 + Server 头
                             差分 + 连接级阻断识别——断连型 WAF 此前被 .catch 吞掉看不见）。
                             evidence 给结构化信号（哪些向量被拦/头漂移），可复核
  --active-waf-probe         扫描期开启主动 WAF 探测（[D44]；默认关）：被动指纹未命中的目标
                             在检测前发 5-9 条探测请求，命中拦截即把「unknown 拦截器 + 证据」
                             写进报告 WAF 节。预算：良性 1 + 向量 4（连接级失败向量重试一次）
  --smart                    智能启发式（别名，等价 prefilter: true，跳过非注入参数）
  --proxy <url>              代理（http://host:port 或 socks5://host:port）
  --proxy-bypass-local       本地/私网**也**走环境变量代理（默认豁免 127.0.0.1 与内网）
  --scope <cidr/域名,...>    授权范围硬约束（[P0-SEC] 如 10.0.0.0/24,target.example.com）：
                             启用后目标与每一跳重定向均须在范围内，越界直接拒发；留空不启用
  --insecure                 忽略自签/内网 CA 证书（关闭 TLS 校验，失去中间人防护，报告须注明）
  --cert <path>              mTLS 客户端证书 PEM（证书+私钥同文件，形状非法时引擎侧硬失败）
  --no-validation-skip       关闭「输入校验短路」（参数被白名单拦死也照跑完整检测，审计/对照用）
  --confirm-destructive      确认投放高危 payload 池（--risk 3 默认只「选风险」不「放行写操作」；无本开关时高危向量一条不发）
  --advise                   扫描前风险评估：**不发起任何请求**，只按目标 URL 与参数给出
                             风险等级（低/中/高/极高）、问题清单与保守参数建议。
                             规则为确定性实现（不调用 LLM），只给建议、不改你的参数；
                             评估后默认退出，加 --yes 才继续扫描。
  --yes                      配合 --advise：表示「我已看过建议」，允许继续扫描
  --confirm-extreme          配合 --advise：风险等级为「极高」时的第二道确认。
                             --yes 只代表看过建议，本开关才代表接受可能的不可逆后果 ——
                             把两个动作分开，避免一次回车扫平生产库。
  --no-production-mode       声明本次不是生产环境（靶场/自建演练）：关掉生产护栏，高危池与二阶写请求不再被预置抑制
  --allow-second-order-writes 允许二阶使用非幂等方法（POST/PUT/PATCH/DELETE）：二阶本质是写操作，默认仅 GET/HEAD
  --confirm-form-writes      确认自动发现的表单 POST 可以投放注入请求（默认跳过非幂等表单 action；
                             开启后会向目标发送真实 POST，可能创建/修改数据，并登记 side-effect 台账）
  --poc-redact-auth          显式开启报告 PoC 凭据脱敏（默认值，仅用于覆盖 --config 里关闭态）
  --no-poc-redact-auth       关闭报告 PoC 的凭据脱敏（默认开启：Cookie/Authorization 在 curl/raw 中打码；
                             仅在报告不外发且需要复制即跑时使用）
  --no-xp-auto-enable        拒绝自动开启 xp_cmdshell：MSSQL 的 os shell 通路在未启用时会发
                             sp_configure 'xp_cmdshell',1 + RECONFIGURE（实例级永久配置变更）。
                             默认仍自动开启（与历史行为一致）；要把扫描严格停在只读边界内就加本开关。
  --no-proxy-bypass-local    关闭本地/私网代理豁免（默认豁免：127.0.0.1/内网不走 *PROXY 环境变量，
                             避免系统代理掐断请求后被记成「无漏洞」）
  --auth <user:pass>         Basic 认证（user:password 形式）
  --auth-type <Basic|Digest|NTLM>  认证类型（默认 Basic；Digest 走 RFC 7616 挑战-响应；
                             NTLM 走 Type1-3 握手（引擎完整实现），凭据用 DOMAIN\\user:pass
                             形态对齐 sqlmap --auth-cred，domain 可省略）
  --rate <n>                 限速 req/s（默认 10；**0=不限速**，与 REST ratePerSec:0 同义）
  --threads <n>              检测并发数（默认 4）；别名 --concurrency-det（同义）
  -v, --verbose <0-6>        控制台日志详细度（对标 sqlmap -v）：0=仅报错，1=info（默认），
                             2-6=debug（引擎调试日志；不做 sqlmap 那样的逐级 HTTP 报文分档）
  -f, --format <fmt>         报告格式 json|csv|markdown|md|html|sarif|db-json（默认 json）。
                             md = markdown 别名；sarif = SARIF 2.1.0（GitHub Security/DefectDojo）；
                             db-json = 仅拖库数据（库/表/列/行，扩展名 db.json，与 REST 导出同源）。
                             未知格式**拒绝启动**（旧行为静默回退 JSON 已修，"传了没生效"红线）
  -o, --out <path>           报告输出文件（批量模式输出到目录）
  --fix-prompt [dir]         扫描后生成「给编码代理的修复提示词」：每条命中一份 Markdown，
                             内含为什么能注入 / 该怎么改 / 改完怎么验（复测命令 + 期望 0 命中）。
                             不带值 ⇒ 写 <--out 目录或当前目录>/fix-prompts/；带值 ⇒ 直接写该目录。
                             只生成指令，**不自动改代码**（[D176]；结论不可信时会先声明口径）
  --repro-check [dir]        复现检查：把每条命中的 PoC 请求重放 2 次，判别
                             「已复现（两次响应一致）/ 单次命中（不一致）/ 不可重放」，
                             判定写进 report.json 的 vuln.repro 与 summary.repro；同时生成
                             repro-*.sh + repro-*.expect.json（一致才 exit 0）。
                             不带值 ⇒ <--out 目录或当前目录>/repro/；带值 ⇒ 直接写该目录。
                             注意：一致 ≠ 漏洞仍存在，只说明这条证据稳定（[D177]）
  --ai-report [dir]          扫描后用 LLM 生成自然语言报告（analyst→writer→reviewer 三角色流水线）。
                             需先配 AI_REPORT_API_BASE（完整 chat/completions 端点）+ AI_REPORT_KEY_1；
                             自建/本机网关常强制 provider/model 全名，另需 AI_REPORT_MODEL_1/2/3。
                             [D263] 整场总闸 AI_REPORT_TOTAL_TIMEOUT_MS（默认 300s）：慢网关耗尽预算即明确报错，
                             不再挂十几分钟；单步超时由 AI_REPORT_STEPWISE_TIMEOUT_MS /
                             AI_REPORT_SHORT_RETRY_TIMEOUT_MS 控制（必须带 AI_REPORT_ 前缀）。
                             不带值 ⇒ 写 <--out 目录或当前目录>/ai-report/；带值 ⇒ 直接写该目录。
                             落盘 ai-report.md + ai-report.json（模型链/耗时/审阅状态）。
                             报告里的响应判据取自引擎实测布尔 trace（真/假响应长度差、差异片段），
                             不是模型编的；AI_REPORT_MASK=0 让 host/路径原样输出（PoC 可直接复现）[D205]
  -c, --concurrency <n>     批量并发扫描数（默认 1）
  --timeout <ms>             单次扫描等待上限（默认 0 = 无限制）
  --unstable                 弱网档（[D380] 对标 sqlmap --unstable）：未显式指定时 retry 3→5、
                             timeoutMs 30s→60s、timeBlindSleepSec 2s→4s（显式旗标优先，不覆盖）
  --fast                     提速档（[2026-12-24]）：只压布尔确认的重复采样（booleanSamples 3→2、
                             baselineSamples 5→3、稳定差异采样 3→2），判据/阈值不变。实测请求 -10%、
                             墙钟 -5%~-28%；抖动目标勿用，与 --unstable 互斥
  --retries <n>              单请求连接失败重试次数（[D41] 对标 sqlmap --retries，0-5，默认 3；
                             此前只有 REST 能配，CLI 无入口）
  --http-timeout <ms>        单请求超时（[D41] 1000-60000，默认 30000）。命名避开 --timeout
                             （那是整场扫描的等待上限）：慢目标（30s+ 才响应）从这里放宽

高级检测（对标 sqlmap）:
  --prefix <str>            注入闭合前缀（如 "')"）
  --suffix <str>            注入闭合后缀（如 "-- -"）
  --string <str>            页面匹配真值字符串
  --not-string <str>        页面匹配假值字符串
  --code <n>                匹配 HTTP 状态码
  --text-only               仅比较文本内容（忽略标签）
  --titles                  仅比较页面标题
  --regexp <pat>            页面匹配正则表达式
  --dbms <name>             强制指定 DBMS（跳过指纹，如 MySQL/PostgreSQL/Oracle）
  --second-order <url>      二阶注入触发页（写入后回访触发判定，对标 sqlmap --second-order）
  --invalid-bignum          有效值替换为随机大数（缓存/静态页噪声规避，对标 sqlmap）
  --invalid-logical         有效值替换为恒真逻辑式 n=n（同上）
  --invalid-string          有效值替换为随机字符串（同上；数值上下文会注入失败）
  --known-point <spec>      已知注入点直通（跳过预筛选/闭合探测，键值对用 ; 分隔）：
                            "param=id;quote=';paren=);techniques=union,error"

利用操作（对标 sqlmap --os-cmd/--sql-shell/--file-read/--file-write/--reg-*；需环境变量 EXPLOIT_ENABLED=1 且显式 --authorized）:
  --authorized              声明已获授权（安全红线，仅限授权渗透场景）
  --os-cmd <cmd>            执行系统命令（os-shell 通道，入口形态）
  --os-shell [cmd]          同 --os-cmd：不带值则走交互式 os-shell（等价 --os-shell=true）
  --udf-hex <src>           UDF 十六进制投放（MSSQL 用；写入目标文件后 CREATE FUNCTION）
  --udf-install             UDF 一键安装（写入 + 建函数 + 调用，需 --udf-hex）
  --sql-shell <sql>         执行任意 SQL
  --sql-file <file>         从文件读 SQL 再执行（[D241] 对标 sqlmap --sql-file）：长脚本/多语句
                            不必挤在一行命令行里；读出的内容走与 --sql-shell 完全相同的执行路径
                            （同样需 --authorized + EXPLOIT_ENABLED=1）。读失败直接退出，不降级为空串
  --file-read <path>        读取目标文件
  --file-write <content>    写入目标文件（需配合 --file-dest <远程路径>）
  --file-dest <path>        --file-write 的远程目标路径
  --reg-read [key]          读取 Windows 注册表值（仅 MSSQL xp_regread；键路径可用 --reg-key）
  --reg-add [key]           写注册表值（需 --reg-key/--reg-value/--reg-data，类型默认 REG_SZ）
  --reg-del [key]           删除注册表值（需 --reg-key/--reg-value；xp_regdelete，不可逆）
  --reg-key <path>          注册表键路径（配合上面三个操作；三操作旗标带值可作速记）
  --reg-value <name>        注册表值名
  --reg-data <data>         写入数据（--reg-add 用）
  --reg-type <type>         值类型（--reg-add 用，默认 REG_SZ）
  --cleanup                 利用后按写副作用台账执行撤销并退出（对标 sqlmap --cleanup）：
                            撤销配方来自 file-write / udf-install / reg-* 的写前登记；
                            SQL 类（DROP FUNCTION / 反向 DML）走 sql-shell，文件/注册表走 os-shell。
                            与利用同门（EXPLOIT_ENABLED=1 + --authorized）；无登记项时如实说明

本地状态清理（**不要求 -u、不发包**）:
  --purge                   只清理**本机**痕迹并退出（对标 sqlmap --purge）：
                            删除本地台账根目录（扫描快照 report.json/html/md + poc/、写副作用
                            side-effects.json、auth.jsonl 审计）与引擎日志（被占用时跳过不阻断）；
                            reports/ 导出目录与用户指定的 --session-file 不碰。非交互环境必须显式 --yes

爬虫与会话（对标 sqlmap）:
  --forms                  收集页面表单注入点（需配 --level 5 才生效）
  --crawl <depth>           站内链接爬取深度（1-3，默认 0=不爬取）
  --session-file <path>     会话文件路径（断点续跑）
  --flush-session           每次请求前清会话 Cookie（对标 sqlmap --flush-session）
  --fresh-queries           每个 payload 换一个随机查询串，规避目标侧缓存（对标 sqlmap --fresh-queries）
  --config <file>           从 JSON 配置档案预载参数（[D41] 对标 sqlmap -c + ffuf -config）：
                            键=长参数名（去前导 --，如 {"url":"…","level":5,"tamper":"space2comment"}），
                            CLI 显式开关优先生效（argv > 档案 > 内置默认）。档案含未知键时拒绝启动；
                            认证档案属敏感文件，注意权限与入库（.gitignore）
  --save-config <file>      把本次实际生效的参数增量（相对内置默认的差异）写成 JSON 档案，
                            下次 --config 复用；写完照常继续扫描
  --time-sec <n>            时间盲注 sleep 秒数（对标 sqlmap --time-sec）
  --delay <ms>              请求间**随机**延迟毫秒（WAF 规避，映射 wafEvasion.jitterMs）
  --delay-sec <n>           请求间**固定**延迟秒数（对标 sqlmap --delay，上限 60s）
  --req-rate <n>            每秒请求数上限（0=不限，对标 sqlmap --reqrate）
  --max-requests <n>        单次扫描请求总数上限（0=不限，对标 sqlmap --max-requests）
  --predict-output          启用常见值缓存预测（默认已开，显式覆盖用）
  --skip-static             跳过静态参数预筛
  --tor                     走 Tor（默认 socks5://127.0.0.1:9050）
  --tor-type <t>            Tor 代理类型：socks5（默认）/ socks4 / http（须与 --tor 同用；
                            对标 sqlmap --tor-type；已显式 --proxy 时不覆盖）
  --check-tor               先校验 Tor 出口（请求 check.torproject.org 确认匿名化生效）再扫描
  --check-internet          开扫前做本机联网自检（[D242] 对标 sqlmap --check-internet）：TCP 探
                            1.1.1.1:53 / 223.5.5.5:53，任一通即有网。**只警告不阻断**（内网/离线
                            靶场本来就出不去）。用途：把「本机断网」与「目标不可达」分开——
                            否则两者在日志里都是同一个 ECONNREFUSED
  --mobile                  随机移动端 UA 池（对标 sqlmap --mobile）
  --random-agent            每次请求随机 UA（桌面 + 移动全池，对标 sqlmap --random-agent）
  --param-del <c>           自定义参数分隔符（对标 sqlmap --param-del）：默认 &，用于 a=1;b=2 这类站点
  --force-ssl              目标 http:// 强制升级 https（对标 sqlmap --force-ssl）
  --ignore-redirects        不跟随 3xx 跳转，直接返回跳转响应（对标 sqlmap --ignore-redirects）
  --hpp                     注入参数双份提交（query+body 同名，WAF 绕过，对标 sqlmap --hpp）
  --no-keep-alive           [D197] 每次请求新建连接、不复用长连接（对标 sqlmap --no-keep-alive）：
                            连接级 WAF 状态/限速计数不再跨请求累积；代价是每请求一次 TCP+TLS 握手。
                            经受治出口清单（egressOpts）生效：检测/指纹/提取/二阶同一形态
  --drop-set-cookie         [D197] 忽略响应里的 Set-Cookie，不回发（对标 sqlmap --drop-set-cookie）：
                            目标每次响应都换会话 cookie 时（负载均衡/风控），自动吸收反而会把请求
                            打成「多个会话」；需要固定初始会话的场景加这个
  --http2                   [D201] 首选 HTTP/2（undici ALPN 协商，目标不支持自动降级 1.1）：
                            经受治出口清单生效——检测/提取/指纹/爬虫同一协议形态（对标 --http2）
  --http1                   [D201] 显式只用 HTTP/1.1（与 --http2 互斥，同时给直接拒启）
  --null-connection         [D201] 布尔通道 HEAD 元数据快判（对标 sqlmap --null-connection）：
                            只看状态码/Content-Length 与基线的差异，可决即出结论、省全正文传输；
                            不可决（动态页/基线抖动）自动落回 body 判定——不为提速牺牲检出
  --chunked                 [D199] 请求体分块发送（Transfer-Encoding: chunked；仅 HTTP/1.1 带体请求）：
                            绕 IDS/WAF 对总长可预读的收发形态；h2 通道原生分帧，此开关无效果
  --skip-urlencode          [D199] 注入值不做百分号编码（目标自解码/二次解码网关时才用）：
                            值里的 &/# 会改变 query 结构，属本开关固有语义，调用方自担
  --skip-xmlencode          [D199] XML/SOAP 注入值不做实体转义（默认转义保证 XML 结构完整性）
  --skip-waf                [D199] 跳过 WAF 指纹识别与主动探测阶段（已知有 WAF、只想省请求）；
                            检测中的拦截判定与自适应重跑不变，不降低检出
  --retry-on <regex>        [D199] 状态码命中正则即重试（如 "408|429|50[23]"），复用 --retries 余量；
                            余量用尽时把最后一次响应原样交回判定
  --crawl-exclude <regex>   [D199] 爬虫 URL 排除正则（如 "logout|admin"）：命中的链接不入队、不取页
  --alert <cmd>             [D199] 命中时执行宿主命令（仅单目标模式）。只认命令行字面量：
                            不进 --config/REST、不插值任何目标数据；命中条数/风险走
                            SQLI_ALERT_FINDINGS / SQLI_ALERT_RISK 环境变量；执行失败不改退出码
  --os <windows|linux>      [D202] 强制目标 OS：覆盖 UDF 平台（dll/so）与报告指纹标注；
                            命令模板仍按 DBMS 推断，未做跨平台命令切换（见 README 边界）
  --encoding <label>        [D202] 显式页面编码（如 gbk / shift_jis）：覆盖 Content-Type 与
                            HTML meta 的自动探测，检测/提取/指纹同一解码口径
  --charset <chars>         [D202] 盲注字节提取的候选字符集（如 "0123456789abcdef"）：
                            按码值合并成区间逐个做类探测，未命中回退全区间二分，默认行为不变
  --fingerprint             [D202] 把本次已采集信号汇总成 summary.fingerprint（DBMS/版本/
                            证据等级 / WAF 厂商 / 显式 OS / 编码）。不主动探测、不猜 OS
  --list-tampers            [D197] 只列出当前可用的 tamper 插件（名字/说明/dbms 限定/terminal/幂等）
                            并退出，不发起任何请求（对标 sqlmap --list-tampers）。总数是运行时真值，
                            文档里的数字会漂 —— 挑链前以本输出为准
  --parse-errors            解析错误响应中的数据库报错原文与 SQL 上下文，留存证据链（对标 sqlmap --parse-errors）
  --union-cols <n>          UNION 探测指定列数（跳过 ORDER BY 二分猜测，对标 sqlmap --union-cols）
  --union-from <from>       UNION 探测强制伪表 FROM 子句（如 dual，覆盖方言自动判定，对标 sqlmap --union-from）
  --no-cast                 数据提取禁用 CAST()/TO_CHAR() 显式类型转换（隐式文本化，对标 sqlmap --no-cast）
  --hex                     --search 的 LIKE 模式转十六进制字面量（对标 sqlmap --hex）：
                            用于绕过引号/WAF 对 % 与单引号的过滤。
                            仅 MySQL/MariaDB/TiDB/SQL Server/PostgreSQL/SQLite 支持，
                            其余方言会告警并自动回退普通形态（不产出错误 SQL）
  （--no-escape / --union-char 未实现，已从帮助移除；传入会被忽略并打印提示）

  -h, --help                 显示帮助
  -V, --version              只打印版本号（与 package.json / 桌面壳同一事实源）并退出

直连模式（对标 sqlmap -d）:
  -d, --direct <connStr>     数据库连接串（如 mysql://user:pass@host/db、oracle://user:pass@host:1521/svc?privilege=SYSDBA、db2://user:pass@host:50000/db、sqlite://path.db）
  --sql-template <sql>       SQL 模板（含 {INJECT} 标记；默认 SELECT * FROM users WHERE id={INJECT}）
  --driver <type>            驱动类型 memory|sqljs|sqlite|mysql|pglite|mssql|oracle|db2
                             （缺省按 -d 连接串的 scheme 推断；memory 是**自检桩**，不是真库）

  --allow-inconclusive       结论不可信时仍按风险等级判码（默认 exit 1）：
                             目标不可达、被 WAF/SSRF 守卫全拦、会话失效属「未检出 ≠ 无漏洞」。
                             本开关不放行执行失败或超时未完成；Critical/High 仍 exit 2。
                             CI 门禁请勿默认开启（会退回「目标下线也判绿」的假绿）。

退出码：
  0 = 扫描完成且结论可信、无高危命中
  2 = 命中 Critical/High 风险（便于 CI gate）
  1 = 参数错误/扫描失败，或结论不可信/报告未完成（不可达、被拦、会话失效、被超时截断）
已移除的占位参数（收下即丢弃、无效果，仅为兼容旧命令行 —— 不是能力）:
  --no-escape / --union-char    历史保留接口，已无对应实现
  --max / --days                扫描侧占位；⚠️ 与 ledger 子命令的 ledger prune --max=N / --days=N / --dry-run 同名不同义（[D344] --dry-run 只预览将删除的条目，零写入）
  --headers / --concurrency-det  上列 --header / --threads 的同义别名，仍有效

`;

export function printHelp() {
  console.log(HELP_TEXT);
}

/**
 * 打印版本号并退出（`-V` / `--version`）。
 *
 * 为什么自成一个函数而不是在入口内联：`main()` 是复杂度基线里的存量函数（只许持平），
 * 内联 5 行会把它顶破基线；而「版本查询」与「帮助」本就是同类职责（入口元信息查询），
 * 放在本模块与 printHelp 并列最自然。版本号取 `core/version.js` 的四级解析结果，
 * 与 `/api/health` 和桌面壳同源——不在这里另抄一份字面量。
 * @returns {Promise<never>} 打印后直接 `process.exit(0)`（永不 resolve）
 */
export async function printVersion() {
  const { ENGINE_VERSION } = await import('../../src/core/version.js');
  console.log(ENGINE_VERSION);
  process.exit(0);
}