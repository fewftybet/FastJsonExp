# JsonExp 1.4.1 非安全问题修复清单

> 本清单仅记录**逻辑缺陷**与**代码质量问题**，不包含安全类改进建议。

## 更新记录

- **2026-06-18**：完成报告系统重构。
  - 重写 `template/report.html`、`template/dnslog.html`，由 JS 读取内嵌 JSON 数据渲染表格。
  - 重构 `lib/format/__init__.py`：`format_result` / `format_result_dnslog` 输出 `<script class="..." type="application/json">` 数据块；`output` / `output_dnslog` 将数据追加到隐藏容器中，保持顺序且不再破坏 HTML 结构。
  - 移除 `format_similarity_js` 与 `output_similarity_js` 的旧 JS 注入逻辑，相似度直接写入每条检测记录并由新模板自动渲染。
  - 在本地 Fastjson 1.2.24 站点验证：报告正常生成、多次运行追加数据顺序正确、DNSLog 报告可正确渲染。

- **2026-06-18**：完成按注入方式自动过滤 payload。
  - `template/fastjson.txt` 支持 `#inject:body,url,header,cookie` 标记，未标记默认全方式兼容。
  - `lib/fread/__init__.py` 的 `fread_payload()` 解析并返回 `(payload, inject_types)`。
  - `lib/check/__init__.py` 根据 `-p` 参数自动过滤，只发送当前注入方式适用的 payload。
  - 本地验证：body 27 个、url 5 个、header 5 个、cookie 5 个。

---

## 一、严重逻辑缺陷（必须修复）

### 1. RMI 模式完全失效
- **位置**：`lib/format/__init__.py` 第 116-129 行
- **问题**：`ldap_rmi` 初始为空串，`if 'rmi' in ldap_rmi` 恒为 False，导致 `-r` 指定的 RMI 地址永远不会被使用，所有 RMI payload 实际发送的是空地址。
- **修复**：优先判断 `'rmi' in dic`，将 `dic['rmi']` 赋值给 `ldap_rmi`。

### 2. payload 显示与实际发送不一致
- **位置**：`JsonExp.py` 第 124-131 行、`lib/format/__init__.py` 第 225-248 行
- **问题**：
  - 终端显示使用 `now_random + "." + dic['ldap']`（带点号）。
  - 实际发送使用 `now_random + ldap_rmi`（不带点号）。
- **后果**：LDAP/DNSLog 场景下，用户按终端显示的子域名去复现或查日志会失败。
- **修复**：统一在 `now_random` 与 `ldap_rmi` 之间补 `.`，并在显示与实际发送时使用同一套规则。

### 3. 本地模式 domain / URL 构造错误
- **位置**：`lib/local_dnslog/__init__.py` 第 69 行、`lib/format/__init__.py` 第 164-168 行
- **问题**：
  - 本地服务返回 `ip:port`，但 `$dnslog$` 被替换成 `random.ip:port`，不是合法域名/URL。
  - 类名 `LocalDNSServer` 实际是 HTTP 服务，命名误导。
- **修复**：本地模式应直接返回可访问的 HTTP URL（如 `http://ip:port/payloadN`），不加 `random.` 前缀。

### 4. 请求头在批量/多参数模式下被污染
- **位置**：`lib/check/__init__.py` 第 55-56 行、`lib/format/__init__.py` 第 192、214 行
- **问题**：`dic = self.dic_origin` 为引用赋值；`-p Cookie` / `-p Header:XXX` 直接修改原字典的 header，后续目标/payload 继承错误值。
- **修复**：`_check()` 内部对配置做深拷贝，header 修改只在副本上进行。

### 5. 本地 DNSLog 请求日志重复写入报告
- **位置**：`lib/check/__init__.py` 第 207-221 行、`lib/local_dnslog/__init__.py` 第 110-112 行
- **问题**：`poll()` 返回全量请求日志且不清空，一个 payload 触发的请求会在后续每个 payload 循环里被重复发现、重复写入 `_dnslog.html`。
- **修复**：`poll()` 只返回新增请求并维护消费指针，或返回后清空已消费记录。

### 6. `-req` 请求包 body 解析错误
- **位置**：`lib/fread/__init__.py` 第 73-86 行
- **问题**：
  - 只保存 body 的最后一行，多行 JSON 会丢失。
  - 空行判断 `line == ''` 对 `\r\n` 换行的文件会失效。
- **修复**：按 `\r\n\r\n` 或 `\n\n` 分割 header 与 body，保留完整 body。

### 7. 请求头解析不健壮
- **位置**：`lib/get/__init__.py` 第 101-114 行
- **问题**：
  - `Host: ` 必须严格有一个空格，遇到 `Host:example.com` 会解析失败。
  - 每次处理一行就重新拼一次 URL，中间状态可能是 `http://:/path`。
  - 端口为空时最终 URL 仍可能带 `:`。
- **修复**：使用正则或更宽松的解析；端口为空时不拼 `:`。

### 8. 原始 URL 的 query 参数在日志中丢失
- **位置**：`JsonExp.py` 第 90 行、`lib/get/__init__.py` 第 62-75 行
- **问题**：`Get.get_path()` 只返回 `urlparse(url).path`，不带 query，`format_req()` 生成的请求报文日志会丢失原有参数。
- **修复**：`get_path()` 应返回 `path + ?query`，或在需要时单独保留 query。

### 9. `--dnslog false` / `--local false` 反而会开启对应模式
- **位置**：`JsonExp.py` 第 101-117 行
- **问题**：只要参数非 `None` 就置 `True`；`--dnslog false` 会开启 DNSLog 并把 `custom_dnslog` 设为 `"false"`。
- **修复**：对布尔类参数显式识别 `"true"` / `"false"` / `"1"` / `"0"` 等值。

### 10. Interactsh 注册结果不可靠
- **位置**：`lib/interactsh/__init__.py` 第 74-78 行
- **问题**：无论注册是否成功，`self.register_flag` 都被置为 `True`，`build_request()` 返回的 flag 不可信。
- **修复**：仅在响应明确成功时才置 `register_flag = True`。

### 11. DNSLog 结果处理错误
- **位置**：`lib/get/__init__.py` 第 116-141 行
- **问题**：
  - 硬编码 `oast.me`，用户自定义 Interactsh server 时域名拼错。
  - `full-id == unique-id` 的 HTTP 记录被跳过，可能漏掉根域访问。
  - `get_time_stamp()` 中 `result.strip("0")` 会错误截断时间里的 0。
- **修复**：使用响应中实际 domain；修正时间格式化逻辑。

### 12. 相似度分析 JS 逻辑错误
- **位置**：`lib/format/__init__.py` 第 368、407 行
- **问题**：
  - 排序指示器三元运算符嵌套错误，箭头永远不会切换。
  - 循环内重复 `headerRow.insertBefore(thSim, ...)`。
- **修复**：修正三元条件；将表头插入移到循环外。

---

## 二、代码质量问题（建议修复）

### 1. 裸 `except`
- **位置**：`lib/check/__init__.py` 第 89-95 行等
- **问题**：捕获所有异常，容易吞掉关键错误信息。
- **修复**：区分 `ConnectionError`、`Timeout`、JSON 解析异常等。

### 2. 变量命名不规范
- **位置**：多处
- **问题**：`lis`、`tmp`、`fp`、`len`（覆盖内置函数 `len`）等命名降低可读性。
- **修复**：使用 `charset`、`buffer`、`file_pointer`、`length` 等语义化命名。

### 3. 重复代码
- **位置**：`lib/format/__init__.py` 第 151-248 行
- **问题**：Cookie/Header/Body/URL 四段注入逻辑大量重复，维护困难。
- **修复**：抽象成统一的占位符替换函数 `_replace_payload_vars(payload, dic, now_random)`。

### 4. 未使用导入
- **位置**：`lib/get/__init__.py` 的 `locale`；`lib/format/__init__.py` 的 `re`、`random`
- **修复**：删除未使用导入。

### 5. 依赖声明不全/过期
- **位置**：`requirement.txt`
- **问题**：缺少 `pycryptodome`；`fake-useragent` 实际未使用；`requests==2.24.0` 版本较老。
- **修复**：补齐依赖，清理未使用依赖，必要时升级版本。

### 6. 遗留调试代码
- **位置**：`JsonExp.py` 第 9-20 行
- **问题**：`test()` 函数未删除。
- **修复**：删除或移入独立测试文件。

### 7. 路径拼接依赖当前工作目录
- **位置**：`JsonExp.py` 第 49 行
- **问题**：`os.getcwd()+'/template/user-agent.txt'` 在非项目目录运行会找不到模板。
- **修复**：使用 `os.path.dirname(__file__)` 定位模板目录。

### 8. `random_str()` 实现问题
- **位置**：`lib/check/__init__.py` 第 16-20 行、`lib/interactsh/__init__.py` 第 23-27 行
- **问题**：`len` 变量覆盖内置函数；`random.sample` 是无放回抽样，虽可用但语义不符。
- **修复**：改名为 `length`，使用 `random.choices`。

### 9. 全局状态与类变量滥用
- **位置**：`lib/local_dnslog/__init__.py` 第 16 行
- **问题**：`requests_log` 是类变量，多实例/多目标共享，易造成交叉污染。
- **修复**：改为实例变量，每个 `LocalDNSServer` 独立维护日志。

### 10. HTML/JSON 报告结构脆弱
- **位置**：`lib/format/__init__.py` 第 253-308、489-543 行
- **问题**：手工拼接 JSON 字符串；`output()` 对已存在文件使用 `a+` 追加，多次运行会生成结构混乱的 HTML。
- **修复**：使用 `json.dumps` 生成数据；追加时确保 HTML 结构完整。

---

## 三、本次修复范围

按影响面与优先级，先处理以下项：

1. `lib/format/__init__.py`
   - 修复 RMI 地址选择逻辑。
   - 统一 `$ip$` / `$dnslog$` 替换规则，显示与实际发送一致。
   - 抽象重复代码。
   - 修正相似度 JS 错误。
   - 使用 `json.dumps` 安全生成报告数据。

2. `lib/check/__init__.py`
   - 深拷贝配置，避免 header 污染。
   - 修复本地 DNSLog 重复记录。
   - 完善异常处理。
   - 修正 `random_str()` 命名与实现。

3. `lib/local_dnslog/__init__.py`
   - 类变量改实例变量。
   - 修正本地模式 URL/domain 返回。
   - `poll()` 返回新增记录。

4. `lib/fread/__init__.py`
   - 修复请求包 body 多行解析。

5. `lib/get/__init__.py`
   - 修复请求头/Host 解析；端口为空时不拼 `:`。
   - 修正时间格式化。
   - 移除未使用导入。

6. `JsonExp.py`
   - 修复 `--dnslog` / `--local` 布尔解析。
   - 删除 `test()` 调试函数。
   - 使用相对脚本路径定位模板。

7. `lib/interactsh/__init__.py`
   - 修正注册 flag 逻辑。

---

## 四、修复状态

以上清单中**严重逻辑缺陷 1-10** 与**代码质量问题 1-5、7-8** 已在 `commit a37a29e` 中修复。

### 已验证场景

| 场景 | 命令示例 | 结果 |
|---|---|---|
| 帮助信息 | `python3 JsonExp.py` | 正常显示帮助 |
| LDAP 模式 | `-u http://127.0.0.1:12345/test -l 127.0.0.1:1389` | payload 正确生成 `ldap://random.127.0.0.1:1389/payloadN` |
| RMI 模式 | `-u http://127.0.0.1:12345/test -r 127.0.0.1:1099` | payload 正确生成 `rmi://random.127.0.0.1:1099/payloadN` |
| 本地模式 | `-u http://127.0.0.1:12345/test --local true` | 启动本地 HTTP 服务，`$ip$` 替换为 `ip:port`，`$type$` 替换为 `http` |
| URL 参数注入 | `-u 'http://...?auth=xxx' -p auth -l ...` | 流程正常 |
| 请求包检测 | `-req req.txt -l ...` | 正确解析 path、host、body |
| 多行 body | `-req multiline_req.txt -l ...` | 完整保留 body |
| `--dnslog false` | `-u ... --dnslog false` | 不再错误开启 DNSLog |

### 未在本轮修复的安全相关项

- SSL 验证 `verify=False` 硬编码
- 本地 HTTP 服务绑定 `0.0.0.0` 且无认证
- HTML/JSON 报告潜在的注入风险（已改为 `json.dumps` 生成，但仍未完全审计）
