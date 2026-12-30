# alert-analyzer 使用指南

> 手把手教程：从零开始跑通第一次告警研判，到接入真实 API、定制你自己的研判规则。

## 目录

1. [环境准备](#1-环境准备)
2. [第一次运行（无需 API key）](#2-第一次运行无需-api-key)
3. [接入真实大模型 API](#3-接入真实大模型-api)
4. [准备你自己的告警数据](#4-准备你自己的告警数据)
5. [看懂研判输出](#5-看懂研判输出)
6. [定制研判规则（改 prompt）](#6-定制研判规则改-prompt)
7. [常见问题 FAQ](#7-常见问题-faq)
8. [上传到你自己的 GitHub](#8-上传到你自己的-github)

---

## 1. 环境准备

只需要两样东西：

- **Python 3.8+**（`python --version` 检查）
- **requests 库**：

```bash
pip install requests
```

> Windows / macOS / Linux 均可，无其他依赖。

## 2. 第一次运行（无需 API key）

本仓库不附带示例告警数据。请先按[第 4 节](#4-准备你自己的告警数据)准备 `alerts.csv`，下面是一份最小示例：

```csv
alert_id,timestamp,src_ip,dst_ip,dst_port,url,user_agent,payload
1001,2026-01-01 10:00:00,203.0.113.45,10.0.0.8,80,/api/user?id=1,curl/7.88,1 UNION SELECT username,password FROM users
```

然后拉取代码并用演示模式跑通全流程：

```bash
git clone https://github.com/<你的用户名>/alert-analyzer.git
cd alert-analyzer
python analyzer.py alerts.csv --demo
```

演示模式不调用任何 API，用内置规则模拟研判，输出类似：

```
======================================================================
告警研判报告  |  共 1 条 | 真实攻击 1 条 | 待复核 0 条
======================================================================

[!! 高|置信90%] 告警 1001  SQL注入
    依据: payload 包含典型注入特征(union select / 1=1 / information_schema), 属自动化注入行为
    建议: 封禁源IP, 排查目标接口是否存在注入
```

> ⚠️ Windows 用户如果输出中文乱码，请确认终端是 UTF-8 编码（脚本已内置处理，旧版 Windows Terminal 可执行 `chcp 65001` 后再运行）。

## 3. 接入真实大模型 API

### 3.1 选一个平台，拿到 API key

| 平台 | 获取 key | base_url | model |
|---|---|---|---|
| DeepSeek（推荐，便宜） | [platform.deepseek.com](https://platform.deepseek.com) | `https://api.deepseek.com/v1` | `deepseek-chat` |
| 通义千问 | [阿里云百炼](https://bailian.console.aliyun.com) | `https://dashscope.aliyuncs.com/compatible-mode/v1` | `qwen-plus` |
| Kimi 官方 | [platform.moonshot.cn](https://platform.moonshot.cn) | `https://api.moonshot.cn/v1` | `moonshot-v1-8k` |

各家都有免费/低价额度，跑几百条告警通常不到 1 元。

### 3.2 配置（两种方式二选一）

**方式 A：环境变量（推荐，key 不落盘）**

```bash
# Linux / macOS
export LLM_API_KEY="sk-你的key"
export LLM_BASE_URL="https://api.deepseek.com/v1"
export LLM_MODEL="deepseek-chat"

# Windows PowerShell
$env:LLM_API_KEY="sk-你的key"
```

**方式 B：新建 `config.yaml`（与 analyzer.py 同目录）**

```yaml
base_url: https://api.deepseek.com/v1
api_key: "sk-你的key"
model: deepseek-chat
```

> 🔴 **安全提醒**：填了 key 的 `config.yaml` 千万不要提交到 GitHub！本仓库的 `.gitignore` 已默认排除该文件，请勿删除这条规则。

### 3.3 运行

```bash
python analyzer.py alerts.csv
```

每条告警会调用一次 API（耗时约 2~5 秒/条），跑完自动输出报告。

### 3.4 导出 Markdown 研判报告

```bash
python analyzer.py alerts.csv -o report.md
```

生成的 `report.md` 包含汇总表格和逐条详细依据，可直接归档或贴给团队。

## 4. 准备你自己的告警数据

### CSV 格式

字段如下（多余字段自动忽略，缺失字段留空）：

```csv
alert_id,timestamp,src_ip,dst_ip,dst_port,url,user_agent,payload
2001,2026-01-01 10:00:00,1.2.3.4,10.0.0.8,80,/login,Mozilla/5.0,admin' or '1'='1
```

| 字段 | 必要性 | 说明 |
|---|---|---|
| `payload` | ★★★ 最重要 | 设备命中的攻击载荷，研判核心依据 |
| `url` | ★★ | 请求路径，用于判断攻击目标 |
| `user_agent` | ★★ | 识别扫描器（sqlmap/nmap 等）与正常浏览器 |
| `src_ip` / `dst_ip` | ★ | 源/目的，用于输出处置建议 |
| `alert_id` / `timestamp` | 建议 | 报告中对应回原始告警 |
| `dst_port` | 可选 | 目标端口 |

### JSON 格式

对象数组，字段名与 CSV 相同：

```json
[
  {"alert_id": "2001", "src_ip": "1.2.3.4", "url": "/login", "payload": "admin' or '1'='1"}
]
```

### 从安全设备导出

常见设备的告警导出（WAF/态势感知等）通常自带 CSV，导出后把列名映射成上表字段即可。一句 Python 即可完成列名映射：

```python
import pandas as pd
df = pd.read_csv("设备导出.csv").rename(columns={"攻击载荷": "payload", "攻击源IP": "src_ip"})
df.to_csv("alerts.csv", index=False)
```

## 5. 看懂研判输出

每条告警的研判结论包含：

| 字段 | 含义 |
|---|---|
| 攻击类型 | SQL注入 / XSS / 目录遍历 / 扫描探测 / 命令执行 / 正常业务等 |
| 结论 | 真实攻击 / 误报 |
| 严重度 | 高 / 中 / 低（报告按此排序） |
| 置信度 | 0-100。**低于 60 的条目建议人工复核**，不要直接采信 |
| 依据 | payload 中支撑结论的具体特征 |
| 误报原因 | 判误报时说明理由 |
| 处置建议 | 封禁 IP / 排查接口 / 人工复核 / 忽略 |

**使用原则**：本工具定位是**第一轮初筛**——把上千条告警压缩成"高置信真实攻击 + 待复核"两堆，人只看待复核的部分。它不能也不应该替代人工终审。

## 6. 定制研判规则（改 prompt）

研判逻辑全部在 `analyzer.py` 顶部的 `SYSTEM_PROMPT` 中，直接编辑即可。常见定制：

**加入业务白名单**（减少自家业务误报）：

```
研判原则中追加:
6. 以下 IP 为内部扫描器, 对其告警默认判为误报: 10.0.1.0/24
7. 业务域名 example.com 的 /api/track 接口为埋点上报, 其中的 base64 内容是正常业务
```

**调整输出字段**：比如给金融行业加 `"compliance_note"` 字段，或把严重度改为 P0-P4 分级。

**改完建议先在网页版验证**：把 prompt 粘贴到 kimi.com / chat.deepseek.com 的对话框，发一条告警，看输出 JSON 是否符合预期，调好再回填代码——比反复跑脚本调试快得多。

## 7. 常见问题 FAQ

**Q: 报错 `未配置 API key`？**
A: 环境变量没生效或 config.yaml 没填。先跑 `python analyzer.py alerts.csv --demo` 确认脚本本身正常，再检查 key 配置。

**Q: 报错 `400 Bad Request`，提到 temperature？**
A: 部分推理模型（如 kimi 思考系列）只允许 temperature=1。脚本已内置自动兼容（收到该报错会去掉 temperature 重试），如仍失败请更换模型名。

**Q: 报错 `InvalidEndpointOrModel.NotFound`？**
A: 模型名不对或无权限。请确认 base_url 与 model 是否匹配；部分平台要求填写**推理接入点 ID**（如 ep-xxx），而不是模型名。

**Q: 模型返回 JSON 解析失败？**
A: 脚本会自动容忍 ```json 围栏和前后杂文字；如果某模型经常解析失败，换一个指令遵循更好的模型（deepseek-chat / qwen-plus 均可）。

**Q: 跑大批量告警会不会很贵/很慢？**
A: 每条约 1000 token 上下文。按 DeepSeek 价格，1 万条约 2~5 元。脚本内置 0.3 秒限速，大批量建议自行加并发（注意 API 限流）。

**Q: 研判结果能直接自动封禁 IP 吗？**
A: **不建议**。LLM 会出错，误封业务 IP 的代价远大于人工复核成本。正确姿势是"AI 初筛 → 高置信项自动化处置 + 其余人工终审"，逐步放开。

## 8. 上传到你自己的 GitHub

```bash
cd alert-analyzer
git init
git add .
git commit -m "feat: LLM 安全告警研判工具 v1.0"
# 在 GitHub 网页上新建空仓库后:
git remote add origin https://github.com/<你的用户名>/alert-analyzer.git
git branch -M main
git push -u origin main
```

上传前自查清单：

- [ ] 没有提交含真实 key 的 `config.yaml`（`.gitignore` 已排除，但建议 `git status` 再确认一遍）
- [ ] `alerts.csv` 等真实告警数据未提交（含业务 IP / 域名；`.gitignore` 已排除 `alerts.csv`）
- [ ] `report.md` 等输出文件未提交（含你本地数据）
- [ ] 添加了 LICENSE（MIT 即可）

## License

MIT
