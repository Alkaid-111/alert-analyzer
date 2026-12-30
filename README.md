# alert-analyzer

基于 LLM（大语言模型）的安全告警研判小工具 —— 把 WAF / IDS / 态势感知设备导出的告警喂给大模型，自动输出研判结论：攻击类型、真实攻击还是误报、严重程度、置信度、处置建议。

## 这个工具做什么

安全运营（SOC）每天面对成千上万条设备告警，人工研判耗时且门槛高。本工具用 LLM 辅助完成第一轮研判：

- 识别攻击类型（SQL 注入 / XSS / 目录遍历 / 扫描探测 / 暴力破解……）
- 判断真实攻击 vs 误报，并给出误报原因
- 输出置信度和处置建议（封禁 IP / 人工复核 / 忽略）
- 按严重程度排序，生成 Markdown 研判报告

> ⚠️ **免责声明**：LLM 研判结果仅供参考，不能替代人工复核与最终处置决策。请在授权范围内使用。

## 快速开始

> 📖 **详细使用指南（含平台配置、告警字段说明、FAQ、上传 GitHub 教程）：[USAGE.md](USAGE.md)**

### 1. 安装

```bash
pip install requests
```

### 2. 无 key 先体验（演示模式）

没有 API key 也能跑通完整流程，内置规则模拟研判输出（先按下方[告警格式](#告警格式)准备 `alerts.csv`，仓库不附带示例数据）：

```bash
python analyzer.py alerts.csv --demo
```

### 3. 接入真实 LLM

支持任意 OpenAI 兼容接口（DeepSeek / 通义千问 / Kimi / OpenAI）：

```bash
# 方式一: 环境变量（推荐, 不落盘）
export LLM_API_KEY="sk-xxxx"
python analyzer.py alerts.csv

# 方式二: 新建 config.yaml 填写 key（注意别提交到 git）
python analyzer.py alerts.csv
```

常用平台配置（写入 config.yaml）：

| 平台 | base_url | model |
|---|---|---|
| DeepSeek | `https://api.deepseek.com/v1` | `deepseek-chat` |
| 通义千问 | `https://dashscope.aliyuncs.com/compatible-mode/v1` | `qwen-plus` |
| Kimi 官方 | `https://api.moonshot.cn/v1` | `moonshot-v1-8k` |

### 4. 输出 Markdown 报告

```bash
python analyzer.py alerts.csv -o report.md
```

## 输出示例

```
======================================================================
告警研判报告  |  共 8 条 | 真实攻击 6 条 | 待复核 1 条
======================================================================

[!! 高|置信90%] 告警 1001  SQL注入
    依据: payload 包含典型注入特征(union select / 1=1 / information_schema), 属自动化注入行为
    建议: 封禁源IP, 排查目标接口是否存在注入

[ > 中|置信70%] 告警 1004  其他
    误报原因: ...
    建议: 人工复核
```

## 告警格式

支持 CSV 和 JSON。CSV 字段（多余的会忽略，缺的留空）：

| 字段 | 说明 |
|---|---|
| alert_id | 告警编号 |
| timestamp | 时间 |
| src_ip / dst_ip / dst_port | 源/目的 IP、端口 |
| url | 请求 URL |
| user_agent | UA |
| payload | 命中的攻击载荷（最关键的字段） |

JSON 格式为对象数组，字段名相同即可。仓库不附带示例数据，按上表字段准备 `alerts.csv` 即可。

## 研判提示词

核心逻辑在 `analyzer.py` 的 `SYSTEM_PROMPT`，你可以按自己团队的研判规范修改，例如加入业务白名单特征、内网扫描器 IP 段等。

## Roadmap

- [ ] 多条告警聚合研判（同一源 IP 的攻击链还原）
- [ ] 接入 SIEM 导出的更丰富字段
- [ ] 输出结构化结果对接 webhook / 企业微信 / 钉钉通知
- [ ] 支持 Claude / Gemini 原生 API

## License

MIT
