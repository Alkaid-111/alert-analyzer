#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
alert-analyzer —— 基于 LLM 的安全告警研判小工具

用法:
    python analyzer.py alerts.csv            # 研判 CSV 告警
    python analyzer.py alerts.json           # 研判 JSON 告警
    python analyzer.py alerts.csv --demo     # 演示模式(不调 API, 用内置假模型)
    python analyzer.py alerts.csv -o report.md   # 输出到 markdown 报告

依赖:
    pip install requests
"""

import argparse
import csv
import json
import os
import sys
import time
from datetime import datetime

try:
    import requests
except ImportError:
    requests = None  # demo 模式不需要 requests

# Windows 控制台默认 GBK, 强制 UTF-8 避免中文乱码
if sys.platform == "win32":
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")

# --------------------------------------------------------------------------
# 配置: 支持环境变量或 config.yaml (无需额外 yaml 库, 直接读简单 key: value)
# --------------------------------------------------------------------------


def load_config(path="config.yaml"):
    """读取极简 key: value 配置文件, 环境变量优先于文件"""
    cfg = {}
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or ":" not in line:
                    continue
                k, v = line.split(":", 1)
                cfg[k.strip()] = v.strip()
    # 环境变量覆盖配置文件
    cfg["api_key"] = os.environ.get("LLM_API_KEY", cfg.get("api_key", ""))
    cfg["base_url"] = os.environ.get(
        "LLM_BASE_URL", cfg.get("base_url", "https://api.deepseek.com/v1")
    )
    cfg["model"] = os.environ.get("LLM_MODEL", cfg.get("model", "deepseek-chat"))
    return cfg


# --------------------------------------------------------------------------
# 研判提示词 —— 这个工具的核心价值, 可按自己的研判规范修改
# --------------------------------------------------------------------------

SYSTEM_PROMPT = """你是一名资深安全运营中心(SOC)告警研判分析师, 负责对安全设备产生的原始告警进行研判。

你的任务是针对每条告警输出严格的 JSON 研判结论, JSON 必须包含以下字段:
{
  "alert_id": "告警编号, 原样返回",
  "attack_type": "攻击类型, 如 SQL注入/XSS/暴力破解/目录遍历/命令执行/扫描探测/正常业务/其他",
  "is_true_attack": true 或 false (是否真实攻击, 扫描探测算 true),
  "severity": "高/中/低",
  "confidence": 0-100 的整数 (置信度),
  "evidence": "研判依据, 说明 payload 中哪些特征支撑了你的结论, 100字以内",
  "false_positive_reason": "如果判断为误报, 说明为什么; 真实攻击则填空字符串",
  "recommended_action": "建议处置动作, 如 封禁源IP/检查目标接口/忽略/人工复核"
}

研判原则:
1. 严格基于告警本身的 payload、URL、User-Agent、请求频率等特征判断, 不要臆测
2. 常见误报特征要识别: 如 UA 是正常浏览器的 HTML 标签误触、业务参数中合法的 < > 符号、内网扫描器对自身资产的巡检
3. 拼写变形、编码混淆(如 union%20select、双写、大小写混杂)通常是真实攻击且意图明显
4. 单条告警信息不足以定论时, confidence 不要超过 60, 并建议人工复核
5. 只输出 JSON, 不要输出任何其他文字
"""


def build_user_prompt(alert):
    """把单条告警拼成发给模型的消息"""
    lines = [f"{k}: {v}" for k, v in alert.items() if v]
    return "请研判以下安全告警:\n" + "\n".join(lines)


# --------------------------------------------------------------------------
# LLM 调用 (OpenAI 兼容格式: DeepSeek/通义/Kimi/OpenAI 均适用)
# --------------------------------------------------------------------------


def call_llm(cfg, prompt, max_retries=2):
    url = cfg["base_url"].rstrip("/") + "/chat/completions"
    headers = {
        "Authorization": f"Bearer {cfg['api_key']}",
        "Content-Type": "application/json",
    }
    payload = {
        "model": cfg["model"],
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.1,  # 研判需要稳定输出, 温度调低
    }
    for attempt in range(max_retries + 1):
        try:
            resp = requests.post(url, headers=headers, json=payload, timeout=60)
            # 部分推理模型(如 kimi-thinking)只允许 temperature=1
            if resp.status_code == 400 and "temperature" in resp.text:
                payload.pop("temperature", None)
                continue
            resp.raise_for_status()
            content = resp.json()["choices"][0]["message"]["content"]
            return extract_json(content)
        except json.JSONDecodeError:
            # 模型偶尔会在 JSON 外面包 ```json 围栏, 重试一次让模型修正
            if attempt < max_retries:
                continue
            return {"error": "模型返回内容无法解析为 JSON"}
        except Exception as e:
            if attempt < max_retries:
                time.sleep(2 * (attempt + 1))
                continue
            return {"error": f"API 调用失败: {e}"}
    return {"error": "API 调用失败: 重试耗尽"}


def extract_json(text):
    """从模型返回中提取 JSON (容忍 ```json 围栏和前后杂文字)"""
    text = text.strip()
    if text.startswith("```"):
        text = text.split("```")[1]
        if text.startswith("json"):
            text = text[4:]
    start = text.find("{")
    end = text.rfind("}")
    if start == -1 or end == -1:
        raise json.JSONDecodeError("no json object", text, 0)
    return json.loads(text[start : end + 1])


# --------------------------------------------------------------------------
# 演示模式: 不调 API, 用规则模拟研判, 让没有 key 的人也能跑通流程
# --------------------------------------------------------------------------


def demo_judge(alert):
    ua = str(alert.get("user_agent", ""))
    payload = str(alert.get("payload", "")) + str(alert.get("url", ""))
    low = payload.lower()

    result = {
        "alert_id": alert.get("alert_id", "?"),
        "attack_type": "其他",
        "is_true_attack": False,
        "severity": "低",
        "confidence": 50,
        "evidence": "",
        "false_positive_reason": "",
        "recommended_action": "人工复核",
    }

    sqli_marks = [
        "union select",
        "union%20select",
        "or 1=1",
        "or'1'='1",
        "sleep(",
        "information_schema",
        "order by",
    ]
    if any(m in low for m in sqli_marks):
        result.update(
            attack_type="SQL注入",
            is_true_attack=True,
            severity="高",
            confidence=90,
            evidence="payload 包含典型注入特征(union select / 1=1 / information_schema), 属自动化注入行为",
            recommended_action="封禁源IP, 排查目标接口是否存在注入",
        )
    elif "<script" in low or "onerror" in low:
        result.update(
            attack_type="XSS",
            is_true_attack=True,
            severity="中",
            confidence=85,
            evidence="payload 包含 <script> 或事件型 XSS 特征",
            recommended_action="检查目标站点输出编码, 封禁源IP",
        )
    elif any(m in low for m in ["/etc/passwd", "win.ini", "../", "..\\"]):
        result.update(
            attack_type="目录遍历",
            is_true_attack=True,
            severity="高",
            confidence=88,
            evidence="尝试读取系统敏感文件",
            recommended_action="封禁源IP, 检查Web服务器日志确认是否读取成功",
        )
    elif "sqlmap" in ua.lower() or "nmap" in ua.lower() or "nikto" in ua.lower():
        result.update(
            attack_type="扫描探测",
            is_true_attack=True,
            severity="中",
            confidence=95,
            evidence=f"User-Agent 暴露自动化扫描工具: {ua}",
            recommended_action="封禁源IP",
        )
    elif ua.startswith("Mozilla") and not payload.strip():
        result.update(
            attack_type="正常业务",
            is_true_attack=False,
            severity="低",
            confidence=70,
            false_positive_reason="正常浏览器 UA 且无攻击 payload, 疑似页面内容误触发规则",
            recommended_action="忽略",
        )
    else:
        result.update(
            evidence="特征不明显, 无法自动定论", recommended_action="人工复核"
        )

    return result


# --------------------------------------------------------------------------
# 告警读取: 支持 CSV 和 JSON
# --------------------------------------------------------------------------


def load_alerts(path):
    with open(path, "r", encoding="utf-8") as f:
        if path.lower().endswith(".json"):
            data = json.load(f)
            return data if isinstance(data, list) else [data]
        return list(csv.DictReader(f))


SEVERITY_ORDER = {"高": 3, "中": 2, "低": 1}


def print_report(results):
    """按严重程度排序, 控制台输出研判报告"""
    results.sort(
        key=lambda r: SEVERITY_ORDER.get(str(r.get("severity")), 0), reverse=True
    )

    true_cnt = sum(1 for r in results if r.get("is_true_attack") is True)
    print("\n" + "=" * 70)
    print(
        f"告警研判报告  |  共 {len(results)} 条 | 真实攻击 {true_cnt} 条 | "
        f"待复核 {sum(1 for r in results if 0 < r.get('confidence', 0) < 60)} 条"
    )
    print("=" * 70)
    for r in results:
        flag = (
            "!!"
            if r.get("severity") == "高"
            else " >"
            if r.get("severity") == "中"
            else "  "
        )
        print(
            f"\n[{flag} {r.get('severity', '?')}|置信{r.get('confidence', '?')}%] "
            f"告警 {r.get('alert_id', '?')}  {r.get('attack_type', '?')}"
        )
        if r.get("evidence"):
            print(f"    依据: {r['evidence']}")
        if r.get("false_positive_reason"):
            print(f"    误报原因: {r['false_positive_reason']}")
        print(f"    建议: {r.get('recommended_action', '-')}")
        if r.get("error"):
            print(f"    [错误] {r['error']}")
    print("\n" + "=" * 70)


def save_markdown(results, path):
    results.sort(
        key=lambda r: SEVERITY_ORDER.get(str(r.get("severity")), 0), reverse=True
    )
    with open(path, "w", encoding="utf-8") as f:
        f.write(f"# 告警研判报告\n\n生成时间: {datetime.now():%Y-%m-%d %H:%M:%S}\n\n")
        f.write(f"- 告警总数: {len(results)}\n")
        f.write(
            f"- 真实攻击: {sum(1 for r in results if r.get('is_true_attack') is True)}\n\n"
        )
        f.write("| 告警ID | 攻击类型 | 结论 | 严重度 | 置信度 | 建议 |\n")
        f.write("|---|---|---|---|---|---|\n")
        for r in results:
            concl = (
                "真实攻击"
                if r.get("is_true_attack")
                else "误报"
                if r.get("is_true_attack") is False
                else "?"
            )
            f.write(
                f"| {r.get('alert_id', '')} | {r.get('attack_type', '')} | {concl} | "
                f"{r.get('severity', '')} | {r.get('confidence', '')}% | {r.get('recommended_action', '')} |\n"
            )
        f.write("\n## 详细依据\n\n")
        for r in results:
            f.write(f"### 告警 {r.get('alert_id', '')}\n\n")
            f.write(f"- 依据: {r.get('evidence') or r.get('error', '-')}\n")
            if r.get("false_positive_reason"):
                f.write(f"- 误报原因: {r['false_positive_reason']}\n")
            f.write(f"- 处置建议: {r.get('recommended_action', '-')}\n\n")
    print(f"[+] 报告已保存: {path}")


# --------------------------------------------------------------------------


def main():
    ap = argparse.ArgumentParser(description="基于 LLM 的安全告警研判工具")
    ap.add_argument("alerts", help="告警文件路径 (CSV 或 JSON)")
    ap.add_argument(
        "--demo", action="store_true", help="演示模式: 不调用 API, 用内置规则模拟"
    )
    ap.add_argument("-o", "--output", help="输出 Markdown 报告路径")
    ap.add_argument(
        "--config", default="config.yaml", help="配置文件路径 (默认 config.yaml)"
    )
    args = ap.parse_args()

    if not os.path.exists(args.alerts):
        sys.exit(f"[!] 告警文件不存在: {args.alerts}")
    alerts = load_alerts(args.alerts)
    print(f"[+] 读取 {len(alerts)} 条告警")

    cfg = load_config(args.config)
    results = []

    if args.demo:
        print("[*] 演示模式: 使用内置模拟研判, 不调用 API")
        for a in alerts:
            results.append(demo_judge(a))
    else:
        if not cfg.get("api_key"):
            sys.exit(
                "[!] 未配置 API key。请设置环境变量 LLM_API_KEY 或填写 config.yaml,\n"
                "    或使用 --demo 模式先体验流程。"
            )
        if requests is None:
            sys.exit("[!] 缺少 requests 库: pip install requests")
        for i, a in enumerate(alerts, 1):
            print(f"[*] 研判 {i}/{len(alerts)}: 告警 {a.get('alert_id', '?')} ...")
            results.append(call_llm(cfg, build_user_prompt(a)))
            time.sleep(0.3)  # 简单限速, 避免触发 API 限流

    print_report(results)
    if args.output:
        save_markdown(results, args.output)


if __name__ == "__main__":
    main()
