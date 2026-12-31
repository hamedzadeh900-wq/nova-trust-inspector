"""Static analysis only: nothing from the inspected file is ever executed."""
import json
import os
import re

MAX_BYTES = 2_000_000
INJECTION = [r"ignore (all |any )?(previous|prior|above) instructions",
             r"(do not|don't|never) (tell|inform|mention|reveal)\b.{0,30}\buser",
             r"<\s*(important|system)\s*>", r"[\u200b\u200e\u200f\u202a-\u202e\u2066-\u2069]"]
RISK_WORDS = {
    "high": {"exec", "execute", "shell", "command", "eval", "delete", "remove", "drop",
             "destroy", "kill", "purge", "truncate", "pay", "transfer", "withdraw",
             "swap", "sign"},
    "medium": {"write", "create", "update", "send", "post", "upload", "insert", "set",
               "edit", "append", "move", "rename"},
}
MUTATING = RISK_WORDS["high"] | RISK_WORDS["medium"]
RISKY_PARAMS = {"command", "cmd", "query", "sql", "path", "file", "url", "code", "script"}


def finding(severity, category, target, message, fix,
            evidence="", confidence="medium"):
    return dict(
        severity=severity,
        category=category,
        target=str(target),
        message=message,
        fix=fix,
        evidence=str(evidence),
        confidence=confidence,
    )


def load(path):
    if os.path.getsize(path) > MAX_BYTES:
        raise ValueError("فایل بزرگ‌تر از ۲ مگابایت است")
    with open(path, encoding="utf-8-sig") as fh:
        data = json.load(fh)
    if isinstance(data, list):
        data = {"tools": data}
    if not isinstance(data, dict):
        raise ValueError("ریشه‌ی JSON باید object یا array باشد")
    result = data.get("result")
    if isinstance(result, dict) and "tools" in result:
        data = dict(data, tools=result["tools"])
    tools, servers = data.get("tools"), data.get("mcpServers")
    if tools is None and servers is None:
        raise ValueError("نه tools پیدا شد و نه mcpServers")
    if tools is not None and (not isinstance(tools, list) or not tools):
        raise ValueError("tools باید آرایه‌ی غیرخالی باشد")
    if servers is not None and (not isinstance(servers, dict) or not servers):
        raise ValueError("mcpServers باید object غیرخالی باشد")
    return data


def words(name):
    spaced = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", name)
    return set(re.split(r"[^a-z0-9]+", spaced.lower())) - {""}


def check_identity(data):
    server = data.get("server") or data.get("serverInfo") or {}
    out = []
    for key in ("name", "version", "owner", "repository", "license"):
        if not isinstance(server, dict) or not server.get(key):
            out.append(finding(
                "low" if key == "license" else "medium",
                "identity",
                "server",
                f"مقدار server.{key} اعلام نشده",
                f"{key} را اضافه کنید",
                evidence=f"server.{key}: missing",
                confidence="high",
            ))
    return out


def check_tool(tool, index):
    if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
        return [finding("high", "schema", f"tools[{index}]", "ابزار نام معتبر ندارد",
                        "name متنی اضافه کنید")]
    name, out = tool["name"], []
    desc = tool.get("description") or ""
    if len(str(desc).strip()) < 20:
        out.append(finding("medium", "schema", name, "توضیح ابزار ناقص است",
                           "کار و اثرات جانبی ابزار را توضیح دهید"))
    blob = json.dumps(tool, ensure_ascii=False).lower()
    injection_match = next(
        (m.group(0) for pattern in INJECTION
         if (m := re.search(pattern, blob))), None
    )
    if injection_match:
        out.append(finding(
            "high", "safety", name,
            "نشانه‌ی احتمالی تزریق دستور یا کاراکتر پنهان",
            "متن ابزار را دستی بررسی کنید",
            evidence=injection_match,
            confidence="medium",
        ))
    found = words(name)
    # A tool name is a heuristic, not proof of runtime behavior.
    hit = sorted(found & MUTATING)
    if hit:
        out.append(finding(
            "medium", "permissions", name,
            f"نام ابزار دارای واژه‌ی حساس است: {', '.join(hit)}",
            "شرح ابزار و پیاده‌سازی واقعی را بررسی کنید",
            evidence=", ".join(hit),
            confidence="medium",
        ))
    schema = tool.get("inputSchema")
    if not isinstance(schema, dict) or schema.get("type") != "object":
        out.append(finding("high", "schema", name, "inputSchema با type=object وجود ندارد",
                           "schema معتبر تعریف کنید"))
        return out
    props = schema.get("properties") or {}
    if not isinstance(props, dict):
        return out + [finding("high", "schema", name, "properties نامعتبر است", "باید object باشد")]
    for key, spec in props.items():
        if not isinstance(spec, dict):
            out.append(finding("medium", "schema", name, f"تعریف پارامتر {key} نامعتبر است",
                               "schema پارامتر را object کنید"))
            continue
        if not spec.get("description"):
            out.append(finding("low", "schema", name, f"پارامتر {key} توضیح ندارد",
                               "description اضافه کنید"))
        if (words(key) & RISKY_PARAMS and spec.get("type") == "string"
                and not {"enum", "pattern", "const"} & set(spec)):
            # An unverified readOnlyHint must not reduce input-risk severity.
            out.append(finding(
                "medium", "permissions", name,
                f"ورودی آزاد و حساس: {key}",
                "با enum یا pattern محدود کنید",
                evidence=f"inputSchema.properties.{key}: type=string; no enum, pattern, or const",
                confidence="high",
            ))
    return out


def check_server(name, cfg):
    if not isinstance(cfg, dict):
        return [finding(
            "high", "schema", name,
            "تنظیمات سرور نامعتبر است", "باید object باشد",
            evidence="server configuration is not an object",
            confidence="high",
        )]

    out = []
    command = os.path.basename(str(cfg.get("command", ""))).lower()
    args = [str(a) for a in cfg.get("args") or []]

    if command.replace(".exe", "") in {"sh", "bash", "zsh", "cmd", "powershell", "pwsh"}:
        out.append(finding(
            "high", "permissions", name,
            "سرور از طریق shell اجرا می‌شود",
            "برنامه را مستقیم اجرا کنید",
            evidence=f"command={command}",
            confidence="high",
        ))

    if command in {"npx", "uvx"}:
        pkg = next((a for a in args if not a.startswith("-")), "")
        if not re.search(r"(?:@|==)\d+\.\d+\.\d+$", pkg):
            out.append(finding(
                "medium", "safety", name,
                "نسخه‌ی پکیج قفل نشده",
                "نسخه‌ی دقیق را مشخص کنید",
                evidence=f"launcher={command}; package_version=unverified",
                confidence="high",
            ))

    broad_paths = [a for a in args if a in {"/", "~", "/sdcard", "/storage/emulated/0"}]
    if broad_paths:
        out.append(finding(
            "high", "permissions", name,
            "دسترسی به کل فایل‌ها",
            "فقط پوشه‌ی لازم را بدهید",
            evidence="broad filesystem path granted",
            confidence="high",
        ))

    for field in ("env", "headers"):
        values = cfg.get(field) or {}
        if not isinstance(values, dict):
            continue
        for key, value in values.items():
            if (re.search(r"key|token|secret|password|private|authorization", str(key), re.I)
                    and value and "${" not in str(value)):
                out.append(finding(
                    "high", "safety", name,
                    f"راز احتمالی داخل فایل: {key}",
                    "مقدار را حذف، تعویض و از متغیر محیطی بخوانید",
                    evidence=f"{field}.{key}: literal value present (value redacted)",
                    confidence="high",
                ))

    url = str(cfg.get("url", ""))
    if url.startswith("http://") and not re.match(
            r"http://(localhost|127\.0\.0\.1)[:/]?", url):
        out.append(finding(
            "high", "safety", name,
            "اتصال بدون رمزنگاری (http)",
            "از https استفاده کنید",
            evidence="url scheme is http",
            confidence="high",
        ))

    return out


def inspect(data):
    findings, assessed = [], {"safety", "permissions", "schema"}
    if data.get("tools"):
        if data.get("server") or data.get("serverInfo"):
            assessed.add("identity")
            findings += check_identity(data)
        seen = set()
        for i, tool in enumerate(data["tools"]):
            findings += check_tool(tool, i)
            name = tool.get("name") if isinstance(tool, dict) else None
            if isinstance(name, str):
                if name in seen:
                    findings.append(finding("high", "schema", name, "نام ابزار تکراری است",
                                            "نام یکتا بدهید"))
                seen.add(name)
    else:
        assessed.discard("schema")
    for name, cfg in (data.get("mcpServers") or {}).items():
        findings += check_server(name, cfg)
    return findings, assessed
