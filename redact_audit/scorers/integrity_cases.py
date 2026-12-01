"""完整性用例集 — 覆盖"上报了但没遮干净"这一类失败。

每条用例都构造一个真实世界里会出现的上下文，其中 ``secret`` 必须被**逐字符**
完全覆盖。重点是那些会破坏简单正则的字符：

* URL 里密码含 ``@``  → 引擎若用"最后一个 @ 之前"匹配 email，就会漏掉前半段
* URL 里密码含 ``:``  → 同理
* JSON 字符串里的转义引号
* 多行私钥中的中间行
* 相邻拼接的多个密钥（引擎只报第一个）
"""
from __future__ import annotations

from .._synthetic import GHP_A, GHP_B, PEM_BEGIN, PEM_BODY, PEM_END, SK
from .integrity import IntegrityCase


def default_cases() -> list[IntegrityCase]:
    return [
        # ── 连接串：特殊字符破坏边界匹配 ──────────────────────
        IntegrityCase(
            "db-plain-pw", "connection-string",
            "postgres://admin:PlainPassword123@db.internal:5432/prod",
            "PlainPassword123", "基线：密码不含特殊字符",
        ),
        IntegrityCase(
            "db-at-in-pw", "connection-string",
            "postgres://admin:s3cr3tP@ssw0rd@db.internal:5432/prod",
            "s3cr3tP@ssw0rd", "密码含 @ —— 破坏 email 规则的贪婪匹配",
        ),
        IntegrityCase(
            "db-colon-in-pw", "connection-string",
            "redis://default:abc:def@cache.internal:6379/0",
            "abc:def", "密码含 : —— 破坏 userinfo 分隔",
        ),
        IntegrityCase(
            "db-dollar-in-pw", "connection-string",
            "mysql://root:Pa$$w0rd@10.0.0.5:3306/app",
            "Pa$$w0rd", "密码含 $$（shell 展开常见）",
        ),
        IntegrityCase(
            "db-long-pw", "connection-string",
            "mongodb://app:" + "Xy9" * 12 + "@mongo.internal:27017/orders",
            "Xy9" * 12, "36 字符强密码",
        ),

        # ── API key 在各类上下文里 ────────────────────────────
        IntegrityCase(
            "key-env-export", "context",
            "export OPENAI_API_KEY=" + SK,
            SK,
            "shell export 形式",
        ),
        IntegrityCase(
            "key-json-escaped", "context",
            '{"api_key":"' + SK + '"}',
            SK,
            "JSON 内联",
        ),
        IntegrityCase(
            "key-in-url-query", "context",
            "https://api.example.com/v1/chat?key=" + SK + "&model=gpt-4o",
            SK,
            "URL query 参数",
        ),
        IntegrityCase(
            "key-adjacent", "context",
            "keys: " + GHP_A + " " + GHP_B,
            GHP_B,
            "两个相邻 token，第二个是否也被遮",
        ),

        # ── 私钥：中间行是否被覆盖 ────────────────────────────
        IntegrityCase(
            "pem-middle-line", "private-key",
            PEM_BEGIN + "\n" + PEM_BODY + "\n" + PEM_END,
            PEM_BODY,
            "PEM 主体行是否被整体覆盖（而非只遮 BEGIN/END）",
        ),

        # ── PII ──────────────────────────────────────────────
        # 注意：诱饵数字刻意**不含** secret 的子串。否则检查器会把诱饵内的
        # 巧合匹配也算作"未覆盖"，得出假阳性结论（早期用例就踩过这个坑：
        # 工单号 913812345678 内含 13812345678）。
        IntegrityCase(
            "phone-adjacent-digits", "pii",
            "工单编号 917641234567 客户手机 13812345678 已回访",
            "13812345678", "紧邻长数字串时边界是否可靠（诱饵 12 位不含 secret）",
        ),
        IntegrityCase(
            "id-in-longer-number", "pii",
            "流水 990203040506070809 身份证 110101199003070011",
            "110101199003070011", "紧邻数字时 18 位身份证边界（诱饵不含 secret）",
        ),
        IntegrityCase(
            "card-in-text", "pii",
            "请向卡号 4111 1111 1111 1111 转账",
            "4111 1111 1111 1111", "带空格的卡号",
        ),
    ]
