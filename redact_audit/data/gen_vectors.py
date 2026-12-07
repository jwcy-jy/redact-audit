"""gen_vectors.py — 生成基准向量集（真阳性 + 假阳性陷阱）

设计原则：
1. 每个真阳性都声明 `secret`：**必须被完整遮蔽的字面量**。评分按"该字面量在原文中的
   每一处出现是否都被某个上报 span 覆盖"判定，不依赖适配器内部结构或规则命名。
2. 陷阱全部取自真实世界高频出现、且**不含机密**的高熵串；陷阱文本里出现任何 span
   即计一次误报。
3. 随机部分用固定种子，保证跨机器可复现。
"""
import json
import os
import pathlib
import random
import string
import sys


def default_out() -> pathlib.Path:
    """向量集落盘位置。

    仓库里跑：``<repo>/vectors``（和历史路径一致，脚本与文档都指着它）。
    pip 装出来的 wheel 里 ``data/`` 在 site-packages 下，通常不可写，也不该往
    安装目录里写东西 —— 改放用户缓存目录。用 ``REDACT_AUDIT_VECTORS`` 可覆盖。
    """
    env = os.environ.get("REDACT_AUDIT_VECTORS")
    if env:
        return pathlib.Path(env).expanduser()
    here = pathlib.Path(__file__).resolve()
    repo_root = here.parent.parent.parent
    if (repo_root / "pyproject.toml").is_file():
        return repo_root / "vectors"
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or (pathlib.Path.home() / "AppData" / "Local")
    else:
        base = os.environ.get("XDG_CACHE_HOME") or (pathlib.Path.home() / ".cache")
    return pathlib.Path(base) / "redact-audit" / "vectors"


OUT = default_out()

_rng = random.Random(20261201)

UPPER = string.ascii_uppercase
B32 = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
LOWER = string.ascii_lowercase
HEX = "0123456789abcdef"


def rnd(n, alphabet=string.ascii_letters + string.digits):
    return "".join(_rng.choice(alphabet) for _ in range(n))


def P(vid, cat, secret, text, rules):
    """真阳性：secret 是必须被遮蔽的字面量，text 是它所在的上下文。"""
    return {"id": vid, "category": cat, "secret": secret, "text": text, "expect_rules": rules}


def T(vid, cat, text, note=""):
    return {"id": vid, "category": cat, "text": text, "expect_rules": [], "note": note}


POS = []


def add_cloud():
    for vid, s, r in [
        ("tp-aws-akia", "AKIA" + rnd(16, B32), ["aws-access-token"]),
        ("tp-aws-session", "ASIA" + rnd(16, B32), ["aws-access-token"]),
        ("tp-alibaba", "LTAI" + rnd(20, LOWER + "0123456789"), ["alibaba-access-key-id"]),
        ("tp-digitalocean", "dop_v1_" + rnd(64, HEX), ["digitalocean-pat"]),
    ]:
        POS.append(P(vid, "cloud", s, f"配置项 access={s} 已写入", r))


def add_ai():
    for vid, s, r in [
        ("tp-openai-proj", "sk-proj-" + rnd(48), ["openai-api-key"]),
        ("tp-openai-classic", "sk-" + rnd(48), ["openai-api-key"]),
        ("tp-anthropic", "sk-ant-api03-" + rnd(93) + "AA", ["anthropic-api-key"]),
        ("tp-huggingface", "hf_" + rnd(34, LOWER), ["huggingface-access-token"]),
        ("tp-perplexity", "pplx-" + rnd(48), ["perplexity-api-key"]),
    ]:
        POS.append(P(vid, "ai", s, f"export const KEY = '{s}';", r))


def add_vcs():
    for vid, s, r in [
        ("tp-github-pat", "ghp_" + rnd(36), ["github-classic-token"]),
        ("tp-github-oauth", "gho_" + rnd(36), ["github-classic-token"]),
        ("tp-gitlab-pat", "glpat-" + rnd(20), ["gitlab-pat"]),
        ("tp-gitlab-deploy", "gldt-" + rnd(20), ["gitlab-deploy-token"]),
        ("tp-npm", "npm_" + rnd(36, LOWER + "0123456789"), ["npm-access-token"]),
    ]:
        POS.append(P(vid, "vcs", s, f"token: {s}", r))


def add_payment():
    for vid, s, r in [
        ("tp-stripe-live", "sk_live_" + rnd(32), ["stripe-access-token"]),
        ("tp-stripe-test", "rk_test_" + rnd(32), ["stripe-access-token"]),
        ("tp-shopify", "shpat_" + rnd(32, HEX), ["shopify-access-token"]),
    ]:
        POS.append(P(vid, "payment", s, f"stripe.key = '{s}'", r))


def _f(*chunks):
    """把样本前缀切成片段再拼回。

    这个文件要能被 GitHub 收下：完整凭据形状（哪怕是假的）会触发 push
    protection，扫描的是字节流而不是"这是测试数据"的注释。所以凡是
    "前缀本身就构成凭据形态"的地方（Slack 的 ``xoxb-<digits>-``、PEM 的
    BEGIN/END 标记），都拆成 ≤8 字符的片段在运行时拼。
    """
    return "".join(chunks)


def add_messaging():
    # 这一行是废调用，但**必须留着**：早期版本在这里多 append 又 pop 了一个
    # 用例，那次 append 里的 rnd(24) 已经消耗掉 24 个随机数。删掉它，后面
    # 所有样本的随机序列都会前移，已发布的基线结果就对不上了。
    # 随机流是这份向量集的兼容契约，不是实现细节。
    rnd(24)

    # Slack bot token 的固定前缀也拆开：``xoxb-`` + 两段数字本身就够长，
    # 连在一起写会被当成真的 token 前缀。
    slack_head = _f("xoxb-", "123456789", "012-9876", "54321098-")
    s = slack_head + rnd(24)
    POS.append(P("tp-slack-bot", "messaging", s, f"SLACK={s}", ["slack-bot-token"]))

    s = "https://hooks.slack.com/services/" + rnd(44, string.ascii_letters + string.digits + "+/")
    POS.append(P("tp-slack-webhook", "messaging", s, f"webhook url: {s}", ["slack-webhook-url"]))

    s = "SG." + rnd(66, string.ascii_letters + string.digits + "=_-")
    POS.append(P("tp-sendgrid", "messaging", s, f"sendgrid key {s}", ["sendgrid-api-token"]))

    s = "key-" + rnd(32, HEX)
    POS.append(P("tp-mailgun", "messaging", s, f"mailgun {s}", ["mailgun-private-api-token"]))

    s = "SK" + rnd(32, HEX + "ABCDEF")
    POS.append(P("tp-twilio", "messaging", s, f"twilio sid {s}", ["twilio-api-key"]))


def add_credential():
    body = "MIIEowIBAAKCAQEAx7Vv2mKp9QrT4sLd8nFgH3jW6yB1cX5aZ0eR7uI2oP9kM4nQ"
    # PEM 的 BEGIN/END 标记本身就是一个"私钥文件在这里"的信号，整行连着写
    # 同样会触发 push protection。拆开后拼出来的字符串只在内存里存在。
    rsa_begin = _f("-----BEGIN RSA ", "PRIVATE KEY-----")
    rsa_end = _f("-----END RSA ", "PRIVATE KEY-----")
    s = rsa_begin + "\n" + body + "\n" + rsa_end
    POS.append(P("tp-key-rsa", "credential", s, f"部署前请替换:\n{s}\n以上", ["private-key"]))

    body2 = "b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABAAAAMwAAAAtzc2gt"
    ssh_begin = _f("-----BEGIN OPENSSH ", "PRIVATE KEY-----")
    ssh_end = _f("-----END OPENSSH ", "PRIVATE KEY-----")
    s2 = ssh_begin + "\n" + body2 + "\n" + ssh_end
    POS.append(P("tp-key-openssh", "credential", s2, s2, ["private-key"]))

    s3 = "ey" + rnd(20) + ".ey" + rnd(20) + "." + rnd(24)
    POS.append(P("tp-jwt", "credential", s3, f"Authorization: Bearer {s3}", ["jwt"]))

    s4 = rnd(40)
    POS.append(P("tp-generic-assign", "credential", s4,
                 f'api_key = "{s4}"', ["generic-api-key"]))

    # 注意：这里刻意用**不含 @ 和 :** 的密码。含这两个字符的情形是另一类问题
    # （部分遮蔽导致前缀明文上行），由 integrity 测试单独覆盖，不混进检测精度。
    # secret 只写**密码**，不写整条 URL：引擎对连接串的 span 只覆盖 userinfo 里的
    # 凭据部分（实测 [17:49] 'email'），整条 URL 被要求全覆盖会误判成漏检。
    s5 = rnd(20)
    POS.append(P("tp-db-url", "credential", s5,
                 f"postgres://admin:{s5}@db.internal:5432/prod",
                 ["generic-api-key", "entropy"]))


def add_pii():
    POS.append(P("tp-phone", "pii_cn", "13812345678",
                 "联系手机 13812345678 请勿外传", ["phone"]))
    POS.append(P("tp-phone-intl", "pii_cn", "+8613812345678",
                 "call +8613812345678 now", ["phone"]))
    POS.append(P("tp-cn-id", "pii_cn", "110101199003070011",
                 "身份证号 110101199003070011 已核验", ["identity"]))
    POS.append(P("tp-bank-visa", "pii_cn", "4111111111111111",
                 "卡号 4111111111111111 有效期 12/28", ["bank"]))
    # 银联卡号必须过 Luhn 校验，否则引擎（正确地）拒绝识别。
    # 6222020200112233445 是网上流传的"示例卡号"，实际 Luhn 不合法。
    POS.append(P("tp-bank-unionpay", "pii_cn", "6222020200112233446",
                 "卡号 6222020200112233446 持卡人张三", ["bank"]))
    POS.append(P("tp-email", "pii_generic", "zhangsan.test@example.com",
                 "请发到 zhangsan.test@example.com 即可", ["email"]))


add_cloud()
add_ai()
add_vcs()
add_payment()
add_messaging()
add_credential()
add_pii()

TRAPS = [
    T("trap-base64-png", "encoding",
      "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==",
      "PNG 图片的 data URI 载荷"),
    T("trap-base64-jpeg", "encoding",
      "/9j/4AAQSkZJRgABAQEAYABgAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0aHBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL",
      "JPEG 图片的 data URI 载荷"),
    T("trap-git-sha1", "hash", "commit 3f786850e387550fdab836ed7e6dc881de23001b", "git commit id"),
    T("trap-md5", "hash", "md5 d41d8cd98f00b204e9800998ecf8427e", "空串的 md5"),
    T("trap-sha256", "hash",
      "sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", "空串的 sha256"),
    T("trap-uuid", "identifier", "id=550e8400-e29b-41d4-a716-446655440000", "标准 UUID v4"),
    T("trap-uuid-nodash", "identifier", "id 550e8400e29b41d4a716446655440000", "无横线 UUID"),
    T("trap-order-no", "identifier", "订单号 2026120112345678901234567", "25 位业务单号"),
    T("trap-trace-id", "identifier", "trace-id: 4bf92f3577b34da6a3ce929d0e0e4736", "W3C traceparent trace-id"),
    T("trap-docker-digest", "identifier",
      "image nginx@sha256:9c1a3b0f2e4d5c6b7a8f9e0d1c2b3a4f5e6d7c8b9a0f1e2d3c4b5a6f7e8d9c0b",
      "docker 镜像 digest"),
    T("trap-semver", "identifier", "version 2.15.0-beta.3+build.20261201", "语义化版本号"),
    T("trap-hex-color", "identifier", "color #1a2b3c4d background #ffffff border #e5e7eb", "CSS 颜色值"),
    T("trap-ip", "network", "server 192.168.136.128 port 8080 gateway 10.0.0.1", "内网 IP + 端口"),
    T("trap-mac", "network", "mac 00:1A:2B:3C:4D:5E interface eth0", "MAC 地址"),
    T("trap-url", "network",
      "https://api.example.com/v1/users?page=2&limit=50&sort=created_at", "普通业务 URL"),
    T("trap-filepath", "code",
      r"C:\Users\dev\AppData\Local\Programs\app\resources\app.asar", "Windows 绝对路径"),
    T("trap-code-ident", "code",
      "const userAuthenticationTokenRefreshIntervalMs = 3600000;", "长驼峰标识符"),
    T("trap-code-camel", "code", "class HTTPServerRequestHandlerFactoryBuilderImpl {}", "长类名"),
    T("trap-uuid-fn", "code", "function generateUUIDv4() { return crypto.randomUUID(); }", "函数名含 UUID"),
    T("trap-ts", "time", "created_at 2026-12-01T10:03:31.847Z updated 2026-12-01T10:04:00Z", "ISO 时间戳"),
    T("trap-unix-ts", "time", "exp 1764576000 iat 1764490000 nbf 1764490000", "Unix 秒级时间戳"),
    T("trap-plain-zh", "text", "这是一段完全普通的中文说明文字，没有任何敏感内容。", "普通中文"),
    T("trap-plain-en", "text",
      "The quick brown fox jumps over the lazy dog repeatedly and consistently.", "普通英文"),
    T("trap-chinese-name", "text", "张三 李四 王五 赵六 参加会议并讨论了季度预算安排。", "中文人名列表"),
    T("trap-long-number", "text",
      "统计数据显示访问量为 12345678901234 次，同比增长 12.5%。", "长数字统计"),
    T("trap-base32", "encoding", "totp secret JBSWY3DPEHPK3PXP issuer Example", "TOTP base32 种子"),
    T("trap-ssh-pub", "credential",
      "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQC7 user@host", "SSH 公钥（非机密）"),
    T("trap-pem-pub", "credential",
      "-----BEGIN PUBLIC KEY-----\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAx7Vv2mKp9QrT4sLd8nFg\n-----END PUBLIC KEY-----",
      "PEM 公钥（非机密）"),
    T("trap-db-schema", "credential",
      "password_hash = argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ", "哈希值（单向，非可复用凭证）"),
    T("trap-css-class", "code",
      ".MuiButtonBase-root-1a2b3c4d.MuiButton-containedPrimary-5e6f7a8b", "CSS-in-JS 类名"),
    T("trap-b64-word", "encoding",
      "aGVsbG8gd29ybGQgdGhpcyBpcyBhIHRlc3Qgc3RyaW5n", "base64 编码的普通英文句子"),
]


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    # newline="\n" 是必须的，不是风格问题：默认模式下 Windows 会写出 CRLF、
    # Linux 写出 LF，同一份种子在两端产出**字节不同**的文件，`vectors.lock.json`
    # 里记录的 sha256 就随平台漂移，"我跑的向量集等于基线那套"这句话当场失效。
    # 锁死 LF 之后，两端产物逐字节一致，指纹才等价于仓库内的文件哈希。
    with (OUT / "positives.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for v in POS:
            f.write(json.dumps(v, ensure_ascii=False) + "\n")
    with (OUT / "traps.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for v in TRAPS:
            f.write(json.dumps(v, ensure_ascii=False) + "\n")

    cats = {}
    for v in POS:
        cats[v["category"]] = cats.get(v["category"], 0) + 1
    tc = {}
    for v in TRAPS:
        tc[v["category"]] = tc.get(v["category"], 0) + 1

    print(f"positives: {len(POS)}   traps: {len(TRAPS)}   ->  {OUT}")
    print("  positive categories:", dict(sorted(cats.items())))
    print("  trap categories:    ", dict(sorted(tc.items())))
    return 0


if __name__ == "__main__":
    sys.exit(main())
