# 贡献指南

## 加一个新引擎

实现 `redact_audit/adapters/base.py` 的 `Adapter` 协议就够了，**不要改 runners**：

```python
from .base import Adapter, DetectResult, Span

class MyAdapter(Adapter):
    name = "my-engine"
    mode = "offline"          # offline | reverse | mitm
    kind = "gateway"          # gateway | library | control

    def capabilities(self) -> dict:
        # 必须把基类的每个键都显式写出来。
        # 漏一个键会让它返回 None 而不是 False，两者同为 falsy，
        # 用 `is False` 判断的地方会静默失效 —— README 踩坑 18。
        return {
            "detect": True, "integrity": True, "roundtrip": True,
            "frag": True, "rehydrate": True, "egress": False,
        }

    def prepare(self) -> None:
        # 缺依赖时抛 FileNotFoundError：run_audit 会把它认成"跳过"而不是崩溃。
        ...

    def detect(self, text: str) -> DetectResult: ...
    def redact(self, text: str) -> str: ...
    def restore(self, text: str) -> str: ...
```

然后在 `adapters/__init__.py` 的 `_REGISTRY` 里登记，`--list` 与 `--compare` 会自动带上它。

**两条硬要求**：

1. `prepare()` 里缺依赖**必须抛 `FileNotFoundError`**。抛别的东西会被当成崩溃，报告里那一行从"跳过"变成 traceback。
2. `capabilities()` 里声明为 `False` 的测试**不会运行**，报告记 `n/a`。**不要为了让报告好看而谎报能力** —— 声称支持但实现不了，会让"n/a"变成一堆 FAIL，那才是真正的坏信号。

## 加一个测试向量

向量集是**生成产物**，改 `redact_audit/data/gen_vectors.py`，不要手改 `vectors/*.jsonl`（会被覆盖）。

- 真阳性：`P(vid, category, secret, text, rules)`，`secret` 是**必须被完整遮蔽的字面量**。同一个 secret 在 `text` 里出现多次时，每一处都要被覆盖才算命中。
- 陷阱：`T(...)`，文本里**不能含机密**，出现任何 span 都计误报。取真实世界高频、无机密的高熵串（git sha、base64 图、UUID、trace id、docker digest…）。
- 凭据字面量用 `redact_audit/_synthetic.py` 里的碎片拼接，**不要在源码里写连续凭据形状** —— GitHub push protection 会拒收，读者也会误判成真泄漏。
- 卡号必须过 Luhn，否则引擎（正确地）不认，看起来像漏检。

改完跑 `python redact_audit/data/gen_vectors.py`，再 `python -m pytest -q`。

**注意**：向量集变了，`redact_audit/data/baseline/*.json` 里所有引擎的分数都会过期。要么重跑全部引擎更新基线，要么在 PR 里说明"基线待更新"。

## 提交前

```bash
pip install -e ".[dev,mitm]"           # mitm extra 是凑满 105 项的前提
python -m pytest -q                    # 105 项回归
redact-audit --adapter cosy --quiet    # 快速冒烟
redact-audit --compare                 # 确认基线仍可读
```

只装了 `[dev]` 时，三个 mitm 测试文件会 `importorskip` 掉（**72 passed / 3 skipped**）。
这是有意的：缺依赖不该让整个测试套件中断。但那 3 个 skip 是**整个模块**各记一条，
里面共 33 项根本没跑——**别把 skip 当成通过**，装 `[mitm]` 再跑。

发布流程见 [`docs/RELEASING.md`](docs/RELEASING.md)。那里有一条硬事实：
**PyPI 上的文件名一旦上传就永久占用，删了也不释放**，所以任何改动
（包括只改 README）都只能靠发新版本号。

## 别做的事

- **别把 `out/` 提交上去。** 里面有引擎漏检的原文证据。
- **别在源码里写连续凭据形状。** 用 `_synthetic.py` 的碎片。
- **别用 `None and x` 做三态判断。** 会把"未测"静默降级成"失败"（README 踩坑 16）。
- **别把"未测"渲染成"失败"。** 这是本项目的核心立场，见 README 的「"未测"不是"失败"」。
