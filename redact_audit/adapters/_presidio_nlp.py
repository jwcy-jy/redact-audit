r"""presidio 的离线 NLP 引擎桩。

**为什么需要这个文件。** presidio 的 ``AnalyzerEngine()`` 默认构造
``NlpEngineProvider().create_engine()``，后者在 ``spacy_nlp_engine.py:74``
调 ``_download_spacy_model_if_needed()`` → ``spacy.cli.download()`` →
``requests.get(about.__compatibility__)``。本机到该地址的连接会被重置
（``ConnectionResetError 10054``），于是**整个引擎构造失败**。

后果不是"少了几个识别器"，而是"一个识别器都没有"——审计器会把
``ImportError`` 之外的这条网络错误也当成"引擎不可用"，而这台机器上
presidio 其实是装好的。一个因为拉不到模型就完全测不了的引擎，等于在
报告里留一行假的"不可用"。

所以这里用 ``spacy.blank("en")``（**纯本地，零下载**）提供分词骨架。
presidio 的 pattern 类识别器（EMAIL / CREDIT_CARD / PHONE / IBAN / IP …）
只依赖正则与 token 边界，不需要词向量；NLP 类识别器（PERSON / LOCATION /
NRP）依赖 ``doc.ents``，而 blank 模型产不出实体，因此**它们在本环境下
一条都不命中**。

这不是缺陷，是必须如实写进报告的口径：本行 presidio 的分数只代表
**pattern 类识别器**的能力，NLP 类识别器未参与。把这句话写进
``engine_meta()``，报告会原样带出去；不写就等于默认读者以为它测的是
完整 presidio。
"""
from __future__ import annotations

import spacy
from presidio_analyzer.nlp_engine import NlpArtifacts, NlpEngine

# blank 模型的分词器对停用词/标点没有词表，用一份极小的内联表顶上。
# 这两个方法只被 presidio 的 lemma/stopword 辅助逻辑调用，pattern 识别器
# 不依赖它们；给个合理近似即可，不必追求与 en_core_web_sm 一致。
_STOPWORDS = frozenset(
    "a an the is are was were be been of to in on at for and or not "
    "this that these those it its with as by from".split()
)


class BlankNlpEngine(NlpEngine):
    """基于 ``spacy.blank`` 的 NLP 引擎：能分词，不产实体，永不联网。"""

    def __init__(self, languages: tuple[str, ...] = ("en",)) -> None:
        self._langs = list(languages)
        self._nlp = None

    # ── 生命周期 ────────────────────────────────────────────────
    def load(self) -> None:
        # 只造 tokenizer。任何 ``spacy.load(...)`` 都会去磁盘找模型，
        # 找不到就转去下载 —— 这正是要绕开的那条路径。
        self._nlp = spacy.blank(self._langs[0])

    def is_loaded(self) -> bool:
        return self._nlp is not None

    # ── 能力声明 ────────────────────────────────────────────────
    def get_supported_languages(self) -> list[str]:
        return list(self._langs)

    def get_supported_entities(self) -> list[str]:
        # 空列表是**诚实的**：blank 模型确实一个实体类型都不产。
        # 返回 ["PERSON", ...] 会让 presidio 以为 NLP 识别器可用，
        # 于是把它们挂上却永远返回空 —— 报告里就会出现"漏检"而非"未启用"。
        return []

    # ── 词性辅助 ────────────────────────────────────────────────
    def is_stopword(self, word: str, language: str) -> bool:
        return word.lower() in _STOPWORDS

    def is_punct(self, word: str, language: str) -> bool:
        return bool(word) and all(not c.isalnum() for c in word)

    # ── 主流程 ──────────────────────────────────────────────────
    def process_text(self, text: str, language: str) -> NlpArtifacts:
        if self._nlp is None:
            self.load()
        doc = self._nlp.make_doc(text)   # make_doc 只分词，不走 pipeline
        return NlpArtifacts(
            entities=[],                  # blank 模型没有 NER
            tokens=doc,
            tokens_indices=[t.idx for t in doc],
            lemmas=[t.text.lower() for t in doc],
            nlp_engine=self,
            language=language,
        )

    def process_batch(self, texts, language: str, batch_size: int = 1,
                      n_process: int = 1, **kwargs):
        for t in texts:
            yield t, self.process_text(t, language)
