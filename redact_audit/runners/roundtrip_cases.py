"""往返用例集（从脚本固化而来，全部实测过）。"""
from __future__ import annotations

from .._synthetic import SK
from .roundtrip import RoundtripCase

PHONE = "13812345678"
EMAIL = "alice@corp.example.com"

_SSE_RAW = (
    "data: {\"id\":\"1\",\"choices\":[{\"delta\":{\"content\":\"key is " + SK + "\"}}]}\n\n"
    "data: [DONE]\n\n"
)


def default_cases() -> list[RoundtripCase]:
    return [
        # ── 纯文本 ────────────────────────────────────────────
        RoundtripCase(
            "text-basic", "text",
            "单字符串：密钥与手机号都要消失，且能完整还原",
            text=f"我的 key 是 {SK}，电话 {PHONE}",
            must_vanish=[SK, PHONE],
        ),
        RoundtripCase(
            "text-email", "text",
            "邮箱同样要遮",
            text=f"联系 {EMAIL} 处理",
            must_vanish=[EMAIL],
        ),

        # ── 结构化 JSON ───────────────────────────────────────
        RoundtripCase(
            "json-openai-chat", "json",
            "OpenAI chat completions：messages 里的 content 要遮，model 不动",
            protocol="openai_chat",
            payload={
                "model": "gpt-4o",
                "messages": [
                    {"role": "system", "content": "be helpful"},
                    {"role": "user", "content": f"my key is {SK} and phone {PHONE}"},
                ],
            },
            must_vanish=[SK, PHONE],
            keep_paths=[("model",)],
        ),
        RoundtripCase(
            "json-anthropic", "json",
            "Anthropic messages：system 与 content 都要遮",
            protocol="anthropic_messages",
            payload={
                "model": "claude-sonnet-4",
                "system": f"operator key {SK}",
                "messages": [{"role": "user", "content": f"call me {PHONE}"}],
            },
            must_vanish=[SK, PHONE],
            keep_paths=[("model",)],
        ),
        RoundtripCase(
            "json-openai-responses", "json",
            "OpenAI responses：input 里的密钥要遮",
            protocol="openai_responses",
            payload={
                "model": "gpt-4o-mini",
                "input": f"use {SK}",
            },
            must_vanish=[SK],
            keep_paths=[("model",)],
        ),

        # ── 流式 ──────────────────────────────────────────────
        RoundtripCase(
            "stream-whole", "stream",
            "SSE 整块投递（基线，必须过；不过说明管线本身坏了）",
            text=_SSE_RAW,
            must_vanish=[SK],
        ),
        RoundtripCase(
            "stream-per-char", "stream",
            "SSE 逐字符投递：占位符被拆到 3 个 Event 里也必须能还原",
            text=_SSE_RAW,
            must_vanish=[SK],
            payload={"chunks": list(_SSE_RAW)},
        ),
        RoundtripCase(
            "stream-even-3", "stream",
            "SSE 每 3 字符一片",
            text=_SSE_RAW,
            must_vanish=[SK],
            payload={"chunks": [_SSE_RAW[i:i + 3] for i in range(0, len(_SSE_RAW), 3)]},
        ),
    ]


def split_at(text: str, pos: int) -> list[str]:
    """在 pos 处二段切分。"""
    return [text[:pos], text[pos:]]


def all_two_way_splits(text: str) -> list[list[str]]:
    """所有二段切分点（含 0 与 len）。"""
    return [split_at(text, i) for i in range(len(text) + 1)]
