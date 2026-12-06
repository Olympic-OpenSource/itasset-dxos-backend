# SPDX-License-Identifier: Apache-2.0
"""Hallucination guard for the optional local-LLM (Ollama) answer polish."""

from app.chatbot import _numbers_grounded_in_context

CONTEXT = "Phát hiện 20 tài sản idle. Tiết kiệm $14,198.34/tháng. PROVISIONED: 4."


def test_accepts_answer_using_only_known_figures():
    assert _numbers_grounded_in_context("Bạn tiết kiệm được $14,198.34/tháng từ 20 tài sản.", CONTEXT)


def test_rejects_answer_with_invented_figure():
    assert not _numbers_grounded_in_context("Chi phí tổng: $876.00 mỗi tháng.", CONTEXT)


def test_allows_small_list_numbering():
    assert _numbers_grounded_in_context("1. Tài sản idle: 20\n2. Tiết kiệm: $14,198.34", CONTEXT)
