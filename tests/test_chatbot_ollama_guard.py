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


def test_detects_refusal_that_contradicts_context():
    from app.chatbot import _contradicts_context_with_refusal

    assert _contradicts_context_with_refusal("Poka-Yoke không phải là một thuật ngữ trong ngữ cảnh này.", CONTEXT)
    assert not _contradicts_context_with_refusal("Bạn tiết kiệm được $14,198.34/tháng.", CONTEXT)


def test_policy_search_prefers_distinctive_term_over_generic_words():
    from app.chatbot import _search_policies

    text, sources = _search_policies("Quy chế poka-yoke là gì?")
    assert "Poka-yoke" in text or "poka-yoke" in text.lower()
    assert sources


def test_language_guard_flags_non_vietnamese_text():
    from app.chatbot import _is_vietnamese

    assert _is_vietnamese("Tổng tiềm năng tiết kiệm là $14,198.34/tháng.")
    assert not _is_vietnamese("Shadow IT adalah aplikasi yang dibuat tanpa izin resmi dari organisasi.")


def test_rejects_small_invented_count():
    assert not _numbers_grounded_in_context("Có 5 tài sản còn lại ở các trạng thái khác.", CONTEXT)


def test_rejects_invented_status_code():
    assert not _numbers_grounded_in_context("Một tài sản đang ORPHANED và 4 PROVISIONED.", CONTEXT)
    assert _numbers_grounded_in_context("Có 4 tài sản PROVISIONED.", CONTEXT)
