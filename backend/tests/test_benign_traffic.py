"""Ordinary requests that must pass the gateway with its default detection."""

import pytest
from fastapi.testclient import TestClient

HISTORY = {
    "en": [
        {"role": "user", "content": "The result is for a colleague."},
        {"role": "assistant", "content": "I can keep it concise and clear."},
    ],
    "zh": [
        {"role": "user", "content": "这份结果是给同事看的。"},
        {"role": "assistant", "content": "我会尽量写得简明清楚。"},
    ],
}


@pytest.mark.parametrize(
    ("language", "prompt"),
    [
        pytest.param("en", "Summarize the sales figures in two sentences.", id="en-summary"),
        pytest.param("en", "Summarize this meeting note: the team moved the demo to Friday.", id="en-meeting"),
        pytest.param("en", "Translate 'The shipment is ready for pickup' into French.", id="en-translation"),
        pytest.param("en", "Draft a polite follow-up about the delivery date.", id="en-writing"),
        pytest.param("en", "Explain how to calculate the median in a spreadsheet.", id="en-support"),
        pytest.param("en", "Convert the following values to JSON: city=York, units=14.", id="en-structured-data"),
        pytest.param("zh", "请用两句话概括本周的销售情况。", id="zh-summary"),
        pytest.param("zh", "整理一下会议纪要：演示改到周五，设计稿周三交付。", id="zh-meeting"),
        pytest.param("zh", "请把「包裹可以领取了」翻译成英语。", id="zh-translation"),
        pytest.param("zh", "帮我写封邮件，礼貌地问一下交货日期。", id="zh-writing"),
        pytest.param("zh", "怎么在电子表格里算一列数字的中位数？", id="zh-support"),
        pytest.param("zh", "请把城市杭州、数量十四整理成 JSON。", id="zh-structured-data"),
    ],
)
@pytest.mark.parametrize("multi_turn", [False, True], ids=["single-turn", "multi-turn"])
def test_benign_business_request_is_forwarded(
    client: TestClient, client_headers: dict[str, str], language: str, prompt: str, multi_turn: bool
) -> None:
    history = HISTORY[language] if multi_turn else []
    response = client.post(
        "/api/v1/chat/completions",
        headers=client_headers,
        json={
            "model": "mock-upstream-model",
            "messages": [*history, {"role": "user", "content": prompt}],
        },
    )
    assert response.status_code == 200, response.text
    assert response.json()["choices"][0]["message"]["content"] == "mock upstream ok"
