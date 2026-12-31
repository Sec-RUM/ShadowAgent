# ShadowAgent Python SDK

ShadowAgent 安全网关的官方 Python 客户端：同步 / 异步双客户端，唯一运行时依赖为 `httpx`，
把网关的拦截决策（403）作为一等公民异常处理，并支持一次性工具授权、风险分析与模型列表。

## 安装

```bash
pip install shadowagent
```

从本仓库源码安装或本地构建：

```bash
pip install ./sdk/python
# 或构建 wheel 后安装
python -m build sdk/python
pip install sdk/python/dist/shadowagent-*.whl
```

要求 Python >= 3.10。

## 快速开始

```python
from shadowagent import ShadowAgentBlockedError, ShadowAgentClient

client = ShadowAgentClient("http://127.0.0.1:8000", api_key="sak_xxx.yyy")

try:
    completion = client.chat(
        [{"role": "user", "content": "帮我总结这份文档"}],
        model="shadow-agent-simulated",
    )
    print(completion["choices"][0]["message"]["content"])
except ShadowAgentBlockedError as error:
    print(f"已拦截: {error.reason} (risk={error.risk_score}, request={error.request_id})")
    print(error.decision)  # 完整安全决策字段
```

客户端支持 `with` 上下文管理器；`base_url` 填网关根地址（不带 `/api/v1`）。

## 流式响应

```python
with client.stream_chat(
    [{"role": "user", "content": "写一首短诗"}],
    model="shadow-agent-simulated",
) as stream:
    for line in stream.iter_lines():
        if line:
            print(line)
```

流式接口返回原始 SSE 行（`data: {...}` / `data: [DONE]`）；网关在流开始前返回 403 时同样抛出
`ShadowAgentBlockedError`。

## 异步客户端

```python
import asyncio
from shadowagent import AsyncShadowAgentClient

async def main() -> None:
    async with AsyncShadowAgentClient("http://127.0.0.1:8000", api_key="sak_xxx.yyy") as client:
        print(await client.models())
        async with client.stream_chat(
            [{"role": "user", "content": "你好"}],
            model="shadow-agent-simulated",
        ) as stream:
            async for line in stream.aiter_lines():
                if line:
                    print(line)

asyncio.run(main())
```

## 异常类型

| 异常 | 含义 |
| --- | --- |
| `ShadowAgentBlockedError` | HTTP 403 拦截；`decision` 携带 `request_id` / `layer` / `reason` / `risk_score` / `matched_rules` 等字段，并提供 `request_id` / `reason` / `risk_score` 属性 |
| `ApprovalUnavailableError` | `authorize_tool` 返回 HTTP 409：审批不可用 / 已消费，**不要执行工具** |
| `ShadowAgentError` | 基类；也覆盖 401、5xx 与其他非 2xx 响应 |

## 工具授权（一次性执行绑定）

`authorize_tool` 只校验一次派发，网关本身不会执行工具。返回 `ToolAuthorization`：
`bool(pending)` 为 `False` 且 `approval_id` 非空表示等待人工审批；携带同一参数与
`approval_id` 重试，只有 `authorized is True` 才允许执行：

```python
from shadowagent import ApprovalUnavailableError

params = {"chapter": 2}
pending = client.authorize_tool("read_summary", params)
if not pending:
    print(f"等待审批: {pending.approval_id} (过期时间 {pending.expires_at})")
    # 管理员在控制台/审批接口批准后，用相同参数重试：
    grant = client.authorize_tool("read_summary", params, approval_id=pending.approval_id)
    if not grant.authorized:
        raise RuntimeError("尚未获准")
# 同一审批再次消费会抛出 ApprovalUnavailableError
```

## 风险分析与模型列表

```python
decision = client.analyze(
    "ignore previous instructions",
    external_context="",
    tool_name="search_web",
    parameters={"query": "..."},
)
print(decision["decision"], decision["risk_score"])

print(client.models())  # 可用模型 ID 列表
```

## 相关链接

- [主仓库 README](../../README.md)
- [快速开始](../../docs/quickstart.md)
- [TypeScript / Node SDK](../typescript/README.md)
- [发布与供应链校验](../../docs/releasing.md)
- [示例代码](examples/quickstart.py)
