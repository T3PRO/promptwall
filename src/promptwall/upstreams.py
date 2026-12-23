"""Model providers behind one interface, and the circuit breaker in front of each."""

from __future__ import annotations

import json
import time
from collections.abc import AsyncGenerator, Callable
from dataclasses import dataclass
from typing import Any, Protocol

import httpx

from .config import Upstream

Message = dict[str, str]


@dataclass(frozen=True)
class Usage:
    input_tokens: int
    output_tokens: int


class UpstreamDown(RuntimeError):
    """This provider cannot answer now. Another one may."""


class UpstreamRefused(RuntimeError):
    """The request itself was rejected. Another provider would not help."""


class Client(Protocol):
    def stream(self, messages: list[Message], max_tokens: int) -> AsyncGenerator[str | Usage]: ...


class Echo:
    """Repeats the last message. For tests and for trying the gateway without a model."""

    def __init__(self, upstream: Upstream) -> None:
        self.upstream = upstream

    async def stream(self, messages: list[Message], max_tokens: int) -> AsyncGenerator[str | Usage]:
        text = f"You said: {messages[-1]['content']}"
        for start in range(0, len(text), 5):
            yield text[start : start + 5]
        yield Usage(sum(len(m["content"]) for m in messages) // 4 + 1, len(text) // 4 + 1)


class Ollama:
    def __init__(self, upstream: Upstream, transport: httpx.AsyncBaseTransport | None = None):
        self.upstream = upstream
        self._http = httpx.AsyncClient(
            base_url=upstream.url, timeout=upstream.timeout, transport=transport
        )

    async def stream(self, messages: list[Message], max_tokens: int) -> AsyncGenerator[str | Usage]:
        body = {
            "model": self.upstream.model,
            "messages": messages,
            "think": False,
            "options": {"num_predict": max_tokens},
        }
        try:
            async with self._http.stream("POST", "/api/chat", json=body) as response:
                if 400 <= response.status_code < 500 and response.status_code != 429:
                    raise UpstreamRefused(f"ollama answered {response.status_code}")
                response.raise_for_status()
                async for line in response.aiter_lines():
                    part: dict[str, Any] = json.loads(line)
                    if "error" in part:
                        raise UpstreamDown(f"ollama: {part['error']}")
                    if text := part.get("message", {}).get("content"):
                        yield text
                    if part.get("done"):
                        yield Usage(part.get("prompt_eval_count", 0), part.get("eval_count", 0))
        except (httpx.HTTPError, json.JSONDecodeError) as error:
            raise UpstreamDown(f"ollama: {type(error).__name__}") from error


class Claude:
    def __init__(self, upstream: Upstream) -> None:
        import anthropic

        self.upstream = upstream
        self._sdk = anthropic
        self._client = anthropic.AsyncAnthropic(timeout=upstream.timeout, max_retries=1)

    async def stream(self, messages: list[Message], max_tokens: int) -> AsyncGenerator[str | Usage]:
        from anthropic.types.beta import BetaMessageParam

        sdk = self._sdk
        system = "\n\n".join(m["content"] for m in messages if m["role"] == "system")
        turns: list[BetaMessageParam] = []
        for message in messages:
            if message["role"] == "user":
                turns.append({"role": "user", "content": message["content"]})
            elif message["role"] == "assistant":
                turns.append({"role": "assistant", "content": message["content"]})
        try:
            async with self._client.beta.messages.stream(
                model=self.upstream.model,
                max_tokens=max_tokens,
                system=system or sdk.omit,
                messages=turns,
                betas=["server-side-fallback-2026-07-01"],
                fallbacks="default",
            ) as stream:
                async for text in stream.text_stream:
                    yield text
                final = await stream.get_final_message()
        except (sdk.RateLimitError, sdk.APIConnectionError, sdk.InternalServerError) as error:
            raise UpstreamDown(f"claude: {type(error).__name__}") from error
        except sdk.APIStatusError as error:
            raise UpstreamRefused(f"claude answered {error.status_code}") from error
        if final.stop_reason == "refusal":
            raise UpstreamRefused("claude declined this request")
        yield Usage(final.usage.input_tokens, final.usage.output_tokens)


def make_client(upstream: Upstream) -> Client:
    if upstream.kind == "ollama":
        return Ollama(upstream)
    return Claude(upstream) if upstream.kind == "claude" else Echo(upstream)


class Breaker:
    """After repeated failures, skip a provider for a while instead of waiting for its timeout."""

    def __init__(
        self, failures: int = 3, pause: float = 30, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.limit = failures
        self.pause = pause
        self._clock = clock
        self._failures = 0
        self._retry_at = 0.0

    @property
    def is_open(self) -> bool:
        return self._failures >= self.limit

    def allows(self) -> bool:
        if not self.is_open:
            return True
        if self._clock() < self._retry_at:
            return False
        # Let one request through as a test, and make the others wait for its result.
        self._retry_at = self._clock() + self.pause
        return True

    def record(self, ok: bool) -> None:
        self._failures = 0 if ok else self._failures + 1
        if not ok:
            self._retry_at = self._clock() + self.pause
