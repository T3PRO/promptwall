"""The gateway. It speaks the common chat completions format, so apps only change their base URL."""

from __future__ import annotations

import hashlib
import json
import math
import time
from collections import defaultdict
from collections.abc import AsyncGenerator, Callable
from contextlib import aclosing
from dataclasses import dataclass, replace
from typing import Annotated, Any, Literal
from uuid import uuid4

from fastapi import FastAPI, Header, HTTPException
from fastapi.responses import JSONResponse, PlainTextResponse, Response, StreamingResponse
from pydantic import BaseModel, Field
from starlette.types import Receive, Scope, Send

from .config import Config, Team, Upstream
from .injection import score
from .ledger import Entry, Ledger
from .privacy import StreamRevealer, Vault
from .upstreams import Breaker, Client, Message, UpstreamDown, UpstreamRefused, Usage, make_client


class ChatMessage(BaseModel):
    role: Literal["system", "user", "assistant"]
    content: str = Field(max_length=200_000)


class ChatRequest(BaseModel):
    model: str
    messages: list[ChatMessage] = Field(min_length=1, max_length=200)
    max_tokens: int = Field(default=1024, ge=1, le=32_000)
    stream: bool = False


@dataclass(frozen=True)
class Route:
    upstream: Upstream
    client: Client
    breaker: Breaker

    @property
    def label(self) -> str:
        return f"{self.upstream.kind}/{self.upstream.model}"

    def cost(self, usage: Usage) -> int:
        """Millionths of a dollar. A price per million tokens is that many of them per token."""
        price = self.upstream
        return math.ceil(
            usage.input_tokens * price.input_price + usage.output_tokens * price.output_price
        )


class Gateway:
    def __init__(self, config: Config, make: Callable[[Upstream], Client] = make_client) -> None:
        self.config = config
        self.ledger = Ledger(config.database)
        self.keys = {team.key_sha256: (name, team) for name, team in config.teams.items()}
        self.routes = {
            model: [Route(u, make(u), Breaker()) for u in upstreams]
            for model, upstreams in config.routes.items()
        }

    def identify(self, authorization: str | None) -> tuple[str, Team]:
        key = (authorization or "").removeprefix("Bearer ").strip()
        found = self.keys.get(hashlib.sha256(key.encode()).hexdigest())
        if found is None:
            raise HTTPException(401, "unknown API key")
        return found

    async def handle(self, request: ChatRequest, authorization: str | None) -> Response:
        name, team = self.identify(authorization)
        if wait := self.ledger.allow_request(name, team.requests_per_minute):
            raise HTTPException(
                429, "too many requests", headers={"Retry-After": str(math.ceil(wait))}
            )
        if request.model not in team.models:
            raise HTTPException(403, f"this key cannot use {request.model!r}")

        vault = Vault()
        messages = [{"role": m.role, "content": vault.hide(m.content)} for m in request.messages]
        risk, signals = max(
            (score(m.content) for m in request.messages if m.role == "user"), default=(0.0, [])
        )
        hidden = ",".join(f"{kind}:{count}" for kind, count in sorted(vault.counts.items()))
        entry = Entry(name, request.model, "", "", hidden=hidden, injection=risk)
        rules = self.config.privacy
        if rules.on_secret == "block" and "SECRET" in vault.counts:
            self.ledger.record(replace(entry, outcome="blocked: secret"))
            raise HTTPException(422, "the prompt contains a password, key or token: remove it")
        suspicious = risk >= rules.injection_threshold
        if suspicious and rules.on_injection == "block":
            self.ledger.record(replace(entry, outcome="blocked: injection"))
            raise HTTPException(422, f"looks like prompt injection: {', '.join(signals)}")

        headers = {"X-Promptwall-Hidden": hidden or "none"}
        if suspicious:
            headers["X-Promptwall-Injection"] = ", ".join(signals)
        # The key and the stored reply contain placeholders only. Teams never share an entry.
        key = hashlib.sha256(
            json.dumps([name, request.model, messages, request.max_tokens]).encode()
        ).hexdigest()
        if self.config.cache_seconds and (saved := self.ledger.cached(key)) is not None:
            self.ledger.record(replace(entry, outcome="cached", upstream="cache"))
            parts = _once(vault.reveal(saved))
            return await _respond(request, parts, {**headers, "X-Promptwall-Cache": "hit"})

        budget = int(team.daily_budget * 1_000_000)
        most = self._highest_cost(request, messages)
        day = self.ledger.reserve(name, most, budget)
        if day is None:
            self.ledger.record(replace(entry, outcome="over budget"))
            raise HTTPException(402, "today's budget cannot cover this request")
        run = self._run(request, messages, vault, entry, key, most, day)
        # Read the first piece now, so that a failure is still a proper HTTP status.
        try:
            first = await anext(run)
        except UpstreamRefused as error:
            raise HTTPException(400, str(error)) from error
        except UpstreamDown as error:
            raise HTTPException(503, "no provider is available") from error
        return await _respond(request, _chain(first, run), headers)

    def _highest_cost(self, request: ChatRequest, messages: list[Message]) -> int:
        # Two characters per token is a safe upper estimate for normal text.
        tokens = sum(len(m["content"]) // 2 + 8 for m in messages)
        worst = Usage(tokens, request.max_tokens)
        return max(route.cost(worst) for route in self.routes[request.model])

    async def _run(
        self,
        request: ChatRequest,
        messages: list[Message],
        vault: Vault,
        entry: Entry,
        key: str,
        reserved: int,
        day: str,
    ) -> AsyncGenerator[str]:
        """Try each provider in order. Once text has been sent, switching is no longer possible."""
        started = time.perf_counter()
        outcome, label, usage, cost = "failed", "", Usage(0, 0), 0
        try:
            for route in self.routes[request.model]:
                if not route.breaker.allows():
                    continue
                label, pieces, usage = route.label, [], Usage(0, 0)
                revealer = StreamRevealer(vault)
                try:
                    async with aclosing(
                        route.client.stream(messages, request.max_tokens)
                    ) as stream:
                        async for part in stream:
                            if isinstance(part, Usage):
                                usage = part
                                continue
                            pieces.append(part)
                            outcome = "interrupted"
                            yield revealer.feed(part)
                    route.breaker.record(ok=True)
                except UpstreamDown:
                    route.breaker.record(ok=False)
                    if pieces:
                        raise
                    continue
                finally:
                    if pieces and usage.output_tokens == 0:
                        sent = sum(len(m["content"]) for m in messages)
                        usage = Usage(sent // 3 + 1, sum(map(len, pieces)) // 3 + 1)
                    cost += route.cost(usage)
                yield revealer.finish()
                outcome = "ok"
                if self.config.cache_seconds:
                    self.ledger.remember(key, "".join(pieces), self.config.cache_seconds)
                return
            raise UpstreamDown("every provider failed")
        finally:
            self.ledger.settle(entry.team, day, reserved, cost)
            self.ledger.record(
                replace(
                    entry,
                    upstream=label,
                    outcome=outcome,
                    input_tokens=usage.input_tokens,
                    output_tokens=usage.output_tokens,
                    micros=cost,
                    milliseconds=int((time.perf_counter() - started) * 1000),
                )
            )


async def _once(text: str) -> AsyncGenerator[str]:
    yield text


async def _chain(first: str, rest: AsyncGenerator[str]) -> AsyncGenerator[str]:
    async with aclosing(rest):
        yield first
        async for part in rest:
            yield part


class ClosingStream(StreamingResponse):
    """Closes the stream when the reader leaves, instead of when Python collects the garbage.

    Until it is closed, the money reserved for the request stays blocked.
    """

    def __init__(self, parts: AsyncGenerator[str], headers: dict[str, str]) -> None:
        super().__init__(parts, media_type="text/event-stream", headers=headers)
        self._parts = parts

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        async with aclosing(self._parts):
            await super().__call__(scope, receive, send)


def _event(data: object) -> str:
    return f"data: {json.dumps(data)}\n\n"


async def _respond(
    request: ChatRequest, parts: AsyncGenerator[str], headers: dict[str, str]
) -> Response:
    base = {"id": f"chat-{uuid4().hex}", "created": int(time.time()), "model": request.model}

    def chunk(delta: dict[str, str], reason: str | None = None) -> str:
        choice = {"index": 0, "delta": delta, "finish_reason": reason}
        return _event({**base, "object": "chat.completion.chunk", "choices": [choice]})

    async def events() -> AsyncGenerator[str]:
        # aclosing also settles the budget at once when the reader goes away.
        async with aclosing(parts):
            try:
                async for part in parts:
                    if part:
                        yield chunk({"content": part})
            except (UpstreamDown, UpstreamRefused):
                yield _event({"error": {"message": "the provider stopped responding"}})
                return
            yield chunk({}, "stop")
            yield "data: [DONE]\n\n"

    if request.stream:
        return ClosingStream(events(), headers)
    try:
        text = "".join([part async for part in parts])
    except UpstreamDown as error:
        raise HTTPException(503, "the provider stopped responding") from error
    except UpstreamRefused as error:
        raise HTTPException(400, str(error)) from error
    choice: dict[str, Any] = {
        "index": 0,
        "message": {"role": "assistant", "content": text},
        "finish_reason": "stop",
    }
    return JSONResponse({**base, "object": "chat.completion", "choices": [choice]}, headers=headers)


def create_app(gateway: Gateway) -> FastAPI:
    app = FastAPI(title="promptwall")

    @app.post("/v1/chat/completions")
    async def chat(
        request: ChatRequest, authorization: Annotated[str | None, Header()] = None
    ) -> Response:
        return await gateway.handle(request, authorization)

    @app.get("/v1/usage")
    def usage(authorization: Annotated[str | None, Header()] = None) -> dict[str, Any]:
        name, team = gateway.identify(authorization)
        spent = gateway.ledger.spent(name) / 1_000_000
        return {"team": name, "spent_today": spent, "daily_budget": team.daily_budget}

    @app.get("/health")
    def health() -> dict[str, Any]:
        paused = [
            r.label for routes in gateway.routes.values() for r in routes if r.breaker.is_open
        ]
        return {"status": "ok", "paused_providers": paused}

    @app.get("/metrics")
    def metrics() -> PlainTextResponse:
        lines: dict[str, list[str]] = defaultdict(list)
        for team, model, outcome, count, tokens_in, tokens_out, micros in gateway.ledger.totals():
            labels = f'team="{team}",model="{model}",outcome="{outcome}"'
            lines["promptwall_requests_total"].append(f"{{{labels}}} {count}")
            lines["promptwall_input_tokens_total"].append(f"{{{labels}}} {tokens_in}")
            lines["promptwall_output_tokens_total"].append(f"{{{labels}}} {tokens_out}")
            lines["promptwall_cost_dollars_total"].append(f"{{{labels}}} {micros / 1e6}")
        text = "".join(
            f"# TYPE {name} counter\n" + "".join(f"{name}{row}\n" for row in rows)
            for name, rows in lines.items()
        )
        return PlainTextResponse(text, media_type="text/plain; version=0.0.4")

    return app
