"""The configuration file."""

from __future__ import annotations

from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class Upstream(Strict):
    kind: Literal["ollama", "claude", "echo"]
    model: str
    url: str = "http://127.0.0.1:11434"
    input_price: float = Field(default=0, ge=0, description="US dollars per million tokens")
    output_price: float = Field(default=0, ge=0)
    timeout: float = Field(default=60, gt=0)


class Team(Strict):
    key_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    daily_budget: float = Field(gt=0, description="US dollars")
    requests_per_minute: int = Field(default=60, ge=1)
    models: list[str] = Field(min_length=1)


class Privacy(Strict):
    on_secret: Literal["block", "hide"] = "block"
    on_injection: Literal["block", "flag"] = "flag"
    injection_threshold: float = Field(default=0.6, gt=0, le=1)


class Config(Strict):
    routes: dict[str, list[Upstream]] = Field(description="Model name to upstreams, best first")
    teams: dict[str, Team]
    privacy: Privacy = Privacy()
    cache_seconds: int = Field(default=300, ge=0)
    database: str = "promptwall.db"

    @model_validator(mode="after")
    def consistent(self) -> Config:
        for name, team in self.teams.items():
            if unknown := set(team.models) - set(self.routes):
                raise ValueError(f"team {name!r} uses unknown models: {sorted(unknown)}")
        for model, upstreams in self.routes.items():
            if not upstreams:
                raise ValueError(f"model {model!r} has no upstream")
        return self


def load_config(path: Path) -> Config:
    return Config.model_validate(yaml.safe_load(path.read_text("utf-8")))
