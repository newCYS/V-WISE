"""M8 Bearer token verification, scope checks, rate limiting, and RFC 7807 helpers."""

from __future__ import annotations

import hashlib
import hmac
import time
from collections import defaultdict, deque
from dataclasses import dataclass
from pathlib import Path

import yaml
from fastapi import HTTPException, Request
from fastapi.responses import JSONResponse


@dataclass(frozen=True)
class TokenRecord:
    token_id: str
    salt: str
    hash_hex: str
    scopes: frozenset[str]


def hash_token(raw_token: str, salt: str) -> str:
    return hashlib.sha256(f"{salt}:{raw_token}".encode()).hexdigest()


class TokenAuthManager:
    """Validates salted SHA-256 bearer tokens and enforces scopes + rate limits."""

    def __init__(self, tokens_path: Path | None = None, *, rate_limit_per_min: int = 600) -> None:
        self.tokens_path = tokens_path
        self.rate_limit_per_min = rate_limit_per_min
        self._records: list[TokenRecord] = []
        self._req_times: dict[str, deque[float]] = defaultdict(deque)
        if tokens_path is not None:
            self.load(tokens_path)

    def load(self, path: Path) -> None:
        self._records.clear()
        if not path.exists():
            return
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        tokens = data.get("tokens", {})
        if not isinstance(tokens, dict):
            return
        for tid, spec in tokens.items():
            if not isinstance(spec, dict):
                continue
            salt = str(spec.get("salt", ""))
            h = str(spec.get("hash", "")).lower()
            scopes = frozenset(str(s) for s in spec.get("scopes", []))
            if salt and len(h) == 64:
                self._records.append(TokenRecord(token_id=str(tid), salt=salt, hash_hex=h, scopes=scopes))

    def add_in_memory_token(
        self, token_id: str, raw_token: str, scopes: set[str], salt: str = "unit-salt"
    ) -> None:
        self._records.append(
            TokenRecord(
                token_id=token_id,
                salt=salt,
                hash_hex=hash_token(raw_token, salt),
                scopes=frozenset(scopes),
            )
        )

    def authenticate(self, request: Request, required_scope: str) -> TokenRecord:
        auth_header = request.headers.get("Authorization", "")
        if not auth_header.startswith("Bearer "):
            raise HTTPException(status_code=401, detail="Missing Bearer token")
        raw = auth_header[7:].strip()
        if not raw:
            raise HTTPException(status_code=401, detail="Empty Bearer token")

        matched: TokenRecord | None = None
        for rec in self._records:
            cand = hash_token(raw, rec.salt)
            if hmac.compare_digest(cand, rec.hash_hex):
                matched = rec
                break
        if matched is None:
            raise HTTPException(status_code=401, detail="Invalid Bearer token")
        if required_scope not in matched.scopes:
            raise HTTPException(status_code=403, detail=f"Token lacks scope '{required_scope}'")

        now = time.monotonic()
        dq = self._req_times[matched.token_id]
        while dq and now - dq[0] > 60.0:
            dq.popleft()
        if len(dq) >= self.rate_limit_per_min:
            raise HTTPException(status_code=429, detail="Per-token rate limit exceeded")
        dq.append(now)
        return matched


def problem_response(status_code: int, title: str, detail: str, instance: str = "") -> JSONResponse:
    return JSONResponse(
        status_code=status_code,
        media_type="application/problem+json",
        content={
            "type": f"https://vwise.local/problems/{status_code}",
            "title": title,
            "status": status_code,
            "detail": detail,
            "instance": instance,
        },
    )
