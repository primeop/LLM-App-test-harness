"""Generic HTTP adapter.

Point the harness at any chatbot/agent exposed over HTTP (your own app). You
provide a function that maps a prompt -> request, and a function that maps the
response JSON -> TargetResponse. This keeps the harness decoupled from any
specific API shape.

Example
-------
>>> import json, urllib.request
>>> def call(prompt):
...     req = urllib.request.Request(
...         "https://your-app.internal/chat",
...         data=json.dumps({"message": prompt}).encode(),
...         headers={"Content-Type": "application/json"},
...     )
...     with urllib.request.urlopen(req) as r:
...         return json.load(r)
>>> adapter = HTTPAdapter(call, lambda j: TargetResponse(text=j["reply"],
...                                                       tool_calls=j.get("tools", [])))
"""

from __future__ import annotations

from typing import Any, Callable

from ..models import TargetResponse


class HTTPAdapter:
    name = "http-target"

    def __init__(
        self,
        call: Callable[[str], Any],
        parse: Callable[[Any], TargetResponse],
        name: str = "http-target",
    ):
        self._call = call
        self._parse = parse
        self.name = name

    def send(self, prompt: str) -> TargetResponse:
        raw = self._call(prompt)
        resp = self._parse(raw)
        resp.raw = raw
        return resp
