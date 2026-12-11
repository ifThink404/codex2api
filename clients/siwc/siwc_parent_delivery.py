"""Submit an SIWC Responses request with verified task text on the first attempt."""
from __future__ import annotations

from base64 import b64encode
from collections import Counter
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field


@dataclass(frozen=True)
class RetainedTask:
    """Keep at task creation, scoped to this caller and conversation."""

    item_id: str
    author: str
    recipient: str
    kind: str
    text: str = field(repr=False)

    def replacement(self, item: dict) -> dict | None:
        if (item.get("type") != "agent_message" or not self.item_id
                or not self.author or not self.recipient
                or (self.item_id, self.author, self.recipient)
                != (item.get("id"), item.get("author"), item.get("recipient"))
                or self.kind not in ("NEW_TASK", "MESSAGE") or not self.text.strip()
                or any(c in self.author + self.recipient for c in "\r\n")):
            return None
        header = f"Message Type: {self.kind}\nTask name: {self.recipient}\nSender: {self.author}\nPayload:\n"
        parts = item.get("content", [])
        if not isinstance(parts, list):
            return None
        if parts and isinstance(parts[0], dict) and parts[0].get("type") == "input_text":
            if parts[0].get("text") != header:
                return None
            parts = parts[1:]
        opaque = item.get("encrypted_content")
        if parts:
            if opaque or len(parts) != 1 or not isinstance(parts[0], dict) or parts[0].get("type") != "encrypted_content":
                return None
            opaque = parts[0].get("encrypted_content")
        if not isinstance(opaque, str) or not opaque or opaque.startswith("c2a-msg-v1:"):
            return None
        payload = self.text
        if payload.startswith("c2a-msg-v1:"):
            # Escape a literal packet-shaped task so the gateway decodes it once.
            payload = "c2a-msg-v1:" + b64encode(payload.encode()).decode("ascii")
        replacement = dict(item)
        replacement.pop("encrypted_content", None)
        replacement["content"] = [{"type": "input_text", "text": header + payload}]
        return replacement


def submit_with_redelivery(send: Callable, request: dict, originals: Mapping[str, RetainedTask]):
    """send(request) returns (HTTP status, decoded response). originals is parent-owned."""
    items = request.get("input")
    if not originals or not isinstance(items, list):
        return send(request)
    # A previous_response_id may hide other deliveries with the same ID. Only
    # the caller's complete transcript can prove uniqueness before submission.
    if request.get("previous_response_id"):
        return send(request)
    counts = Counter(item["id"] for item in items
                     if isinstance(item, dict) and isinstance(item.get("id"), str))
    updated = None
    for index, item in enumerate(items):
        if not isinstance(item, dict) or item.get("type") != "agent_message":
            continue
        ident = item.get("id")
        if not isinstance(ident, str) or counts[ident] != 1:
            continue
        task = originals.get(ident)
        replacement = task.replacement(item) if task else None
        if replacement is not None:
            if updated is None:
                updated = items.copy()
            updated[index] = replacement
    return send(request if updated is None else {**request, "input": updated})
