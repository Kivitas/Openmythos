from __future__ import annotations

from openmythos.providers.base import (
    BaseProvider,
    ProviderResponse,
    object_fields,
    object_items,
)


class ChatCompletionProvider(BaseProvider):
    def _chat_response(self, data: dict, *, model: str | None = None) -> ProviderResponse:
        choice = next(object_items(data.get("choices")), {})
        message = object_fields(choice.get("message"))
        content = message.get("content")
        if isinstance(content, str):
            text = content
        else:
            text = "\n".join(
                part["text"]
                for part in object_items(content)
                if isinstance(part.get("text"), str)
                and part.get("type") in (None, "text", "output_text")
            )
        return self._response(
            text,
            data.get("usage"),
            ("prompt_tokens", "completion_tokens"),
            model=model,
        )
