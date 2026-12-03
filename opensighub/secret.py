# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: GPL-3.0-or-later

from collections.abc import Iterable
from typing import Self


class SecretStr(str):
    """A str that masks its content by default and tranfers that property to other string on interaction.

    This string can be used just like an ordinary str in almost any situation. When used as normally,
    the content is exposed as "***" (or a user defined safe value). However when acesed trough the unsafe
    property, it reveals its secret value.

    SecretStr is infectious, meaning that when combined with another string by addition or join, the result
    becomes a SecretStr and the combined value is masked by default as well.
    """

    unsafe: str

    def __new__(cls, masked: str, unsafe: str | None = None) -> Self:
        s = super().__new__(cls, masked)
        s.unsafe = masked if unsafe is None else unsafe
        return s

    def __reduce__(self) -> tuple[type, tuple[str, str]]:
        return SecretStr, (str.__str__(self), self.unsafe)

    def __add__(self, other: str) -> "SecretStr":
        return SecretStr(
            str.__add__(self, other),
            self.unsafe + (other.unsafe if isinstance(other, SecretStr) else other),
        )

    def __radd__(self, other: str) -> "SecretStr":
        return SecretStr(
            str.__add__(other, self),
            (other.unsafe if isinstance(other, SecretStr) else other) + self.unsafe,
        )

    def join(self, parts: Iterable[str]) -> "SecretStr":
        parts = list(parts)
        return SecretStr(
            str.join(self, parts),
            self.unsafe.join(p.unsafe if isinstance(p, SecretStr) else p for p in parts),
        )


class SecretList(list[str]):
    """A list that provides the masked values of inner SecretStrs by default, and the secrets on demand.

    This list can be used just like a normal list. The intended use is where the plain text content is needed
    for command execution, and the masked content is needed for logging.
    """

    def redact(self, text: str) -> str:
        """Replace every secret that occurs in text by its masked form."""
        secrets = {
            (item.unsafe, str.__str__(item))
            for item in self
            if isinstance(item, SecretStr) and item.unsafe != str.__str__(item)
        }
        for plain, masked in sorted(secrets, key=lambda s: len(s[0]), reverse=True):
            text = text.replace(plain, masked)
        return text

    class Unmasked(list[str]):
        """Shows secrets of SecretStrs, but hides them in repr() for tracebacks and debugging."""

        def __init__(self, items: list[str], masked: list[str]) -> None:
            super().__init__(items)
            self.masked = masked

        def __repr__(self) -> str:
            return repr(list(self.masked))

    @property
    def unsafe(self) -> "SecretList.Unmasked":
        return SecretList.Unmasked(
            [item.unsafe if isinstance(item, SecretStr) else item for item in self], masked=self
        )
