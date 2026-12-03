# SPDX-FileCopyrightText: 2026 Linutronix GmbH
#
# SPDX-License-Identifier: GPL-3.0-or-later

from collections.abc import Iterable
from typing import Self


class SecretStr(str):
    """A str that masks its content by default and transfers that property to other string on interaction.

    This string can be used just like an ordinary str in almost any situation. When used as normally,
    the content is exposed as "***" (or a user defined safe value). However when accessed trough the unsafe
    property, it reveals its secret value.

    SecretStr is infectious, meaning that when combined with another string by addition or join, the result
    becomes a SecretStr and the combined value is masked by default as well.
    """

    unsafe: str
    atomic_secrets: frozenset[tuple[str, str]]

    def __new__(
        cls,
        value: str,
        masked: str | None = None,
        *,
        atomic_secrets: frozenset[tuple[str, str]] | None = None,
    ) -> Self:
        s = super().__new__(cls, value if masked is None else masked)
        s.unsafe = value
        if atomic_secrets is not None:
            s.atomic_secrets = atomic_secrets
        elif masked is not None:
            s.atomic_secrets = frozenset({(value, masked)})
        else:
            s.atomic_secrets = frozenset()
        return s

    def __reduce__(self) -> tuple[type, tuple[str, str], dict]:
        return SecretStr, (self.unsafe, str.__str__(self)), {"atomic_secrets": self.atomic_secrets}

    def __add__(self, other: str) -> "SecretStr":
        return SecretStr(
            self.unsafe + (other.unsafe if isinstance(other, SecretStr) else other),
            str.__add__(self, other),
            atomic_secrets=self.atomic_secrets
            | (other.atomic_secrets if isinstance(other, SecretStr) else frozenset()),
        )

    def __radd__(self, other: str) -> "SecretStr":
        return SecretStr(
            (other.unsafe if isinstance(other, SecretStr) else other) + self.unsafe,
            str.__add__(other, self),
            atomic_secrets=(other.atomic_secrets if isinstance(other, SecretStr) else frozenset())
            | self.atomic_secrets,
        )

    def join(self, parts: Iterable[str]) -> "SecretStr":
        parts = list(parts)
        return SecretStr(
            self.unsafe.join(p.unsafe if isinstance(p, SecretStr) else p for p in parts),
            str.join(self, parts),
            atomic_secrets=self.atomic_secrets.union(
                *(p.atomic_secrets for p in parts if isinstance(p, SecretStr))
            ),
        )


class SecretList(list[str]):
    """A list that provides the masked values of inner SecretStrs by default, and the secrets on demand.

    This list can be used just like a normal list. The intended use is where the plain text content is needed
    for command execution, and the masked content is needed for logging.
    """

    def redact(self, text: str) -> str:
        """Replace every secret of the items that occurs in text by its masked form."""
        secrets = set().union(
            *(item.atomic_secrets for item in self if isinstance(item, SecretStr))
        )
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
