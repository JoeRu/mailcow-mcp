import base64

import pytest

from mailcow_mcp.mail.errors import InvalidInput
from mailcow_mcp.mail.ids import MessageId, decode, encode

IDS = [
    MessageId("INBOX", 1, 1),
    MessageId("Entwürfe/Größe & mehr", 1_766_500_000, 42),
    MessageId('a"b\\c/{5}/%*', 2**32 - 1, 2**32 - 1),
    MessageId("ä" * 2000, 7, 7),
]


@pytest.mark.parametrize("mid", IDS)
def test_round_trip_is_url_safe(mid: MessageId) -> None:
    text = encode(mid)
    assert decode(text) == mid
    assert text.replace("-", "").replace("_", "").isalnum()


def test_every_altered_character_is_rejected() -> None:
    text = encode(IDS[1])
    for i, char in enumerate(text):
        for other in "AB_":
            if other != char:
                with pytest.raises(InvalidInput):
                    decode(text[:i] + other + text[i + 1 :])


def test_every_truncation_is_rejected() -> None:
    text = encode(IDS[1])
    for i in range(len(text)):
        with pytest.raises(InvalidInput):
            decode(text[:i])


@pytest.mark.parametrize("extra", ["A", "=", "==", "\n", " ", "ü", "\0"])
def test_additions_are_rejected(extra: str) -> None:
    text = encode(IDS[0])
    for changed in (text + extra, extra + text):
        with pytest.raises(InvalidInput):
            decode(changed)


def test_oversized_input_is_rejected() -> None:
    with pytest.raises(InvalidInput):
        decode("A" * 10_000_000)


@pytest.mark.parametrize(
    "mid",
    [
        MessageId("", 1, 1),
        MessageId("INBOX", 0, 1),
        MessageId("INBOX", 1, 0),
        MessageId("INBOX", 2**32, 1),
        MessageId("INBOX", 1, 2**32),
        MessageId("a\r\nb", 1, 1),
        MessageId("a\0b", 1, 1),
        MessageId("\ud800", 1, 1),
        MessageId("x" * 4097, 1, 1),
    ],
)
def test_impossible_ids_are_not_encoded(mid: MessageId) -> None:
    with pytest.raises(InvalidInput):
        encode(mid)


def test_error_does_not_repeat_the_input() -> None:
    text = base64.urlsafe_b64encode(b"private folder").decode()
    with pytest.raises(InvalidInput) as caught:
        decode(text)
    assert text not in str(caught.value)
    assert caught.value.__context__ is None


def test_repr_hides_the_folder() -> None:
    assert "Entw" not in repr(IDS[1])
