import pytest

from cybersentinel_mailsleuth.parser import EmailParseError, parse_email


def test_parse_valid_message():
    message = parse_email(b"From: analyst@example.com\nSubject: Test\n\nHello")
    assert message["From"] == "analyst@example.com"
    assert message["Subject"] == "Test"


@pytest.mark.parametrize("raw", [b"", "not bytes"])
def test_reject_empty_or_non_byte_input(raw):
    with pytest.raises(EmailParseError):
        parse_email(raw)


def test_reject_oversized_message():
    from cybersentinel_mailsleuth.parser import MAX_MESSAGE_BYTES

    with pytest.raises(EmailParseError, match="25 MiB"):
        parse_email(b"A" * (MAX_MESSAGE_BYTES + 1))
