"""Bytes written by util-linux ``logger`` (a C implementation) read by the syslogkit codecs.

Provenance: ``tests/corpus/interop/util-linux-logger-2.42.json`` holds what ``logger`` from
util-linux 2.42 put on a local UDP socket and a local TCP connection, recorded by
``tools/capture_util_linux_logger.py`` on 2026-11-13. These are not messages this package wrote, so
parsing them and finding what they say is the interoperability evidence a pure round trip cannot be.
rsyslog and syslog-ng are not installed here, so the row ``interop.non-python`` stays open; this
is evidence against one non-Python sender, not against a receiver.
"""

from __future__ import annotations

import json
import re
from datetime import UTC, datetime, timedelta, timezone
from pathlib import Path

from syslogkit.framing import FrameReader
from syslogkit.message import format, parse, parse_relay

CASES = json.loads(
    (Path(__file__).parent / "corpus" / "interop" / "util-linux-logger-2.42.json").read_text(
        encoding="utf-8"
    )
)["cases"]
PST = timezone(timedelta(hours=-8))


def captured(name: str) -> bytes:
    return bytes.fromhex(CASES[name]["bytes"][0])


def test_logger_rfc5424_over_udp_parses_into_what_logger_was_told():
    message = parse(captured("udp-default"))
    # logger defaults to facility user (1) and severity notice (5): PRI 13
    assert (message.facility, message.severity, message.version) == (1, 5, 1)
    assert (message.hostname, message.app_name) == ("wsl-host", "capture")
    assert message.procid is None
    assert message.msgid is None
    assert message.msg == b"hello from logger"
    assert message.msg_is_utf8 is False  # logger sends no BOM
    assert message.timestamp is not None
    assert message.timestamp.utcoffset() == timedelta(hours=-8)
    assert message.timestamp.year == 2026
    # logger adds a timeQuality element of its own (RFC 5424 sec. 7.1); both parameters arrive
    quality = message.sd[0]
    assert quality.sd_id == "timeQuality"
    assert dict(quality.params) == {"tzKnown": "1", "isSynced": "0"}


def test_logger_structured_data_and_msgid_arrive_as_given():
    message = parse(captured("udp-sd"))
    assert message.msgid == "ID47"
    assert [element.sd_id for element in message.sd] == ["timeQuality", "exampleSDID@32473"]
    assert message.sd[1].params == (("iut", "3"), ("eventSource", "Application"))
    assert message.msg == b"an event"


def test_logger_utf8_text_is_kept_octet_for_octet_and_not_mistaken_for_a_bom_message():
    raw = captured("udp-utf8")
    message = parse(raw)
    assert message.msg == "café ✓".encode()
    assert message.msg_is_utf8 is False
    assert message.text == "café ✓"
    # a message without a BOM is formatted without one, so the MSG octets survive a round trip
    assert format(message).endswith(b"] " + message.msg)


def test_logger_nilvalue_timestamp_and_empty_structured_data():
    message = parse(captured("udp-notime"))
    assert message.timestamp is None
    assert message.sd == ()
    assert message.msg == b"no timestamp"
    assert format(message) == captured("udp-notime")  # exact, nothing to normalise


def test_logger_tcp_uses_non_transparent_framing_with_a_line_feed_trailer():
    # RFC 6587 sec. 3.4.2: no octet count, the message ends at LF. That is what logger -T sends.
    raw = captured("tcp-default")
    assert raw.endswith(b"\n")
    assert raw.count(b"\n") == 1
    reader = FrameReader()
    frames = reader.feed(raw)
    assert frames == [raw[:-1]]
    assert reader.pending == 0
    message = parse(frames[0])
    assert message.msg == b"hello over tcp"
    assert message.timestamp is not None


def test_a_round_trip_of_logger_output_is_exact_except_for_a_trailing_zero_in_the_fraction():
    # Finding (ROADMAP row message.roundtrip-timestamp-digits): logger writes the microseconds with
    # six digits always, and ``.799120`` parses to the same instant as ``.79912``, which is what
    # ``format`` writes. Both are valid TIME-SECFRAC (1 to 6 digits, RFC 5424 sec. 6.2.3). Every
    # other octet comes back unchanged; a relay keeps the original through ``parse_relay``.
    for name, case in CASES.items():
        if case["transport"] != "udp":
            continue
        raw = captured(name)
        message = parse(raw)
        again = format(message)
        assert parse(again) == message, name
        if again != raw:
            trimmed = re.sub(rb"(\.\d*?)0+(?=[-+Z])", rb"\g<1>", raw, count=1)
            assert again == trimmed, name
        relay = parse_relay(raw)
        assert relay.raw == raw
        assert relay.message == message


def test_the_timestamps_are_the_local_time_of_the_capture_machine():
    stamp = parse(captured("udp-default")).timestamp
    assert stamp == datetime(2026, 11, 13, 17, 8, 37, 789412, PST)
    assert stamp.astimezone(UTC) == datetime(2026, 11, 14, 1, 8, 37, 789412, UTC)
