from datetime import timezone

import pytest

from logsleuth.readers import ParseError, detect_format, parse_clf, parse_pino, read_events


def test_pino_extracts_the_request():
    line = (
        '{"level":30,"time":1700000000000,"req":{"method":"POST",'
        '"url":"/api/auth/login?next=/x","remoteAddress":"::ffff:10.0.0.5",'
        '"headers":{"user-agent":"curl/8"}},"res":{"statusCode":401,'
        '"headers":{"content-length":"82"}}}'
    )
    ev = parse_pino(line)
    assert ev.method == "POST"
    assert ev.path == "/api/auth/login"          # query stripped
    assert ev.source_ip == "10.0.0.5"            # ::ffff: mapping normalised
    assert ev.status == 401
    assert ev.bytes_sent == 82
    assert ev.timestamp.tzinfo == timezone.utc


def test_pino_skips_non_http_and_garbage():
    assert parse_pino("") is None
    assert parse_pino("not json") is None
    assert parse_pino('{"level":30,"msg":"a startup line"}') is None   # no req
    assert parse_pino("{ half a line") is None


def test_clf_parses_combined_format():
    line = (
        '203.0.113.7 - alice [25/Jun/2026:20:15:00 +0000] '
        '"GET /api/files/9 HTTP/1.1" 200 4096 "-" "Mozilla/5.0"'
    )
    ev = parse_clf(line)
    assert ev.source_ip == "203.0.113.7"
    assert ev.method == "GET"
    assert ev.path == "/api/files/9"
    assert ev.status == 200
    assert ev.bytes_sent == 4096
    assert ev.user_agent == "Mozilla/5.0"


def test_clf_handles_dash_bytes_and_missing_ua():
    line = '10.0.0.1 - - [25/Jun/2026:20:15:00 +0000] "GET / HTTP/1.1" 304 -'
    ev = parse_clf(line)
    assert ev.status == 304
    assert ev.bytes_sent == 0        # "-" bytes -> 0, not a crash


def test_detect_format_picks_the_right_reader():
    pino = ['{"time":1,"req":{"method":"GET","url":"/","remoteAddress":"1.1.1.1","headers":{}},"res":{"statusCode":200}}']
    clf = ['1.1.1.1 - - [25/Jun/2026:20:15:00 +0000] "GET / HTTP/1.1" 200 10']
    assert detect_format(pino) == "pino"
    assert detect_format(clf) == "clf"


def test_detect_format_raises_on_unknown():
    with pytest.raises(ParseError):
        detect_format(["this is not any log format", "neither is this"])


def test_read_events_sorts_by_time_and_counts_skips():
    lines = [
        '{"time":3000,"req":{"method":"GET","url":"/c","remoteAddress":"1.1.1.1","headers":{}},"res":{"statusCode":200}}',
        "garbage that will not parse",
        '{"time":1000,"req":{"method":"GET","url":"/a","remoteAddress":"1.1.1.1","headers":{}},"res":{"statusCode":200}}',
        '{"time":2000,"req":{"method":"GET","url":"/b","remoteAddress":"1.1.1.1","headers":{}},"res":{"statusCode":200}}',
    ]
    events, skipped = read_events(iter(lines), fmt="pino")
    assert skipped == 1
    assert [e.path for e in events] == ["/a", "/b", "/c"]   # reordered by time
