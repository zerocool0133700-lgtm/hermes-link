from hermes_link.http_limits import (
    DEFAULT_HTTP_LIMITS,
    HeaderTooLarge,
    HttpLimits,
    PayloadTooLarge,
    check_file_decoded_size,
    check_file_encoded_size,
    check_header_size,
    check_json_depth,
    check_prompt_size,
    check_result_size,
    content_length,
    read_limited_body,
)


class _ExplodingRfile:
    def read(self, _length):
        raise AssertionError("body should not be read once the declared size exceeds the limit")


class _FakeHandler:
    def __init__(self, headers):
        self.headers = headers
        self.rfile = _ExplodingRfile()


def test_read_limited_body_rejects_oversized_declared_length_without_reading():
    limits = HttpLimits(max_body_bytes=100)
    handler = _FakeHandler({"Content-Length": "1000000"})
    try:
        read_limited_body(handler, limits)
    except PayloadTooLarge as exc:
        assert exc.limit == 100
    else:
        raise AssertionError("expected PayloadTooLarge")


def test_default_limits_are_positive_and_ordered():
    limits = DEFAULT_HTTP_LIMITS
    assert limits.max_header_bytes > 0
    assert limits.max_body_bytes > 0
    assert limits.max_prompt_bytes > 0
    assert limits.max_file_encoded_bytes > limits.max_file_decoded_bytes
    assert limits.max_result_bytes > 0
    assert limits.max_json_depth > 0


def test_content_length_accepts_value_within_limit():
    limits = HttpLimits(max_body_bytes=1024)
    headers = {"Content-Length": "100"}
    assert content_length(headers, limits) == 100


def test_content_length_missing_header_is_zero():
    limits = HttpLimits(max_body_bytes=1024)
    assert content_length({}, limits) == 0


def test_content_length_rejects_declared_size_over_limit():
    limits = HttpLimits(max_body_bytes=1024)
    headers = {"Content-Length": "2048"}
    try:
        content_length(headers, limits)
    except PayloadTooLarge as exc:
        assert exc.limit == 1024
    else:
        raise AssertionError("expected PayloadTooLarge")


def test_content_length_rejects_negative_or_non_integer():
    limits = HttpLimits(max_body_bytes=1024)
    for raw in ("-5", "not-a-number"):
        try:
            content_length({"Content-Length": raw}, limits)
        except PayloadTooLarge:
            pass
        else:
            raise AssertionError(f"expected PayloadTooLarge for {raw!r}")


def test_check_header_size_rejects_oversized_headers():
    limits = HttpLimits(max_header_bytes=32)
    headers = {"X-Long-Header": "x" * 100}
    try:
        check_header_size(headers, limits)
    except HeaderTooLarge as exc:
        assert exc.limit == 32
    else:
        raise AssertionError("expected HeaderTooLarge")


def test_check_header_size_allows_small_headers():
    limits = HttpLimits(max_header_bytes=1024)
    check_header_size({"X-Hermes-Link-Node": "box-a"}, limits)


def test_check_prompt_size_rejects_oversized_prompt():
    limits = HttpLimits(max_prompt_bytes=10)
    try:
        check_prompt_size("x" * 11, limits)
    except PayloadTooLarge as exc:
        assert exc.limit == 10
    else:
        raise AssertionError("expected PayloadTooLarge")


def test_check_prompt_size_allows_prompt_within_limit():
    limits = HttpLimits(max_prompt_bytes=10)
    check_prompt_size("x" * 10, limits)


def test_check_file_encoded_size_rejects_oversized_payload():
    limits = HttpLimits(max_file_encoded_bytes=10)
    try:
        check_file_encoded_size("a" * 11, limits)
    except PayloadTooLarge as exc:
        assert exc.limit == 10
    else:
        raise AssertionError("expected PayloadTooLarge")


def test_check_file_decoded_size_rejects_oversized_content():
    limits = HttpLimits(max_file_decoded_bytes=10)
    try:
        check_file_decoded_size(b"a" * 11, limits)
    except PayloadTooLarge as exc:
        assert exc.limit == 10
    else:
        raise AssertionError("expected PayloadTooLarge")


def test_check_result_size_rejects_oversized_output():
    limits = HttpLimits(max_result_bytes=10)
    try:
        check_result_size("a" * 11, limits)
    except PayloadTooLarge as exc:
        assert exc.limit == 10
    else:
        raise AssertionError("expected PayloadTooLarge")


def test_check_json_depth_rejects_deeply_nested_payload():
    limits = HttpLimits(max_json_depth=2)
    nested = {"a": {"b": {"c": 1}}}
    try:
        check_json_depth(nested, limits)
    except PayloadTooLarge as exc:
        assert exc.limit == 2
    else:
        raise AssertionError("expected PayloadTooLarge")


def test_check_json_depth_allows_shallow_payload():
    limits = HttpLimits(max_json_depth=2)
    check_json_depth({"a": {"b": 1}}, limits)
