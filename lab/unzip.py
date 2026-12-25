"""압축된 응답 본문 풀기. 압축 폭탄에 대비해 정해진 크기까지만 푼다.

gzip은 파이썬에 들어 있고, zstd는 파이썬 3.14부터 들어 있다. brotli는 `pip install brotli`를 했을 때만 읽는다.
"""

import zlib

try:
    from compression import zstd
except ImportError:
    try:
        from backports import zstd
    except ImportError:
        zstd = None
try:
    import brotli
except ImportError:
    brotli = None

GZIP = ("gzip", "x-gzip", "deflate")


def can_read(encoding: str) -> bool:
    return encoding in ("identity", "", *GZIP) or encoding == "zstd" and bool(zstd) or encoding == "br" and bool(brotli)


def unzip(data: bytes, encoding: str, limit: int) -> tuple[bytes, bool] | None:
    """(limit까지 푼 내용, 압축이 끝까지 온전한지). 풀 수 없으면 None."""
    if encoding in ("identity", ""):
        return data, True
    if not can_read(encoding):
        return None
    try:
        if encoding in GZIP:
            tool = zlib.decompressobj(47)  # 47: gzip과 zlib 모두
            return tool.decompress(data, limit), tool.eof
        if encoding == "zstd":
            tool = zstd.ZstdDecompressor()
            return tool.decompress(data, limit), tool.eof
        tool = brotli.Decompressor()
        parts, size = [tool.process(data, output_buffer_limit=limit)], 0
        while parts[-1] and (size := size + len(parts[-1])) < limit and not tool.can_accept_more_data():
            parts.append(tool.process(b"", output_buffer_limit=limit - size))
        return b"".join(parts)[:limit], tool.is_finished()
    except (zlib.error, TypeError, *([zstd.ZstdError] if zstd else []), *([brotli.error] if brotli else [])):
        return None  # 깨진 본문이거나, 크기 제한을 지원하지 않는 옛 brotli
