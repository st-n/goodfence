"""Terminal helpers: interactive approval for policy changes, display escaping, and closed-pipe-safe printing."""

from contextlib import suppress
import os
import sys


def _require_interactive_tty(verb: str) -> bool:
    """Widening verbs (`waive`, `variant add`, `policy accept`, `init --force`) require an interactive TTY."""
    if not sys.stdin.isatty():
        print(
            f"ERROR: `goodfence {verb}` requires an interactive TTY (refusing non-TTY self-approval).",
            file=sys.stderr,
        )
        return False
    return True


def safe_display_text(text: str) -> str:
    """Render untrusted single-line fields with visible control, format, and surrogate escapes."""
    import unicodedata

    parts = []
    for ch in text:
        code = ord(ch)
        if 0xDC80 <= code <= 0xDCFF:
            parts.append(f"\\x{code - 0xDC00:02x}")
        elif code < 32 or 0x7F <= code <= 0x9F:
            parts.append({"\r": r"\r", "\n": r"\n", "\t": r"\t"}.get(ch, f"\\x{code:02x}"))
        elif 0xD800 <= code <= 0xDFFF or code in (0x2028, 0x2029) or unicodedata.category(ch) == "Cf":
            parts.append(f"\\u{code:04x}" if code <= 0xFFFF else f"\\U{code:08x}")
        else:
            parts.append(ch)
    return "".join(parts)


def print_flushed(text: str) -> None:
    """Print and flush a final summary; a closed stdout pipe must not turn a finished run into a failure."""
    try:
        print(text, flush=True)
    except BrokenPipeError:
        # The caller's files are already published; redirect the real stdout so shutdown can flush any buffered text.
        if sys.stdout is sys.__stdout__:
            with suppress(OSError), open(os.devnull, "wb") as sink:
                os.dup2(sink.fileno(), sys.stdout.fileno())


def print_stderr(text: str) -> None:
    """Best-effort diagnostic line: a closed or broken stderr is ignored, and nothing stays buffered for shutdown."""
    stream = sys.stderr if text else None
    with suppress(OSError, ValueError):
        if stream is not None and stream is sys.__stderr__:
            os.write(stream.fileno(), (text + "\n").encode("utf-8", "backslashreplace"))
        elif stream is not None:
            print(text, file=stream)
