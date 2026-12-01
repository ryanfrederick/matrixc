"""Terminal text helpers: display width, sanitising and word-wrapping."""

import unicodedata

_ZERO_WIDTH = {0x200B, 0x200C, 0x200D, 0x2060, 0xFE0E, 0xFE0F, 0xFEFF}
# Bidi controls can visually reorder text (spoofing); strip them.
_BIDI = set(range(0x202A, 0x202F)) | set(range(0x2066, 0x206A)) | {0x200E, 0x200F, 0x061C}


def char_width(ch: str) -> int:
    o = ord(ch)
    if o in _ZERO_WIDTH or unicodedata.combining(ch):
        return 0
    if unicodedata.east_asian_width(ch) in ("W", "F"):
        return 2
    if 0x1F300 <= o <= 0x1FAFF or 0x2600 <= o <= 0x27BF and unicodedata.category(ch) == "So":
        return 2
    return 1


def str_width(s: str) -> int:
    return sum(char_width(c) for c in s)


def sanitize(s: str, keep_newlines: bool = True) -> str:
    """Remove control/escape characters that could mess with the terminal."""
    out = []
    for ch in str(s):
        o = ord(ch)
        if ch == "\n" and keep_newlines:
            out.append(ch)
        elif ch == "\t":
            out.append("    ")
        elif o < 32 or 0x7F <= o < 0xA0 or o in _BIDI or 0xD800 <= o <= 0xDFFF:
            if ch in "\r\n":
                out.append(" ")
            continue
        else:
            out.append(ch)
    return "".join(out)


def truncate(s: str, width: int, ellipsis: str = "…") -> str:
    if width <= 0:
        return ""
    if str_width(s) <= width:
        return s
    out, w = [], 0
    limit = width - str_width(ellipsis)
    for ch in s:
        cw = char_width(ch)
        if w + cw > limit:
            break
        out.append(ch)
        w += cw
    return "".join(out) + ellipsis


def pad(s: str, width: int) -> str:
    s = truncate(s, width)
    return s + " " * max(0, width - str_width(s))


def wrap(text: str, width: int) -> list[str]:
    """Greedy word wrap by display width. Very long words are split."""
    width = max(1, width)
    lines: list[str] = []
    for para in text.split("\n"):
        if not para:
            lines.append("")
            continue
        cur, cur_w = "", 0
        for word in _split_keep_spaces(para):
            ww = str_width(word)
            if cur_w + ww <= width:
                cur += word
                cur_w += ww
                continue
            if word.isspace():
                lines.append(cur.rstrip())
                cur, cur_w = "", 0
                continue
            if cur.strip():
                lines.append(cur.rstrip())
                cur, cur_w = "", 0
            while ww > width:  # hard-split a word longer than the line
                piece, pw = "", 0
                for ch in word:
                    cw = char_width(ch)
                    if pw + cw > width:
                        break
                    piece += ch
                    pw += cw
                if not piece:  # a double-width char wider than width=1
                    piece = word[0]
                lines.append(piece)
                word = word[len(piece):]
                ww = str_width(word)
            cur, cur_w = word, ww
        lines.append(cur.rstrip())
    return lines


def _split_keep_spaces(s: str) -> list[str]:
    parts, cur, space = [], "", None
    for ch in s:
        is_space = ch == " "
        if space is None or is_space == space:
            cur += ch
        else:
            parts.append(cur)
            cur = ch
        space = is_space
    if cur:
        parts.append(cur)
    return parts


def human_size(n) -> str:
    try:
        n = float(n)
    except (TypeError, ValueError):
        return "?"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def fingerprint(key: str) -> str:
    """Format an ed25519 key in groups of four, like Element does."""
    return " ".join(key[i:i + 4] for i in range(0, len(key), 4))
