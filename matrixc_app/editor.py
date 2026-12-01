"""Single-line input editor with history (readline-style keys)."""

import curses

from .textutil import char_width, str_width


class LineEditor:
    def __init__(self):
        self.buf: list[str] = []
        self.pos = 0
        self.history: list[str] = []
        self.hist_idx: int | None = None
        self.draft = ""
        self.mask = False          # show '*' instead of text (passphrases)
        self.keep_history = True

    @property
    def text(self) -> str:
        return "".join(self.buf)

    def set_text(self, s: str) -> None:
        self.buf = list(s)
        self.pos = len(self.buf)

    def clear(self) -> None:
        self.set_text("")
        self.hist_idx = None

    def submit(self) -> str:
        line = self.text
        if line.strip() and self.keep_history and not self.mask:
            if not self.history or self.history[-1] != line:
                self.history.append(line)
            del self.history[:-500]
        self.clear()
        return line

    def handle(self, key) -> str | None:
        """Process a key. Returns 'submit', 'changed', or None if not handled."""
        b, p = self.buf, self.pos
        if key in ("\n", "\r", curses.KEY_ENTER):
            return "submit"
        if key in (curses.KEY_BACKSPACE, "\x7f", "\x08"):
            if p > 0:
                del b[p - 1]
                self.pos -= 1
            return "changed"
        if key == curses.KEY_DC or key == "\x04":          # Delete / Ctrl-D
            if p < len(b):
                del b[p]
            return "changed"
        if key == curses.KEY_LEFT or key == "\x02":         # Ctrl-B
            self.pos = max(0, p - 1)
            return "changed"
        if key == curses.KEY_RIGHT or key == "\x06":        # Ctrl-F
            self.pos = min(len(b), p + 1)
            return "changed"
        if key in (curses.KEY_HOME, "\x01"):                # Ctrl-A
            self.pos = 0
            return "changed"
        if key in (curses.KEY_END, "\x05"):                 # Ctrl-E
            self.pos = len(b)
            return "changed"
        if key == "\x15":                                   # Ctrl-U: kill to start
            del b[:p]
            self.pos = 0
            return "changed"
        if key == "\x0b":                                   # Ctrl-K: kill to end
            del b[p:]
            return "changed"
        if key == "\x17":                                   # Ctrl-W: delete word
            i = p
            while i > 0 and b[i - 1] == " ":
                i -= 1
            while i > 0 and b[i - 1] != " ":
                i -= 1
            del b[i:p]
            self.pos = i
            return "changed"
        if key == curses.KEY_UP:
            self._history_move(-1)
            return "changed"
        if key == curses.KEY_DOWN:
            self._history_move(1)
            return "changed"
        if isinstance(key, str) and len(key) == 1 and (key >= " " and key != "\x7f"):
            b.insert(p, key)
            self.pos += 1
            return "changed"
        return None

    def _history_move(self, step: int) -> None:
        if self.mask or not self.history:
            return
        if self.hist_idx is None:
            if step > 0:
                return
            self.draft = self.text
            self.hist_idx = len(self.history)
        idx = self.hist_idx + step
        if idx >= len(self.history):
            self.hist_idx = None
            self.set_text(self.draft)
            return
        self.hist_idx = max(0, idx)
        self.set_text(self.history[self.hist_idx])

    def render(self, width: int) -> tuple[str, int]:
        """Return (visible text, cursor column) scrolled to fit ``width``."""
        chars = ["*" if self.mask else c for c in self.buf]
        widths = [char_width(c) for c in chars]
        # scroll so the cursor stays visible
        start = 0
        cur_w = sum(widths[:self.pos])
        while cur_w - sum(widths[:start]) > width - 1 and start < self.pos:
            start += 1
        out, w = [], 0
        for c, cw in zip(chars[start:], widths[start:]):
            if w + cw > width:
                break
            out.append(c)
            w += cw
        cursor = str_width("".join(chars[start:self.pos]))
        return "".join(out), cursor
