"""Terminal output to plain text: colors and cursor codes removed, \\r handled."""
import re

# CSI sequences, OSC titles (ended by BEL or ST), charset selection and other two-byte escapes.
_ESCAPES = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][A-Za-z0-9]|\x1b[@-Z\\-_=>]")
_CONTROL = re.compile(r"[\x00-\x07\x0b\x0c\x0e-\x1f\x7f]")


def strip_ansi(text):
    return _CONTROL.sub("", _ESCAPES.sub("", text))


class TerminalText:
    """Feeds raw PTY output in chunks; yields finished lines and keeps the open one.

    A lone carriage return rewrites the current line, as progress bars expect.
    Escape sequences split across chunks are held back until complete.
    """

    def __init__(self):
        self.line = ""
        self._pending = ""

    def feed(self, chunk):
        text = self._pending + chunk
        self._pending = ""
        cut = text.rfind("\x1b")
        if cut != -1 and not _complete(text[cut:]):
            text, self._pending = text[:cut], text[cut:]
        if text.endswith("\r"):  # may be the first half of \r\n
            text, self._pending = text[:-1], "\r" + self._pending
        text =_ESCAPES.sub("", text).replace("\r\n", "\n")
        finished = []
        for index, part in enumerate(text.split("\n")):
            if index:
                finished.append(self.line)
                self.line = ""
            if "\r" in part:
                self.line = ""
                part = part.rsplit("\r", 1)[1]
            self.line += _CONTROL.sub("", part.replace("\b", ""))
        return finished


def _complete(tail):
    if len(tail) < 2:
        return False
    if tail[1] == "[":
        return re.match(r"\x1b\[[0-?]*[ -/]*[@-~]", tail) is not None
    if tail[1] == "]":
        return "\x07" in tail or "\x1b\\" in tail
    if tail[1] in "()":
        return len(tail) >= 3
    return True
