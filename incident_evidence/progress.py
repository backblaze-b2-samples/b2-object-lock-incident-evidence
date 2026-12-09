"""Progress on stderr: plain lines when piped, an updating line only on a terminal."""
import sys


def human_bytes(n):
    n = float(n)
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return ("%d %s" % (n, unit)) if unit == "B" else ("%.1f %s" % (n, unit))
        n /= 1024
    return "%d B" % n


class Progress:
    def __init__(self, stream=None, quiet=False):
        self.stream = stream or sys.stderr
        self.quiet = quiet
        self._live = False

    @property
    def tty(self):
        return hasattr(self.stream, "isatty") and self.stream.isatty()

    def _end_live(self):
        if self._live:
            self.stream.write("\n")
            self._live = False

    def say(self, text):
        """A step announcement or result line."""
        if self.quiet:
            return
        self._end_live()
        self.stream.write(text + "\n")
        self.stream.flush()

    def step(self, n, total, text):
        """Position within a step whose total is known: 'n of N'."""
        if self.quiet:
            return
        line = "  [%d/%d] %s" % (n, total, text)
        if self.tty:
            self.stream.write("\r\033[K" + line)
            self._live = n < total
            if not self._live:
                self.stream.write("\n")
        else:
            self.stream.write(line + "\n")
        self.stream.flush()

    def done(self):
        self._end_live()
