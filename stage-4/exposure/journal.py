"""Append-only journal: one JSON object per line, fsync'd on every write."""
import json
import os


def _fsync_dir(directory):
    try:
        fd = os.open(directory, os.O_RDONLY)
    except OSError:
        return
    try:
        os.fsync(fd)
    except OSError:
        pass
    finally:
        os.close(fd)


class Journal:
    def __init__(self, data_dir):
        os.makedirs(data_dir, exist_ok=True)
        self.directory = data_dir
        self.path = os.path.join(data_dir, "journal.log")
        self.handle = None

    def load(self):
        """Return all complete entries; drop a torn last line from the file."""
        if not os.path.exists(self.path):
            self.handle = open(self.path, "ab")
            return []
        with open(self.path, "rb") as f:
            data = f.read()
        complete = data[:data.rfind(b"\n") + 1]
        if len(complete) != len(data):
            with open(self.path, "r+b") as f:
                f.truncate(len(complete))
        self.handle = open(self.path, "ab")
        return list(self._parse(complete))

    @staticmethod
    def _parse(data):
        for line in data.split(b"\n"):
            if not line.strip():
                continue
            try:
                yield json.loads(line)
            except ValueError:
                continue

    def append(self, entry):
        self.handle.write(json.dumps(entry, separators=(",", ":")).encode() + b"\n")
        self.handle.flush()
        os.fsync(self.handle.fileno())

    def rewrite(self, entries):
        """Atomically replace the journal's content with `entries`."""
        tmp = self.path + ".tmp"
        with open(tmp, "wb") as f:
            for entry in entries:
                f.write(json.dumps(entry, separators=(",", ":")).encode() + b"\n")
            f.flush()
            os.fsync(f.fileno())
        self.handle.close()
        os.replace(tmp, self.path)
        _fsync_dir(self.directory)
        self.handle = open(self.path, "ab")
