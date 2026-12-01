"""Read a task or a Harbor export in place. Task files are data, never imports."""

import hashlib
import os
import stat
import zipfile
from collections import defaultdict
from pathlib import Path, PurePosixPath


def digest(data):
    return hashlib.sha256(data).hexdigest()


class Files:
    def __init__(self, path):
        self.path = Path(path)
        self.archive = None
        self.entries = {}

    def __enter__(self):
        if self.path.is_dir():
            for root, dirs, files in os.walk(self.path, onerror=self._unreadable):
                for name in dirs + files:
                    p = Path(root, name)
                    if p.is_symlink() or getattr(p, "is_junction", lambda: False)():
                        raise ValueError(f"Linked entry in input: {p}")
                for name in files:
                    p = Path(root, name)
                    if not p.is_file():
                        raise ValueError(f"Expected a regular file: {p}")
                    self.entries[p.relative_to(self.path).as_posix()] = p
        else:
            self.archive = zipfile.ZipFile(self.path)
            try:
                for item in self.archive.infolist():
                    if item.is_dir():
                        continue
                    key = item.filename
                    if (key in self.entries or PurePosixPath(key).as_posix() != key
                            or "\\" in key or key.startswith("/") or ".." in key.split("/")
                            or stat.S_ISLNK(item.external_attr >> 16)):
                        raise ValueError(f"Ambiguous or linked archive member: {key}")
                    self.entries[key] = item
            except BaseException:
                self.archive.close()
                raise
        return self

    @staticmethod
    def _unreadable(error):
        raise error

    def __exit__(self, *_):
        if self.archive:
            self.archive.close()

    def open(self, key):
        item = self.entries[key]
        return self.archive.open(item) if self.archive else item.open("rb")

    def text(self, key, limit=64 * 1024 * 1024):
        with self.open(key) as stream:
            data = stream.read(limit + 1)
        if len(data) > limit:
            raise ValueError(f"{key} exceeds the text read limit ({limit} bytes)")
        return data.decode("utf-8-sig")

    def task_root(self):
        roots = [p[:-len("task.toml")] for p in self.entries
                 if p.split("/")[-1] == "task.toml"
                 and p[:-len("task.toml")] + "instruction.md" in self.entries]
        if len(roots) != 1:
            raise ValueError(f"Expected one task.toml with instruction.md, found {len(roots)}")
        return roots[0]

    def fingerprints(self, root):
        hashes = {}
        for name in self.entries:
            if name.startswith(root):
                with self.open(name) as stream:
                    hashes[name[len(root):]] = hashlib.file_digest(stream, "sha256").hexdigest()
        source = {p: h for p, h in hashes.items() if p.split("/")[0] not in {"trajectories", "trials"}}
        return hashes, tree_digest(source), tree_digest(hashes)


def tree_digest(hashes):
    """Harbor Task.checksum: dirhash SHA-256 with name + data, ignoring empty dirs."""
    dirs = defaultdict(list)
    for path, value in hashes.items():
        parts = path.split("/")
        for depth in range(len(parts)):
            dirs[tuple(parts[:depth])]
        dirs[tuple(parts[:-1])].append(f"data:{value}\0name:{parts[-1]}")
    for path in sorted(dirs, key=len, reverse=True):
        value = digest("\0\0".join(sorted(dirs[path])).encode("utf-8"))
        if not path:
            return value
        dirs[path[:-1]].append(f"dirhash:{value}\0name:{path[-1]}")
    raise ValueError("Empty task")
