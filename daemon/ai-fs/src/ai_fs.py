#!/usr/bin/env python3
"""
NeuralOS Semantic File System (ai-fs)

FUSE-based overlay on ext4/btrfs that:
- Embeds file content as vector embeddings on write
- Supports semantic queries: "find my notes about neural networks"
- Auto-tags and auto-organizes files based on content
- Full-text + vector hybrid search via a local hnswlib index

Layer 2 system service: /neural-fs/ mountpoint
Communicates with aikd via Unix domain socket for embeddings.
"""
import asyncio
import hashlib
import json
import logging
import os
import stat
import sys
import time
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

import aiohttp

# FUSE bindings (fusepy)
try:
    import fuse
    from fuse import FUSE, FuseOSError, Operations
except ImportError:
    fuse = None
    FUSE = None
    FuseOSError = None
    Operations = object

# hnswlib for vector search
try:
    import hnswlib
    import numpy as np
except ImportError:
    hnswlib = None
    np = None

# Configure logging
logging.basicConfig(
    level=os.environ.get("AI_FS_LOG_LEVEL", "INFO"),
    format="%(asctime)s [ai-fs] %(levelname)s: %(message)s",
)
log = logging.getLogger("ai-fs")


# Constants
AIKD_SOCKET = os.environ.get("AIKD_SOCKET", "/run/aikd/aikd.sock")
EMBED_MODEL = os.environ.get("AI_FS_EMBED", "/ai/embeddings/mxbai-embed-large")
INDEX_PATH = os.environ.get("AI_FS_INDEX", "/var/lib/ai-fs/index")
MOUNT_POINT = os.environ.get("AI_FS_MOUNT", "/neural-fs")
BACKEND = os.environ.get("AI_FS_BACKEND", "ext4")
EMBEDDING_DIM = 1024  # mxbai-embed-large output dim
MAX_EMBED_CACHE = 1000
SUPPORTED_TEXT_EXTS = {
    ".txt", ".md", ".rst", ".py", ".rs", ".c", ".cpp", ".h", ".hpp",
    ".go", ".js", ".ts", ".jsx", ".tsx", ".json", ".yaml", ".yml",
    ".toml", ".sh", ".bash", ".zsh", ".html", ".css", ".scss",
    ".org", ".tex", ".csv", ".tsv", ".xml", ".log", ".conf",
    ".ini", ".cfg", ".rb", ".java", ".kt", ".swift",
}
IGNORE_DIRS = {".git", ".cache", "node_modules", "__pycache__", ".venv", "venv"}


@dataclass
class FileEntry:
    """In-memory file metadata."""
    path: str
    size: int
    mtime: float
    is_dir: bool
    content_hash: Optional[str] = None
    embedding: Optional[List[float]] = None
    tags: Set[str] = field(default_factory=set)
    semantic_summary: Optional[str] = None


@dataclass
class SearchResult:
    """Single search result."""
    path: str
    score: float
    snippet: Optional[str] = None
    tags: List[str] = field(default_factory=list)


class EmbeddingClient:
    """Client for aikd embedding RPC."""

    def __init__(self, socket_path: str = AIKD_SOCKET):
        self.socket_path = socket_path
        self.session: Optional[aiohttp.ClientSession] = None
        self.cache: Dict[str, List[float]] = {}
        self.cache_order: List[str] = []

    async def start(self):
        self.session = aiohttp.ClientSession()

    async def stop(self):
        if self.session:
            await self.session.close()

    async def embed(self, text: str) -> List[float]:
        """Embed text via aikd. Falls back to a deterministic stub if unreachable."""
        cache_key = hashlib.sha256(text.encode("utf-8")).hexdigest()
        if cache_key in self.cache:
            return self.cache[cache_key]

        # LRU eviction
        if len(self.cache) > MAX_EMBED_CACHE:
            evict = self.cache_order.pop(0)
            del self.cache[evict]

        embedding = await self._embed_remote(text, cache_key)
        if embedding is None:
            embedding = self._embed_stub(text, EMBEDDING_DIM)

        self.cache[cache_key] = embedding
        self.cache_order.append(cache_key)
        return embedding

    async def _embed_remote(self, text: str, cache_key: str) -> Optional[List[float]]:
        """Try aikd over a Unix domain socket (via HTTP gateway)."""
        # In a real implementation, we'd use aiohttp with a UnixConnector.
        # For MVP, attempt an HTTP call to a local gateway (optional).
        try:
            url = os.environ.get("AIKD_HTTP", "http://127.0.0.1:7000/embed")
            if self.session is None:
                return None
            async with self.session.post(
                url,
                json={"text": text, "model": "mxbai-embed-large", "id": cache_key},
                timeout=aiohttp.ClientTimeout(total=2.0),
            ) as resp:
                if resp.status == 200:
                    data = await resp.json()
                    return data.get("embedding")
        except (aiohttp.ClientError, asyncio.TimeoutError, OSError):
            pass
        return None

    @staticmethod
    def _embed_stub(text: str, dim: int) -> List[float]:
        """Deterministic stub embedding. Real impl uses aikd."""
        seed = int(hashlib.sha256(text.encode("utf-8")).hexdigest()[:8], 16)
        rng = np.random.default_rng(seed)
        v = rng.standard_normal(dim).astype(np.float32)
        # Normalize
        n = float(np.linalg.norm(v))
        if n > 0:
            v = v / n
        return v.tolist()


class VectorIndex:
    """hnswlib-backed vector index for semantic search."""

    def __init__(self, dim: int = EMBEDDING_DIM, path: str = INDEX_PATH):
        self.dim = dim
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.index = None
        self.id_to_label: Dict[int, str] = {}
        self.label_to_id: Dict[str, int] = {}
        self._next_id = 0
        self._load_or_create()

    def _load_or_create(self):
        if hnswlib is None:
            log.warning("hnswlib not available; semantic search will be limited")
            return
        try:
            self.index = hnswlib.Index(space="cosine", dim=self.dim)
            index_file = self.path / "index.bin"
            labels_file = self.path / "labels.json"
            if index_file.exists() and labels_file.exists():
                self.index.load_index(str(index_file))
                with open(labels_file) as f:
                    self.id_to_label = {int(k): v for k, v in json.load(f).items()}
                self.label_to_id = {v: k for k, v in self.id_to_label.items()}
                self._next_id = max(self.id_to_label.keys(), default=-1) + 1
                log.info("Loaded vector index with %d entries", len(self.id_to_label))
            else:
                self.index.init_index(max_elements=100000, ef_construction=200, M=16)
                log.info("Created new vector index")
        except Exception as e:
            log.error("Failed to initialize vector index: %s", e)
            self.index = None

    def save(self):
        if self.index is None:
            return
        try:
            self.path.mkdir(parents=True, exist_ok=True)
            self.index.save_index(str(self.path / "index.bin"))
            with open(self.path / "labels.json", "w") as f:
                json.dump({str(k): v for k, v in self.id_to_label.items()}, f)
        except Exception as e:
            log.error("Failed to save index: %s", e)

    def add(self, label: str, vector: List[float]):
        if self.index is None:
            return
        if label in self.label_to_id:
            return  # already indexed
        try:
            self.index.add_items(
                np.array([vector], dtype=np.float32),
                np.array([self._next_id]),
            )
            self.id_to_label[self._next_id] = label
            self.label_to_id[label] = self._next_id
            self._next_id += 1
        except Exception as e:
            log.error("Index add failed for %s: %s", label, e)

    def remove(self, label: str):
        if self.index is None or label not in self.label_to_id:
            return
        # hnswlib doesn't support remove; we mark for rebuild
        log.debug("Mark %s for index rebuild on next save", label)

    def search(self, query_vec: List[float], k: int = 10) -> List[Tuple[str, float]]:
        if self.index is None or len(self.id_to_label) == 0:
            return []
        try:
            labels, distances = self.index.knn_query(
                np.array([query_vec], dtype=np.float32), k=min(k, len(self.id_to_label))
            )
            results = []
            for label_id, dist in zip(labels[0], distances[0]):
                if label_id in self.id_to_label:
                    results.append((self.id_to_label[label_id], float(1.0 - dist)))
            return results
        except Exception as e:
            log.error("Index search failed: %s", e)
            return []


class TextIndex:
    """In-memory full-text index for keyword search."""

    def __init__(self):
        self.inverted_index: Dict[str, Set[str]] = defaultdict(set)
        self.file_terms: Dict[str, Set[str]] = defaultdict(set)
        self.summaries: Dict[str, str] = {}

    def add(self, path: str, content: str):
        terms = self._tokenize(content)
        for term in terms:
            self.inverted_index[term].add(path)
        self.file_terms[path] = terms
        self.summaries[path] = self._summarize(content)

    def remove(self, path: str):
        for term in self.file_terms.pop(path, set()):
            self.inverted_index[term].discard(path)
            if not self.inverted_index[term]:
                del self.inverted_index[term]
        self.summaries.pop(path, None)

    def search(self, query: str, k: int = 10) -> List[Tuple[str, float]]:
        """BM25-lite scoring."""
        terms = self._tokenize(query)
        if not terms:
            return []
        scores: Dict[str, float] = defaultdict(float)
        N = max(1, len(self.file_terms))
        for term in terms:
            if term not in self.inverted_index:
                continue
            df = len(self.inverted_index[term])
            idf = max(0.1, (N - df + 0.5) / (df + 0.5))
            for path in self.inverted_index[term]:
                tf = sum(1 for t in self.file_terms.get(path, set()) if t == term)
                if tf:
                    scores[path] += idf * (tf / (tf + 1.2))
        ranked = sorted(scores.items(), key=lambda x: x[1], reverse=True)[:k]
        return [(p, s / max(1, max(scores.values()))) for p, s in ranked]

    @staticmethod
    def _tokenize(text: str) -> Set[str]:
        out = set()
        word = []
        for c in text.lower():
            if c.isalnum() or c in "-_":
                word.append(c)
            else:
                if word:
                    out.add("".join(word))
                    word = []
        if word:
            out.add("".join(word))
        return out

    @staticmethod
    def _summarize(text: str, max_len: int = 200) -> str:
        text = " ".join(text.split())
        if len(text) <= max_len:
            return text
        return text[:max_len].rsplit(" ", 1)[0] + "..."


class SemanticFileSystem:
    """Main ai-fs daemon logic.

    The actual FUSE mount is wired up via NeuralFUSE in operations.py.
    This class holds the state: file index, vector index, embed client.
    """

    def __init__(self):
        self.embed = EmbeddingClient()
        self.vector_index = VectorIndex()
        self.text_index = TextIndex()
        self.file_entries: Dict[str, FileEntry] = {}
        self.lock = asyncio.Lock()
        self.scan_in_progress = False

    async def initialize(self):
        await self.embed.start()
        await self._initial_scan()

    async def shutdown(self):
        self.vector_index.save()
        await self.embed.stop()

    async def _initial_scan(self):
        """Index existing files under the home directory."""
        home = Path(os.environ.get("HOME", "/home/user"))
        if not home.exists():
            return
        log.info("Initial scan of %s", home)
        count = 0
        for root, dirs, files in os.walk(home):
            dirs[:] = [d for d in dirs if d not in IGNORE_DIRS]
            for fname in files:
                fpath = Path(root) / fname
                if fpath.suffix.lower() in SUPPORTED_TEXT_EXTS:
                    try:
                        await self._index_file(str(fpath))
                        count += 1
                    except Exception as e:
                        log.debug("Skip %s: %s", fpath, e)
            if count % 50 == 0 and count > 0:
                log.info("Indexed %d files so far...", count)
        self.vector_index.save()
        log.info("Initial scan complete: %d files indexed", count)

    async def _index_file(self, path: str):
        """Read, embed, and index a single file."""
        p = Path(path)
        if not p.exists() or not p.is_file():
            return
        try:
            stat_result = p.stat()
            if stat_result.st_size > 5_000_000:  # skip > 5MB
                return
            content = p.read_text(encoding="utf-8", errors="ignore")
        except (OSError, UnicodeDecodeError):
            return

        content_hash = hashlib.sha256(content.encode("utf-8")).hexdigest()
        async with self.lock:
            existing = self.file_entries.get(path)
            if existing and existing.content_hash == content_hash:
                return  # unchanged

            embedding = await self.embed.embed(content[:8000])
            tags = self._auto_tag(content)
            summary = self.text_index._summarize(content)

            entry = FileEntry(
                path=path,
                size=stat_result.st_size,
                mtime=stat_result.st_mtime,
                is_dir=False,
                content_hash=content_hash,
                embedding=embedding,
                tags=tags,
                semantic_summary=summary,
            )
            self.file_entries[path] = entry
            self.text_index.add(path, content)
            self.vector_index.add(path, embedding)

    @staticmethod
    def _auto_tag(content: str) -> Set[str]:
        """Quick heuristic auto-tagging."""
        tags: Set[str] = set()
        lower = content.lower()
        for keyword, tag in [
            ("neural", "neural"),
            ("network", "network"),
            ("kernel", "kernel"),
            ("rust", "rust"),
            ("python", "python"),
            ("security", "security"),
            ("TODO", "todo"),
            ("FIXME", "fixme"),
            ("def ", "python"),
            ("fn ", "rust"),
            ("function ", "js"),
        ]:
            if keyword in lower:
                tags.add(tag)
        return tags

    async def on_write(self, path: str):
        """Hook called after a file is written."""
        await self._index_file(path)

    async def on_unlink(self, path: str):
        """Hook called when a file is removed."""
        async with self.lock:
            self.file_entries.pop(path, None)
            self.text_index.remove(path)
            self.vector_index.remove(path)

    async def semantic_search(
        self, query: str, k: int = 10
    ) -> List[SearchResult]:
        """Hybrid search: combine vector similarity + BM25 keyword score."""
        qvec = await self.embed.embed(query)
        vector_results = self.vector_index.search(qvec, k=k * 2)
        text_results = self.text_index.search(query, k=k * 2)

        # Reciprocal rank fusion
        scores: Dict[str, float] = defaultdict(float)
        for rank, (path, _) in enumerate(vector_results):
            scores[path] += 1.0 / (60 + rank + 1)
        for rank, (path, _) in enumerate(text_results):
            scores[path] += 1.0 / (60 + rank + 1)

        ranked = sorted(scores.items(), key=lambda x: x[1], reverse=True)[:k]
        results: List[SearchResult] = []
        for path, score in ranked:
            entry = self.file_entries.get(path)
            results.append(
                SearchResult(
                    path=path,
                    score=score,
                    snippet=entry.semantic_summary if entry else None,
                    tags=sorted(entry.tags) if entry else [],
                )
            )
        return results


class NeuralFUSE(Operations):
    """FUSE operations for the semantic filesystem."""

    def __init__(self, fs: SemanticFileSystem):
        self.fs = fs

    def getattr(self, path, fh=None):
        full_path = self._translate(path)
        try:
            st = os.lstat(full_path)
        except OSError as e:
            raise FuseOSError(e.errno)
        return dict(
            (a, getattr(st, a)) for a in (
                "st_atime", "st_ctime", "st_gid", "st_mode",
                "st_mtime", "st_nlink", "st_size", "st_uid",
            )
        )

    def readdir(self, path, fh):
        full_path = self._translate(path)
        try:
            entries = [".", ".."]
            entries.extend(os.listdir(full_path))
        except OSError as e:
            raise FuseOSError(e.errno)
        for e in entries:
            yield e

    def read(self, path, size, offset, fh):
        full_path = self._translate(path)
        try:
            with open(full_path, "rb") as f:
                f.seek(offset)
                return f.read(size)
        except OSError as e:
            raise FuseOSError(e.errno)

    def write(self, path, data, offset, fh):
        full_path = self._translate(path)
        try:
            with open(full_path, "r+b") as f:
                f.seek(offset)
                f.write(data)
        except OSError as e:
            raise FuseOSError(e.errno)
        # Schedule async re-index
        asyncio.create_task(self.fs.on_write(full_path))
        return len(data)

    def create(self, path, mode, fi=None):
        full_path = self._translate(path)
        try:
            fd = os.open(full_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        except OSError as e:
            raise FuseOSError(e.errno)
        asyncio.create_task(self.fs.on_write(full_path))
        return fd

    def unlink(self, path):
        full_path = self._translate(path)
        try:
            os.unlink(full_path)
        except OSError as e:
            raise FuseOSError(e.errno)
        asyncio.create_task(self.fs.on_unlink(full_path))

    def mkdir(self, path, mode):
        full_path = self._translate(path)
        try:
            os.mkdir(full_path, mode)
        except OSError as e:
            raise FuseOSError(e.errno)

    def rmdir(self, path):
        full_path = self._translate(path)
        try:
            os.rmdir(full_path)
        except OSError as e:
            raise FuseOSError(e.errno)

    def _translate(self, path: str) -> str:
        rel = path.lstrip("/")
        full = os.path.join(MOUNT_POINT, rel)
        return full


async def cli_search(fs: SemanticFileSystem, query: str, k: int = 10):
    """CLI: semantic search."""
    results = await fs.semantic_search(query, k=k)
    if not results:
        print(f"No results for: {query!r}")
        return
    print(f"Top {len(results)} results for: {query!r}\n")
    for r in results:
        print(f"  [{r.score:.3f}] {r.path}")
        if r.snippet:
            print(f"      {r.snippet[:100]}")
        if r.tags:
            print(f"      tags: {', '.join(r.tags)}")


async def main():
    if len(sys.argv) > 1 and sys.argv[1] == "search":
        # CLI mode: semantic search
        query = " ".join(sys.argv[2:]) if len(sys.argv) > 2 else ""
        if not query:
            print("Usage: ai-fs search <query>")
            return
        fs = SemanticFileSystem()
        await fs.initialize()
        try:
            await cli_search(fs, query)
        finally:
            await fs.shutdown()
        return

    if len(sys.argv) > 1 and sys.argv[1] == "mount":
        # FUSE mount mode
        fs = SemanticFileSystem()
        await fs.initialize()
        try:
            mount = sys.argv[2] if len(sys.argv) > 2 else MOUNT_POINT
            log.info("Mounting ai-fs at %s", mount)
            FUSE(NeuralFUSE(fs), mount, foreground=True, nothreads=False)
        finally:
            await fs.shutdown()
        return

    # Default: just initialize and report
    fs = SemanticFileSystem()
    await fs.initialize()
    log.info("ai-fs initialized with %d files indexed", len(fs.file_entries))
    await fs.shutdown()


if __name__ == "__main__":
    asyncio.run(main())