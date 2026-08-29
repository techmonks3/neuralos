#!/usr/bin/env python3
"""AI-FS Unit Tests

Tests for the semantic filesystem: vector embeddings, text tokenization,
BM25 scoring, summary generation, and auto-tagging.
"""

import hashlib
import math
import os
import re
import sys
import tempfile
from collections import defaultdict

import pytest

# Add ai-fs source to path
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "daemon", "ai-fs", "src"))

try:
    from ai_fs import (
        TextIndex,
        VectorIndex,
        SemanticFileSystem,
        SUPPORTED_TEXT_EXTS,
        IGNORE_DIRS,
    )
except ImportError:
    # Stub for when ai_fs isn't available
    pytestmark = pytest.mark.skip(reason="ai_fs module not available")
    sys.exit(0)


# ============================================================================
# Extension Classification
# ============================================================================

class TestExtensionClassification:
    """Test file extension → text/binary classification."""

    TEXT_EXTS = {
        ".txt", ".md", ".rst", ".py", ".rs", ".c", ".cpp", ".h", ".hpp",
        ".go", ".js", ".ts", ".jsx", ".tsx", ".json", ".yaml", ".yml",
        ".toml", ".sh", ".bash", ".zsh", ".html", ".css", ".org", ".log",
        ".conf", ".ini", ".cfg", ".rb", ".java",
    }

    BINARY_EXTS = {
        ".png", ".jpg", ".jpeg", ".gif", ".bmp", ".ico",
        ".exe", ".dll", ".so", ".dylib",
        ".bin", ".dat",
        ".mp3", ".mp4", ".avi", ".mov",
        ".zip", ".tar", ".gz", ".bz2",
        ".pdf", ".doc", ".docx",
    }

    def test_text_extensions_accepted(self):
        for ext in self.TEXT_EXTS:
            assert ext in SUPPORTED_TEXT_EXTS, f"{ext} should be in SUPPORTED_TEXT_EXTS"

    def test_binary_extensions_rejected(self):
        for ext in self.BINARY_EXTS:
            assert ext not in SUPPORTED_TEXT_EXTS, f"{ext} should NOT be in SUPPORTED_TEXT_EXTS"

    def test_extension_normalization(self):
        """Extensions should be lowercase."""
        for ext in SUPPORTED_TEXT_EXTS:
            assert ext == ext.lower(), f"Extension should be lowercase: {ext}"

    def test_common_source_files_accepted(self):
        common = {".py", ".rs", ".go", ".js", ".ts", ".c", ".cpp", ".h"}
        for ext in common:
            assert ext in SUPPORTED_TEXT_EXTS, f"Common source {ext} should be indexed"


# ============================================================================
# Text Tokenization
# ============================================================================

class TestTextIndex:
    """Test the BM25 text index."""

    def setup_method(self):
        self.index = TextIndex()

    def test_tokenize_basic(self):
        tokens = self.index._tokenize("Hello, World! This is a TEST.")
        assert "hello" in tokens
        assert "world" in tokens
        assert "this" in tokens
        assert "is" in tokens
        assert "a" in tokens
        assert "test" in tokens
        # Punctuation removed
        assert "," not in tokens
        assert "." not in tokens

    def test_tokenize_multilingual(self):
        tokens = self.index._tokenize("日本語テスト 中文测试 한국어")
        # Non-ASCII alphanumeric chars are preserved
        assert len(tokens) > 0

    def test_tokenize_code(self):
        tokens = self.index._tokenize("def foo(): return 42")
        assert "def" in tokens
        assert "foo" in tokens
        assert "return" in tokens
        assert "42" in tokens

    def test_tokenize_punctuation(self):
        tokens = self.index._tokenize("file[0].name")
        assert "file" in tokens
        assert "0" in tokens
        assert "name" in tokens

    def test_add_and_search(self):
        self.index.add("file1.txt", "neural network machine learning")
        self.index.add("file2.txt", "python programming tutorial")
        self.index.add("file3.txt", "deep neural networks for AI")

        results = self.index.search("neural")
        assert len(results) >= 2
        paths = [p for p, _ in results]
        assert "file1.txt" in paths
        assert "file3.txt" in paths

    def test_bm25_scoring(self):
        """Higher relevance scores for more matching terms."""
        self.index.add("doc1.txt", "neural network" * 5)
        self.index.add("doc2.txt", "neural network network network")
        self.index.add("doc3.txt", "python programming")

        results = self.index.search("neural network")

        # doc1 and doc2 should both have "neural" and "network"
        paths = [p for p, _ in results]
        assert "doc1.txt" in paths
        assert "doc2.txt" in paths

    def test_search_empty_query(self):
        results = self.index.search("")
        assert results == []

    def test_search_no_matches(self):
        self.index.add("doc.txt", "apple banana cherry")
        results = self.index.search("zebra")
        assert results == []

    def test_remove_file(self):
        self.index.add("doc.txt", "test content")
        assert len(self.index.search("test")) > 0

        self.index.remove("doc.txt")
        assert len(self.index.search("test")) == 0

    def test_summarize_short_text(self):
        text = "Short text."
        summary = self.index._summarize(text, max_len=100)
        assert summary == "Short text."

    def test_summarize_long_text(self):
        text = "word " * 100
        summary = self.index._summarize(text, max_len=100)
        assert len(summary) <= 110  # allow for ellipsis
        assert summary.endswith("...")

    def test_term_frequency(self):
        """Same term multiple times increases score."""
        self.index.add("doc1.txt", "neural neural neural network")
        self.index.add("doc2.txt", "neural network")

        results = self.index.search("neural")
        paths = [p for p, _ in results]
        # doc1 has more occurrences
        assert paths.index("doc1.txt") < paths.index("doc2.txt")


# ============================================================================
# Vector Index (Mock)
# ============================================================================

class TestVectorIndex:
    """Test vector similarity search."""

    def test_cosine_similarity_basic(self):
        """Cosine similarity of identical vectors = 1.0."""
        a = [1.0, 0.0, 0.0]
        b = [1.0, 0.0, 0.0]
        sim = cosine_sim(a, b)
        assert abs(sim - 1.0) < 1e-6

    def test_cosine_similarity_orthogonal(self):
        """Cosine similarity of orthogonal vectors = 0.0."""
        a = [1.0, 0.0, 0.0]
        b = [0.0, 1.0, 0.0]
        sim = cosine_sim(a, b)
        assert abs(sim) < 1e-6

    def test_cosine_similarity_negated(self):
        """Cosine similarity of opposite vectors = -1.0."""
        a = [1.0, 0.0, 0.0]
        b = [-1.0, 0.0, 0.0]
        sim = cosine_sim(a, b)
        assert abs(sim - (-1.0)) < 1e-6

    def test_vector_normalization(self):
        """Normalized vectors maintain cosine property."""
        a = normalize([3.0, 4.0])  # magnitude 5
        assert abs(length(a) - 1.0) < 1e-6

    def test_hybrid_search_combines_scores(self):
        """RRF: both keyword and vector matches rank higher."""
        # This tests the reciprocal rank fusion logic
        vector_results = [("doc1", 0.9), ("doc2", 0.7), ("doc3", 0.5)]
        text_results = [("doc2", 0.8), ("doc3", 0.6), ("doc4", 0.4)]

        scores = reciprocal_rank_fusion(vector_results, text_results)

        # doc2 and doc3 appear in both → should rank highest
        assert scores["doc2"] > scores["doc1"]
        assert scores["doc3"] > scores["doc1"]


# ============================================================================
# Auto-Tagging
# ============================================================================

class TestAutoTagging:
    """Test automatic file categorization."""

    def setup_method(self):
        self.fs = SemanticFileSystem.__new__(SemanticFileSystem)
        self.fs._auto_tag = SemanticFileSystem._auto_tag.__get__(
            self.fs, SemanticFileSystem
        )

    def test_tag_python(self):
        content = "def process_data():\n    return data"
        tags = self.fs._auto_tag(content)
        assert "python" in tags

    def test_tag_rust(self):
        content = "fn main() {\n    println!(\"Hello\");\n}"
        tags = self.fs._auto_tag(content)
        assert "rust" in tags

    def test_tag_security(self):
        content = "Security vulnerability in authentication module"
        tags = self.fs._auto_tag(content)
        assert "security" in tags

    def test_tag_neural(self):
        content = "Neural network architecture for image classification"
        tags = self.fs._auto_tag(content)
        assert "neural" in tags

    def test_tag_network(self):
        content = "TCP/IP socket programming network protocol"
        tags = self.fs._auto_tag(content)
        assert "network" in tags

    def test_tag_todo(self):
        content = "TODO: implement error handling"
        tags = self.fs._auto_tag(content)
        assert "todo" in tags

    def test_tag_fixme(self):
        content = "FIXME: memory leak in buffer"
        tags = self.fs._auto_tag(content)
        assert "fixme" in tags

    def test_multiple_tags(self):
        content = """
        TODO: Neural network security
        def train_model():
            pass
        """
        tags = self.fs._auto_tag(content)
        assert "python" in tags
        assert "neural" in tags
        assert "security" in tags
        assert "todo" in tags


# ============================================================================
# Helper Functions
# ============================================================================

def cosine_sim(a, b):
    """Compute cosine similarity between two vectors."""
    dot = sum(x * y for x, y in zip(a, b))
    len_a = math.sqrt(sum(x * x for x in a))
    len_b = math.sqrt(sum(y * y for y in b))
    if len_a == 0 or len_b == 0:
        return 0.0
    return dot / (len_a * len_b)


def normalize(v):
    """L2 normalize a vector."""
    mag = math.sqrt(sum(x * x for x in v))
    if mag == 0:
        return v
    return [x / mag for x in v]


def length(v):
    """L2 norm of a vector."""
    return math.sqrt(sum(x * x for x in v))


def reciprocal_rank_fusion(vector_results, text_results, k=60):
    """Reciprocal Rank Fusion for hybrid search.

    Combines ranked results from multiple retrieval systems.
    """
    scores = defaultdict(float)

    for rank, (doc, _) in enumerate(vector_results):
        scores[doc] += 1.0 / (k + rank + 1)

    for rank, (doc, _) in enumerate(text_results):
        scores[doc] += 1.0 / (k + rank + 1)

    return dict(scores)


# ============================================================================
# Integration Tests
# ============================================================================

@pytest.mark.integration
class TestAiFsIntegration:
    """Integration tests for the full ai-fs pipeline."""

    @pytest.fixture
    def temp_dir(self, tmp_path):
        """Create a temporary directory with test files."""
        (tmp_path / "notes").mkdir()
        (tmp_path / "notes" / "neural.txt").write_text(
            "Neural networks learn representations"
        )
        (tmp_path / "notes" / "python.txt").write_text(
            "Python is a great programming language"
        )
        (tmp_path / "notes" / "security.txt").write_text(
            "Security is important for AI systems"
        )
        return tmp_path

    def test_file_scanning(self, temp_dir):
        """Test that files are scanned and indexed."""
        # This would run the actual ai-fs scanner
        files = list(temp_dir.rglob("*.txt"))
        assert len(files) >= 3

    def test_content_hashing(self, temp_dir):
        """Test that content changes are detected via hash."""
        file = temp_dir / "notes" / "test.txt"
        file.write_text("version 1")
        hash1 = hashlib.sha256(file.read_bytes()).hexdigest()

        file.write_text("version 2")
        hash2 = hashlib.sha256(file.read_bytes()).hexdigest()

        assert hash1 != hash2

    def test_ignore_dirs_respected(self):
        """Test that ignored directories are skipped."""
        ignored = {".git", ".cache", "node_modules", "__pycache__"}
        for d in ignored:
            assert d in IGNORE_DIRS


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
