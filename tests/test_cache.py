import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from threat_inspector.cache import ResponseCache


class TestCache(unittest.TestCase):
    def test_set_get_and_clear(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache = ResponseCache(Path(tmp) / "test.db")
            self.assertIsNone(cache.get("missing"))
            cache.set("k1", {"hello": "world"}, ttl=60)
            self.assertEqual(cache.get("k1"), {"hello": "world"})
            self.assertEqual(cache.clear(), 1)
            self.assertIsNone(cache.get("k1"))

    def test_expired_entry_returns_none(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cache = ResponseCache(Path(tmp) / "test.db")
            with patch("threat_inspector.cache.time.time", return_value=100.0):
                cache.set("k1", {"a": 1}, ttl=10)
            with patch("threat_inspector.cache.time.time", return_value=200.0):
                self.assertIsNone(cache.get("k1"))
