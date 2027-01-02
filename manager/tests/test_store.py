import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from store import (
    ID_RE,
    NoPortAvailable,
    ProfileStore,
    allocate_port,
    new_profile_id,
)


class AllocatePortTests(unittest.TestCase):
    def test_picks_first_free_port(self):
        self.assertEqual(allocate_port(set(), 11000, 11099), 11000)
        self.assertEqual(allocate_port({11000, 11001}, 11000, 11099), 11002)

    def test_skips_used_in_middle(self):
        self.assertEqual(allocate_port({11000, 11002}, 11000, 11005), 11001)

    def test_exhausted_raises(self):
        with self.assertRaises(NoPortAvailable):
            allocate_port({11000, 11001}, 11000, 11001)


class ProfileStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.data_dir = Path(self.tmp.name) / "profiles"
        self.host_dir = Path(self.tmp.name) / "host-profiles"
        self.store = ProfileStore(self.data_dir, self.host_dir)

    def test_new_id_format(self):
        profile_id = new_profile_id()
        self.assertRegex(profile_id, ID_RE)
        self.assertEqual(len(profile_id), 16)

    def test_ensure_and_write_file_mode(self):
        self.store.ensure()
        self.assertEqual(self.data_dir.stat().st_mode & 0o777, 0o700)
        profile_id = "0123456789abcdef"
        self.store.write(profile_id, b"client\n")
        path = self.store.path(profile_id)
        self.assertEqual(path.read_bytes(), b"client\n")
        self.assertEqual(path.stat().st_mode & 0o777, 0o644)
        self.assertEqual(
            self.store.host_path(profile_id), self.host_dir / f"{profile_id}.ovpn"
        )
        self.assertFalse((self.data_dir / f".{profile_id}.tmp").exists())

    def test_ids_only_lists_valid_profile_files(self):
        self.store.ensure()
        (self.data_dir / "0123456789abcdef.ovpn").write_text("x")
        (self.data_dir / "not-an-id.ovpn").write_text("x")
        (self.data_dir / "fedcba9876543210.ovpn").mkdir()
        self.assertEqual(self.store.ids(), {"0123456789abcdef"})

    def test_delete_is_idempotent(self):
        self.store.ensure()
        profile_id = "0123456789abcdef"
        self.store.write(profile_id, b"x")
        self.assertTrue(self.store.delete(profile_id))
        self.assertFalse(self.store.delete(profile_id))
        self.assertFalse(self.store.exists(profile_id))

    def test_path_rejects_traversal(self):
        with self.assertRaises(ValueError):
            self.store.path("../etc/passwd")
        with self.assertRaises(ValueError):
            self.store.host_path("0123456789ABCDEF")


if __name__ == "__main__":
    unittest.main()
