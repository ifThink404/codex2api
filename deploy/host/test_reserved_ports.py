import argparse
import contextlib
import io
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import reserved_ports as repair


class KernelFile:
    """Model proc_do_large_bitmap short writes and per-descriptor offsets."""

    def __init__(self, before):
        self.value = before
        self.writes = []

    @contextlib.contextmanager
    def open(self, mode, buffering):
        if mode == "rb":
            yield io.BytesIO((self.value + "\n").encode())
            return
        kernel = self

        class Descriptor:
            first = True

            def write(self, data):
                data = bytes(data)
                count = data.rfind(b",", 0, 4095) + 1 if len(data) > 4095 else len(data)
                piece = data[:count].decode().strip(",\n")
                kernel.value = piece if self.first else kernel.value + "," + piece
                self.first = False
                kernel.writes.append(count)
                return count

        yield Descriptor()


class PortRepairTest(unittest.TestCase):
    def test_large_list_and_guarded_rollback(self):
        with tempfile.TemporaryDirectory() as work:
            config = Path(work, "99.conf")
            backup = Path(work, "backup.json")
            desired = ",".join(map(str, range(12000, 13600, 2))) + ",49100-49103"
            config.write_text("net.ipv4.ip_local_reserved_ports = " + desired + "\n")
            args = argparse.Namespace(config=config, backup=backup, apply=False, restore=None)
            kernel = KernelFile("12000")
            with patch.object(repair, "KEY", kernel), patch.object(repair, "boot_id", return_value="test-boot"):
                self.assertEqual(repair.run(args), 1)
                self.assertEqual(kernel.writes, [])
                args.apply = True
                self.assertEqual(repair.run(args), 0)
                self.assertGreater(len(kernel.writes), 1)
                self.assertEqual(repair.ports(kernel.value), repair.ports(desired))
                self.assertEqual(repair.run(args), 0)
                args.restore = backup
                kernel.value += ",60000"
                with self.assertRaises(ValueError):
                    repair.run(args)
                kernel.value = desired
                self.assertEqual(repair.run(args), 0)
                self.assertEqual(kernel.value, "12000")

    def test_malformed_last_assignment_does_not_use_earlier_value(self):
        with tempfile.TemporaryDirectory() as work:
            config = Path(work, "99.conf")
            config.write_text("net.ipv4.ip_local_reserved_ports = 49100-49103\n"
                              "net.ipv4.ip_local_reserved_ports = invalid\n")
            with self.assertRaises(ValueError):
                repair.configured(config)

    def test_reject_config_that_drops_existing_ports(self):
        with tempfile.TemporaryDirectory() as work:
            config = Path(work, "99.conf")
            config.write_text("net.ipv4.ip_local_reserved_ports = 49100-49103\n")
            args = argparse.Namespace(config=config, backup=Path(work, "unused"), apply=True, restore=None)
            kernel = KernelFile("10001")
            with patch.object(repair, "KEY", kernel), self.assertRaises(ValueError):
                repair.run(args)
            self.assertFalse(args.backup.exists())
            self.assertEqual(kernel.writes, [])


if __name__ == "__main__":
    unittest.main()
