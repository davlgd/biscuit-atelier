"""Offline end-to-end examples. The two station processes use scripted peripherals."""

import json
import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from demo import OUT, call, compare, issue, transfer


class Workshop(unittest.TestCase):
    def setUp(self):
        self.boards = {}
        for name in "AB":
            p = subprocess.Popen(
                [OUT / ("host-" + os.environ["STATION_" + name] + "-" + name)],
                text=True,
                stdin=subprocess.PIPE,
                stdout=subprocess.PIPE,
            )
            self.boards[name] = p
            self.addCleanup(self.stop, p)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.public = Path(tmp.name)
        for key in ("public.bin", "public-p256.bin", "public-p384.bin"):
            shutil.copyfile(OUT / key, self.public / key)
        self.root = issue({"action": "issue", "rights": ["read", "record", "open"]})

    def stop(self, p):
        p.stdin.close()
        p.stdout.close()
        self.assertEqual(p.wait(timeout=3), 0)

    def send(self, line, board="A"):
        p = self.boards[board]
        p.stdin.write(line + "\n")
        p.stdin.flush()

    def expect(self, op, token, status, board="A"):
        self.send(
            op + " " + (token["share"] if isinstance(token, dict) else token), board
        )
        result = json.loads(self.boards[board].stdout.readline())
        self.assertEqual((result["station"], result["status"]), (board, status))
        if status != "allow":
            self.assertEqual(
                (result["temp"], result["count"], result["last"]), (0, 0, 0)
            )
        return result

    def child(self, parent, rule):
        child = issue(
            {"action": "append", "token": parent["token"], "rule": rule}, self.public
        )
        self.assertEqual(child["blocks"][:-1], parent["blocks"])
        return child

    def grant(self, alg):
        return issue({"action": "issue", "algorithm": alg,
                      "rights": ["read", "record", "open"]})

    def test_selection(self):
        self.assertEqual(self.root["algorithm"], "ed25519")
        for alg in ("", "unknown", None, 1):
            with self.assertRaises(ValueError):
                self.grant(alg)
        with self.assertRaises(ValueError):
            issue({"action": "append", "algorithm": "p384", "rule": "reader",
                   "token": self.root["token"]}, self.public)

    def test_signatures(self):
        import base64

        settings = self.public / "network.json"
        settings.write_text(json.dumps({"ssid": "Demo", "password": "fixture"}))
        for alg in ("ed25519", "p256", "p384"):
            with self.subTest(alg=alg):
                root = self.grant(alg)
                self.expect("open", root, "allow")
                self.expect("record", root, "allow")
                token = root
                for rule in ("team", "reader", "saved", "window", "A"):
                    token = self.child(token, rule)
                    self.assertEqual(token["algorithm"], alg)
                self.assertLessEqual(len(token["share"]), 2048)
                copy = issue({"action": "inspect", "token": token["share"]}, self.public)
                self.assertEqual(copy["algorithm"], alg)
                self.assertTrue(copy["sealed"])
                self.assertTrue(transfer(copy["share"], settings)["url"])
                self.assertEqual(self.expect("read", copy, "allow")["alg"], alg)
                self.assertEqual(self.expect("record", copy, "deny")["alg"], alg)
                event = self.activity()[0]
                self.assertEqual(event["alg"], alg)
                identifier = copy["blocks"][-1]["id"]
                self.assertEqual(event["ref"], identifier[:16] if alg == "ed25519" else identifier[-16:])
                self.assertEqual(self.expect("read", token["token"], "invalid")["alg"], "")
                self.expect("+revoke", root, "stored")
                self.send("REBOOT")
                self.expect("read", token, "revoked")
                self.expect("+revoke", token, "duplicate")
                # Even under a revoked parent, only authenticate complete proofs.
                data = bytearray(base64.urlsafe_b64decode(token["share"] + "=="))
                data[-1] ^= 1
                bad = base64.urlsafe_b64encode(data).decode()
                self.assertEqual(self.expect("+revoke", bad, "invalid")["alg"], "")
                self.assertEqual(self.activity()[0]["ref"], "")

    def dump(self, board):
        self.send("DUMP", board)
        return bytes.fromhex(self.boards[board].stdout.readline())

    def load(self, blob, board):
        self.send("LOAD " + blob.hex(), board)
        self.send("REBOOT", board)

    def test_migration(self):
        old = bytes([1, 1]) + bytes.fromhex(self.root["blocks"][0]["id"])
        self.load(old, "A")
        self.expect("read", self.root, "revoked")
        self.assertEqual(self.dump("A"), old)
        small, big = self.grant("p256"), self.grant("p384")
        self.expect("+revoke", small, "stored")
        self.assertEqual(self.dump("A")[:4], bytes([2, 2, 0, 64]))
        self.load(self.dump("A"), "B")
        self.expect("read", small, "revoked", "B")
        self.expect("+revoke", big, "stored", "B")
        self.load(self.dump("B"), "A")
        for token in (self.root, small, big):
            self.expect("read", self.child(token, "reader"), "revoked")
        for tag, token in enumerate((small, big), 1):
            alt = bytes.fromhex(token["blocks"][0]["equivalent"])
            self.load(bytes([2, 1, tag, len(alt)]) + alt, "A")
            self.expect("read", token, "revoked")
            self.expect("read", self.root, "allow")
        for blob in (old[:-1], old + bytes(1), bytes([2, 17]), bytes([2, 1, 1]),
                     bytes([2, 1, 3, 64]) + bytes(64), bytes([2, 0, 0]),
                     bytes([2, 1, 2, 105]) + bytes(105), bytes([2, 1, 2, 8])):
            self.load(blob, "A")
            self.expect("read", self.root, "storage")

    def test_two_engines(self):
        reader = self.child(self.root, "reader")
        local = self.child(reader, "A")
        for station in "AB":
            self.expect("read", reader, "allow", station)
            self.expect("record", reader, "deny", station)
            self.expect("read", local, "allow" if station == "A" else "deny", station)
        self.expect("+revoke", reader, "stored")
        self.expect("read", local, "revoked")
        self.expect("read", reader, "allow", "B")

    def test_comparison(self):
        from unittest.mock import patch

        def read(board, op, token):
            self.assertEqual(op, "read")
            self.send("+read " + token, board)
            return json.loads(self.boards[board].stdout.readline())

        token = self.child(self.root, "A")["share"]
        with patch("demo.call") as invoke:
            with self.assertRaises(ValueError):
                compare("A", "B", self.root["token"])
            invoke.assert_not_called()
        with patch("demo.call", read):
            pair = compare("A", "B", token)
            self.assertEqual([r["status"] for r in pair["results"]], ["allow", "deny"])
            self.assertNotIn(token, json.dumps(pair))
            with self.assertRaises(ValueError):
                compare("A", None, token)

    def test_roundtrip(self):
        child = self.child(self.root, "reader")
        self.expect("read", child["token"], "invalid")
        self.expect("read", "a" * 2049, "invalid")
        self.expect("read", "", "invalid")
        for key in ("token", "share"):
            file = self.public / "demo.biscuit"
            file.write_text(child[key])
            copy = issue({"action": "inspect", "token": file.read_text()}, self.public)
            self.assertEqual(copy["blocks"], child["blocks"])
            self.assertEqual(copy["sealed"], key == "share")
        sealed = issue({"action": "seal", "token": child["token"]}, self.public)
        self.assertTrue(sealed["sealed"])
        self.expect("read", sealed, "allow")
        with self.assertRaises(ValueError):
            self.child(sealed, "A")
        with self.assertRaises(ValueError):
            transfer(child["token"], self.public / "network.json")
        settings = self.public / "network.json"
        settings.write_text(json.dumps({"ssid": "Demo", "password": "fixture"}))
        self.assertTrue(
            transfer(sealed["share"], settings)["url"].startswith("data:image/png;")
        )
        with self.assertRaises(ValueError):
            issue({"action": "issue", "rights": ["open"]}, self.public)

    def test_restrictions(self):
        team = self.child(self.root, "team")
        reader = self.child(team, "reader")
        self.assertEqual(reader["profile"]["rights"], ["read"])
        self.assertEqual(team["profile"]["rights"], ["read", "record"])
        local = self.child(reader, "A")
        imported = issue({"action": "inspect", "token": local["token"]}, self.public)
        self.assertEqual(imported["profile"]["checks"], ["team", "reader", "A"])
        for rule in ["team", "reader", "A", "B"]:
            with self.assertRaises(ValueError):
                self.child(imported, rule)
        for rule in ["saved", "window"]:
            with self.assertRaises(ValueError):
                self.child(self.child(imported, rule), rule)
        for rights in [["read"], ["open"], ["record"], ["read", "record"]]:
            grant = issue({"action": "issue", "rights": rights})
            with self.assertRaises(ValueError):
                self.child(grant, "team")
            if rights != ["read", "record"]:
                with self.assertRaises(ValueError):
                    self.child(grant, "reader")
        sibling = self.child(self.root, "B")
        self.assertEqual(sibling["profile"]["checks"], ["B"])

    def test_context(self):
        root = self.root
        read = issue({"action": "issue", "rights": ["read"]})
        self.expect("open", read, "deny")
        with self.assertRaises(ValueError):
            self.child(read, "team")
        self.expect("record", self.child(read, "A"), "deny")
        team = self.child(root, "team")
        self.expect("open", team, "deny")
        reader = self.child(team, "reader")
        visitor = self.child(reader, "window")
        saved = self.child(visitor, "saved")
        local = self.child(saved, "A")
        with self.assertRaises(ValueError):
            self.child(local, "A")
        self.expect("record", reader, "deny")
        self.assertEqual(self.expect("read", root, "allow")["count"], 0)
        self.expect("read", visitor, "deny")
        for board in "AB":
            self.expect("open", root, "allow", board)
            self.expect("read", saved, "deny", board)
            self.expect("record", team, "allow", board)
            self.expect("read", saved, "allow", board)
        self.expect("read", local, "deny", "B")
        remote = self.child(saved, "B")
        self.expect("read", remote, "deny")
        self.expect("read", remote, "allow", "B")
        result = self.expect("read", local, "allow")
        self.assertEqual((result["count"], result["last"]), (1, 234))
        self.send("EXPIRE")
        self.expect("read", visitor, "deny")
        self.send("REBOOT")
        self.expect("read", visitor, "deny")
        self.assertEqual(self.expect("read", reader, "allow")["count"], 0)

    def activity(self):
        self.send("+activity ")
        result = json.loads(self.boards["A"].stdout.readline())
        self.assertEqual(result["status"], "activity")
        return result["events"]

    def test_activity(self):
        self.assertEqual(self.activity(), [])
        self.expect("activity", "", "invalid")
        self.expect("+info", "", "ready")
        self.assertEqual(self.activity(), [])
        reader = self.child(self.root, "reader")
        ref = reader["blocks"][-1]["id"][:16]
        self.expect("read", reader, "allow")
        first = self.activity()
        self.assertEqual(len(first), 1)
        self.assertEqual(first, self.activity())
        self.assertEqual(
            (first[0]["via"], first[0]["ref"], first[0]["temp"]), ("HTTP", ref, 234)
        )
        self.expect("+record", reader, "deny")
        self.expect("read", reader["token"], "invalid")
        self.send("SENSOR")
        self.expect("read", reader, "sensor")
        self.expect("+revoke", reader, "stored")
        self.expect("read", reader, "revoked")
        self.expect("+clear", "CLEAR", "cleared")
        events = self.activity()
        self.assertEqual(
            [e["status"] for e in events],
            ["cleared", "revoked", "stored", "sensor", "invalid", "deny", "allow"],
        )
        self.assertEqual([e["ref"] for e in events], ["", ref, ref, ref, "", ref, ref])
        self.assertTrue(all(e["temp"] is None for e in events[:-1]))
        self.assertEqual(events[5]["via"], "USB")
        self.send("REBOOT")
        self.assertEqual(self.activity(), [])
        expected = []
        for i in range(63):
            command = ("+read", "record", "read")[i % 3]
            self.expect(command, reader, "deny" if command == "record" else "allow")
            expected.insert(
                0, ("USB" if command.startswith("+") else "HTTP", command.lstrip("+"))
            )
            if i in (19, 20, 62):
                rows = self.activity()
                self.assertEqual([(e["via"], e["op"]) for e in rows], expected[:20])
                self.assertNotIn(reader["share"], json.dumps(rows))

    def test_activity_frame(self):
        class Link:
            def write(self, frame):
                nonce = frame.split()[1]
                data = json.dumps(
                    {"status": "activity", "events": ["x" * 3700]}
                ).encode()
                self.row = b"A1 " + nonce + b" " + data + b"\n"
                return len(frame)

            def readline(self, limit):
                n = min(limit, 197)
                part, self.row = self.row[:n], self.row[n:]
                return part

        self.assertEqual(len(call(Link(), "activity")["events"][0]), 3700)

    def test_sensor(self):
        self.send("SENSOR")
        self.expect("record", self.root, "sensor")
        self.send("SENSOR")
        self.assertEqual(self.expect("read", self.root, "allow")["count"], 0)

    def test_storage(self):
        team = self.child(self.root, "team")
        reader = self.child(team, "reader")
        other = self.child(self.root, "reader")
        self.expect("revoke", team, "invalid")
        self.expect("+revoke", team, "stored")
        self.expect("+revoke", team, "duplicate")
        self.expect("clear", "CLEAR", "invalid")
        self.expect("+clear", "no", "invalid")
        self.send("REBOOT")
        for token in (team, reader):
            self.expect("read", token, "revoked")
        self.expect("read", other, "allow")
        self.expect("read", self.root, "allow")
        self.expect("read", reader, "allow", "B")
        replacement = self.child(self.root, "team")
        self.assertNotEqual(team["blocks"][-1]["id"], replacement["blocks"][-1]["id"])
        self.expect("read", replacement, "allow")
        self.expect("read", team, "revoked")
        for i in range(15):
            self.expect("+revoke", self.child(self.root, "reader"), "stored")
        self.expect("+revoke", other, "full")
        self.expect("+revoke", team, "duplicate")
        self.expect("read", other, "allow")
        self.send("FAIL")
        self.expect("+clear", "CLEAR", "storage")
        self.expect("read", other, "storage")
        self.send("REBOOT")
        self.expect("read", reader, "revoked")
        self.expect("+clear", "CLEAR", "cleared")
        self.send("REBOOT")
        self.expect("read", reader, "allow")
        self.send("FAIL")
        self.expect("+revoke", other, "storage")
        self.expect("read", self.root, "storage")


if __name__ == "__main__":
    unittest.main()
