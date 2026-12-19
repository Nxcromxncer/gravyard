import argparse
import hashlib
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

from core.cli import common_flags
from crypto.blockchain import hash_explorer, merkle_tree


def make_args(module, argv):
    parser = argparse.ArgumentParser(parents=[common_flags()])
    module.add_arguments(parser)
    return parser.parse_args(argv)


def run_json(module, argv):
    args = make_args(module, [*argv, "--json"])
    buf = io.StringIO()
    with redirect_stdout(buf), redirect_stderr(io.StringIO()):
        rc = module.run(args)
    return rc, json.loads(buf.getvalue())


LINES = ["tx alice->bob 1.0", "tx bob->carol 0.5", "tx carol->dave 0.25",
         "tx dave->erin 0.125", "tx erin->frank 0.0625"]


class TestMerkle(unittest.TestCase):
    def _proof(self, index, tmp):
        leaves = "\n".join(LINES)
        rc, record = run_json(merkle_tree, ["proof", "--text", leaves, "--index", str(index)])
        return rc, record

    def test_build_root_and_depth(self):
        rc, record = run_json(merkle_tree, ["build", "--text", "\n".join(LINES)])
        self.assertEqual(rc, 0)
        self.assertEqual(record["leaves"], 5)
        self.assertEqual(record["depth"], 3)  # 5 -> (pad 6) -> 3 -> (pad 4) -> 2 -> 1
        # independent root recomputation with per-level odd-node padding
        cur = [hashlib.sha256(l.encode()).digest() for l in LINES]
        depth = 0
        while len(cur) > 1:
            if len(cur) % 2:
                cur = cur + [cur[-1]]
            cur = [hashlib.sha256(cur[i] + cur[i + 1]).digest() for i in range(0, len(cur), 2)]
            depth += 1
        self.assertEqual(depth, 3)
        self.assertEqual(record["root"], cur[0].hex())

    def test_every_leaf_proves_inclusion(self):
        for index in range(len(LINES)):
            _, proof = self._proof(index, None)
            with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
                json.dump(proof | {"magic": "gravyard-merkle-proof"}, fh)
                proof_path = fh.name
            rc, _ = run_json(merkle_tree, ["verify", "--proof", proof_path, "--leaf", LINES[index]])
            self.assertEqual(rc, 0, f"leaf {index} should prove inclusion")
            Path(proof_path).unlink()

    def test_wrong_leaf_fails(self):
        _, proof = self._proof(0, None)
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({**proof, "magic": "gravyard-merkle-proof"}, fh)
            proof_path = fh.name
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as ctx:
                merkle_tree.run(make_args(merkle_tree, ["verify", "--proof", proof_path,
                                                        "--leaf", "tx alice->bob 2.0"]))
        self.assertEqual(ctx.exception.code, 1)
        Path(proof_path).unlink()

    def test_wrong_root_fails(self):
        _, proof = self._proof(1, None)
        forged_root = "ab" * 32
        with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as fh:
            json.dump({**proof, "magic": "gravyard-merkle-proof"}, fh)
            proof_path = fh.name
        args = make_args(merkle_tree, ["verify", "--proof", proof_path,
                                       "--leaf", LINES[1], "--root", forged_root])
        with redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit):
                merkle_tree.run(args)
        Path(proof_path).unlink()

    def test_single_leaf_tree(self):
        rc, record = run_json(merkle_tree, ["build", "--text", "only leaf"])
        self.assertEqual(rc, 0)
        self.assertEqual(record["root"], hashlib.sha256(b"only leaf").hexdigest())
        self.assertEqual(record["depth"], 0)

    def test_raw_hex_leaves(self):
        rc, record = run_json(merkle_tree, ["build", "--leaves-hex", "aabb,ccdd"])
        self.assertEqual(rc, 0)
        expected = hashlib.sha256(bytes.fromhex("aabb") + bytes.fromhex("ccdd")).hexdigest()
        self.assertEqual(record["root"], expected)

    def test_proof_out_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "proof.json"
            rc, _ = run_json(merkle_tree, ["proof", "--text", "\n".join(LINES),
                                           "--index", "3", "--out", str(out)])
            self.assertEqual(rc, 0)
            proof = json.loads(out.read_text())
            self.assertEqual(proof["magic"], "gravyard-merkle-proof")
            self.assertEqual(proof["index"], 3)
            self.assertEqual(len(proof["steps"]), 3)


class TestChain(unittest.TestCase):
    def _mine(self, tmp, blocks=4, difficulty=2):
        out = Path(tmp) / "chain.json"
        rc, rows = run_json(hash_explorer, ["mine", "--blocks", str(blocks),
                                            "--difficulty", str(difficulty), "--out", str(out)])
        return rc, out, rows

    def test_mine_produces_valid_pow_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc, chain_path, rows = self._mine(tmp)
            self.assertEqual(rc, 0)
            self.assertEqual(len(rows), 4)
            document = json.loads(chain_path.read_text())
            blocks = document["blocks"]
            self.assertEqual(blocks[0]["prev_hash"], "0" * 64)
            for block, prev in zip(blocks[1:], blocks):
                self.assertEqual(block["prev_hash"], prev["hash"])
            for block in blocks:
                self.assertTrue(block["hash"].startswith("00"))

    def test_verify_passes_clean_chain(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, chain_path, _ = self._mine(tmp)
            rc, record = run_json(hash_explorer, ["verify", "--file", str(chain_path)])
            self.assertEqual(rc, 0)
            self.assertEqual(record["broken"], 0)

    def test_verify_catches_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            _, chain_path, _ = self._mine(tmp)
            rc, _ = run_json(hash_explorer, ["tamper", "--file", str(chain_path),
                                             "--block", "1", "--data", "rewritten history",
                                             "--out", str(Path(tmp) / "bad.json")])
            self.assertEqual(rc, 0)
            # naive tamper: data rewritten, stored hash left stale
            rc, record = run_json(hash_explorer, ["verify", "--file", str(Path(tmp) / "bad.json")])
            self.assertEqual(rc, 1)
            statuses = {r["block"]: r["status"] for r in record["results"]}
            self.assertEqual(statuses[1], "broken")

            # smarter tamper: also recompute the block hash — now the content
            # matches but the new hash almost certainly misses the PoW target,
            # and block 2's prev_hash no longer matches the recomputed hash
            document = json.loads((Path(tmp) / "bad.json").read_text())
            block = document["blocks"][1]
            payload = {k: block[k] for k in ("index", "timestamp", "data", "prev_hash", "nonce")}
            block["hash"] = hashlib.sha256(
                json.dumps(payload, sort_keys=True).encode()).hexdigest()
            smarter = Path(tmp) / "smarter.json"
            smarter.write_text(json.dumps(document))
            rc, record = run_json(hash_explorer, ["verify", "--file", str(smarter)])
            self.assertEqual(rc, 1)
            statuses = {r["block"]: (r["status"], r["detail"]) for r in record["results"]}
            self.assertIn("proof-of-work", statuses[1][1])
            self.assertEqual(statuses[2][0], "broken")  # the cascade appears here

    def test_verify_rejects_non_chain_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            junk = Path(tmp) / "junk.json"
            junk.write_text('{"hello": "world"}')
            with self.assertRaises(SystemExit):
                hash_explorer.main(["verify", "--file", str(junk)])

    def test_difficulty_cap(self):
        with self.assertRaises(SystemExit):
            hash_explorer.main(["mine", "--difficulty", "9"])


if __name__ == "__main__":
    unittest.main()
