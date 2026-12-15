"""Testes do GeneShield (unittest, biblioteca padrão)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from geneshield import (
    detect_identifiers,
    main,
    parse_fasta,
    protect,
    pseudonym_for,
    verify,
)

SAMPLE = """>amostra1 paciente=Maria Exemplo cpf 123.456.789-09 nascimento 01/02/1990 maria.exemplo@exemplo.com
ATGGCCATTGTAATGGGCCGCTGAAAGGGTGCCCGATAG
>Homo sapiens referencia sintetica
AAACCCGGGTTTAAACCCGGGTTT
"""


class TestDetection(unittest.TestCase):
    def rules(self, header):
        return {f.rule for f in detect_identifiers(header)}

    def test_detects_email_cpf_date_keyword_and_name(self):
        rules = self.rules(
            "amostra paciente=Maria Exemplo cpf 123.456.789-09 "
            "nascimento 01/02/1990 maria.exemplo@exemplo.com"
        )
        self.assertTrue(
            {"email", "cpf_like", "date", "personal_keyword", "name_like"}
            <= rules
        )

    def test_detects_phone_and_iso_date(self):
        rules = self.rules("coleta 2026-01-15 telefone (19) 99999-0000")
        self.assertIn("date", rules)
        self.assertIn("phone_like", rules)

    def test_clean_scientific_header_has_no_findings(self):
        self.assertEqual(
            detect_identifiers("Homo sapiens gene de referencia sintetico"),
            [],
        )

    def test_plain_sample_id_has_no_findings(self):
        self.assertEqual(detect_identifiers("controle_negativo lote 42"), [])


class TestPseudonym(unittest.TestCase):
    def test_stable_with_same_salt(self):
        salt = b"salt-de-teste"
        self.assertEqual(
            pseudonym_for("cabecalho x", salt),
            pseudonym_for("cabecalho x", salt),
        )

    def test_changes_with_different_salt(self):
        self.assertNotEqual(
            pseudonym_for("cabecalho x", b"salt-a"),
            pseudonym_for("cabecalho x", b"salt-b"),
        )

    def test_format(self):
        self.assertRegex(pseudonym_for("x", b"s"), r"^GS-[0-9a-f]{12}$")


class TestProtectVerifyReport(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.input = self.dir / "input.fasta"
        self.input.write_text(SAMPLE, encoding="utf-8")
        self.out = self.dir / "out"
        self.manifest = protect(self.input, self.out, None)

    def tearDown(self):
        self.tmp.cleanup()

    def test_outputs_exist(self):
        for name in ("protected.fasta", "manifest.json", "report.html",
                     "audit.jsonl", "id_map.sensitive.json",
                     "salt.sensitive.txt"):
            self.assertTrue((self.out / name).exists(), name)

    def test_protected_fasta_has_no_identifiers(self):
        text = (self.out / "protected.fasta").read_text(encoding="utf-8")
        for leak in ("Maria", "123.456.789-09", "maria.exemplo@exemplo.com",
                     "01/02/1990", "paciente"):
            self.assertNotIn(leak, text)
        records = parse_fasta(text)
        self.assertTrue(all(r.header.startswith("GS-") for r in records))

    def test_sequences_preserved(self):
        original = parse_fasta(SAMPLE)
        protected = parse_fasta(
            (self.out / "protected.fasta").read_text(encoding="utf-8"))
        self.assertEqual([r.sequence for r in original],
                         [r.sequence for r in protected])

    def test_map_is_separate_and_marked_sensitive(self):
        data = json.loads(
            (self.out / "id_map.sensitive.json").read_text(encoding="utf-8"))
        self.assertIn("SENSÍVEL", data["_WARNING"])
        self.assertEqual(len(data["map"]), 2)

    def test_audit_has_no_sequences_or_original_headers(self):
        audit_text = (self.out / "audit.jsonl").read_text(encoding="utf-8")
        self.assertNotIn("ATGGCCATTGTA", audit_text)
        self.assertNotIn("Maria", audit_text)
        events = [json.loads(line)["event"]
                  for line in audit_text.splitlines() if line.strip()]
        self.assertIn("protect_started", events)
        self.assertIn("protect_finished", events)

    def test_report_has_counts_but_no_identifiers(self):
        report = (self.out / "report.html").read_text(encoding="utf-8")
        self.assertIn("ÍNTEGRO", report)
        for leak in ("Maria", "123.456.789-09", "maria.exemplo"):
            self.assertNotIn(leak, report)

    def test_verify_ok_then_tamper_detected(self):
        self.assertEqual(
            verify(self.out / "protected.fasta", self.out / "manifest.json"),
            [],
        )
        tampered = self.dir / "tampered.fasta"
        text = (self.out / "protected.fasta").read_text(encoding="utf-8")
        tampered.write_text(text.replace("ATGGCC", "ATGGCT", 1),
                            encoding="utf-8")
        problems = verify(tampered, self.out / "manifest.json")
        self.assertTrue(problems)
        self.assertTrue(any("adulterada" in p for p in problems))

    def test_verify_detects_removed_record(self):
        text = (self.out / "protected.fasta").read_text(encoding="utf-8")
        first_only = text.split(">")[1]
        reduced = self.dir / "reduced.fasta"
        reduced.write_text(">" + first_only, encoding="utf-8")
        self.assertTrue(verify(reduced, self.out / "manifest.json"))

    def test_cli_protect_and_verify_exit_codes(self):
        out2 = self.dir / "out2"
        self.assertEqual(
            main(["protect", str(self.input), "--out-dir", str(out2)]), 0)
        self.assertEqual(
            main(["verify", str(out2 / "protected.fasta"),
                  str(out2 / "manifest.json")]), 0)
        self.assertEqual(main(["report", "--dir", str(out2)]), 0)


if __name__ == "__main__":
    unittest.main()
