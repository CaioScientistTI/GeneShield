"""Testes do módulo anti-golpe (scam_shield) — dados 100% sintéticos."""

import json
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from scam_shield import (  # noqa: E402
    analyze_pix_key,
    analyze_qr_payload,
    analyze_text,
    analyze_url,
    main,
)

QR_VALID = (
    "00020101021126580014br.gov.bcb.pix0136123e4567-e89b-42d3-a456-"
    "426614174000520400005303986540510.005802BR5912LOJA EXEMPLO"
    "6009SAO PAULO62110507PEDIDO16304AB48"
)
QR_GENERIC_NAME = (
    "00020101021126580014br.gov.bcb.pix0136123e4567-e89b-42d3-a456-"
    "426614174000520400005303986540510.005802BR5903PIX"
    "6009SAO PAULO62110507PEDIDO163041ADC"
)


def ids(analysis):
    return {s.id for s in analysis.signals}


class TestText(unittest.TestCase):
    def test_classic_whatsapp_pix_scam_is_red(self):
        a = analyze_text(
            "Oi mãe, troquei de número, esse é meu número novo. "
            "Preciso urgente: faz um Pix de R$ 900 agora mesmo e "
            "não conta pra ninguém, é sigilo."
        )
        self.assertEqual(a.level, "vermelho")
        self.assertGreaterEqual(a.score, 60)
        self.assertTrue(
            {"numero_novo", "urgencia", "pedido_pix", "sigilo"} <= ids(a))

    def test_bank_impersonation_and_code_request_is_red(self):
        a = analyze_text(
            "Sou do setor de segurança do banco. Sua conta será "
            "bloqueada hoje. Passe o código de verificação que "
            "chegou por SMS para cancelar a compra."
        )
        self.assertEqual(a.level, "vermelho")
        self.assertTrue(
            {"impersonacao_banco", "ameaca_bloqueio", "pedido_codigo"}
            <= ids(a))

    def test_too_good_promise_is_flagged(self):
        a = analyze_text(
            "Parabéns, você ganhou um prêmio no sorteio! "
            "Retorno garantido: dobre seu dinheiro em 7 dias."
        )
        self.assertIn("promessa_boa_demais", ids(a))
        self.assertNotEqual(a.level, "verde")

    def test_legitimate_message_is_green_and_never_says_safe(self):
        a = analyze_text(
            "Oi mãe, cheguei bem em casa. Amanhã te ligo depois do "
            "almoço para combinarmos o domingo."
        )
        self.assertEqual(a.level, "verde")
        self.assertLess(a.score, 25)
        text = (a.recommendation + a.summary).lower()
        self.assertIn("não garante", text)
        self.assertNotIn("é seguro", text)

    def test_single_weak_signal_does_not_turn_red(self):
        a = analyze_text("Preciso disso urgente, pode me mandar o "
                         "relatório quando der?")
        self.assertNotEqual(a.level, "vermelho")

    def test_url_inside_text_is_analyzed_too(self):
        a = analyze_text(
            "Sua conta será bloqueada. Regularize agora em "
            "http://nubank-seguro.xyz/login")
        self.assertEqual(a.level, "vermelho")
        self.assertIn("dominio_parecido", ids(a))


class TestUrl(unittest.TestCase):
    def test_fake_bank_lookalike_is_red(self):
        a = analyze_url("https://nubank-seguro-atualizacao.xyz/login")
        self.assertEqual(a.level, "vermelho")
        self.assertIn("dominio_parecido", ids(a))
        self.assertIn("tld_incomum", ids(a))

    def test_official_bank_domain_is_green(self):
        a = analyze_url("https://www.nubank.com.br/conta")
        self.assertEqual(a.level, "verde")
        self.assertNotIn("dominio_parecido", ids(a))

    def test_shortener_flagged(self):
        a = analyze_url("https://bit.ly/3exemplo")
        self.assertIn("encurtador", ids(a))
        self.assertNotEqual(a.level, "verde")

    def test_ip_host_flagged(self):
        a = analyze_url("http://192.0.2.10/login")  # IP de documentação
        self.assertIn("ip_no_lugar_de_dominio", ids(a))
        self.assertIn("sem_https", ids(a))

    def test_punycode_and_at_sign_flagged(self):
        a = analyze_url("https://banco.com.br@xn--exmplo-2ya.com/")
        self.assertIn("arroba_na_url", ids(a))
        self.assertIn("punycode", ids(a))

    def test_many_subdomains_flagged(self):
        a = analyze_url("https://login.seguro.conta.exemplo.com.br/x")
        self.assertIn("muitos_subdominios", ids(a))

    def test_plain_legit_url_is_green(self):
        a = analyze_url("https://www.exemplo.com.br/pagina")
        self.assertEqual(a.level, "verde")
        self.assertEqual(a.score, 0)


class TestPixKey(unittest.TestCase):
    def test_classifies_each_key_type(self):
        cases = {
            "pessoa@exemplo.com.br": "e-mail",
            "+55 11 90000-0000": "telefone",
            "123.456.789-09": "CPF",
            "11.222.333/0001-81": "CNPJ",
            "123e4567-e89b-42d3-a456-426614174000": "aleatória",
        }
        for key, expected in cases.items():
            with self.subTest(key=key):
                a = analyze_pix_key(key)
                self.assertIn(expected, a.details["tipo_chave"])
                self.assertNotEqual(a.level, "vermelho")

    def test_invalid_cpf_check_digits_flagged(self):
        a = analyze_pix_key("000.000.000-00")
        self.assertIn("cpf_invalido", ids(a))
        self.assertNotEqual(a.level, "verde")

    def test_unrecognized_format_flagged(self):
        a = analyze_pix_key("isso-nao-e-uma-chave")
        self.assertIn("formato_nao_reconhecido", ids(a))
        self.assertNotEqual(a.level, "verde")

    def test_key_is_masked_in_details(self):
        a = analyze_pix_key("123.456.789-09")
        self.assertNotIn("123.456.789-09", json.dumps(a.details))


class TestQrPayload(unittest.TestCase):
    def test_parses_fields_of_valid_example(self):
        a = analyze_qr_payload(QR_VALID)
        self.assertEqual(a.details["nome_recebedor"], "LOJA EXEMPLO")
        self.assertEqual(a.details["cidade"], "SAO PAULO")
        self.assertEqual(a.details["valor"], "10.00")
        self.assertEqual(a.details["txid"], "PEDIDO1")
        self.assertNotEqual(a.level, "vermelho")

    def test_amount_present_is_a_caution_signal(self):
        a = analyze_qr_payload(QR_VALID)
        self.assertIn("valor_presente", ids(a))

    def test_generic_receiver_name_flagged(self):
        a = analyze_qr_payload(QR_GENERIC_NAME)
        self.assertIn("nome_generico", ids(a))

    def test_tampered_crc_flagged(self):
        a = analyze_qr_payload(QR_VALID[:-4] + "0000")
        self.assertIn("crc_invalido", ids(a))

    def test_unparseable_payload_does_not_crash(self):
        a = analyze_qr_payload("isto não é um payload EMV")
        self.assertIn("parse_falhou", ids(a))
        self.assertNotEqual(a.level, "verde")


class TestCliAndExamples(unittest.TestCase):
    def run_cli(self, *args):
        return subprocess.run(
            [sys.executable, str(ROOT / "scam_shield.py"), *args],
            capture_output=True, text=True, cwd=ROOT)

    def test_cli_exit_codes_and_json(self):
        green = self.run_cli("url", "https://www.exemplo.com.br",
                             "--json")
        self.assertEqual(green.returncode, 0)
        data = json.loads(green.stdout)
        self.assertEqual(data["nivel"], "verde")
        self.assertIn("sinais", data)
        self.assertIn("recomendacao", data)

        red = self.run_cli(
            "text", "Troquei de número, faz um Pix urgente agora e "
            "não conta pra ninguém")
        self.assertEqual(red.returncode, 2)
        self.assertIn("VERMELHO", red.stdout)

        yellow = self.run_cli("url", "https://bit.ly/exemplo")
        self.assertEqual(yellow.returncode, 1)

    def test_main_function_exit_code(self):
        self.assertEqual(
            main(["pix", "pessoa@exemplo.com.br", "--json"]), 0)

    def test_synthetic_examples_match_expected_level(self):
        examples = json.loads(
            (ROOT / "data" / "scam_examples.json").read_text(
                encoding="utf-8"))["exemplos"]
        analyzers = {
            "texto": analyze_text,
            "url": analyze_url,
            "pix": analyze_pix_key,
            "qr": analyze_qr_payload,
        }
        self.assertGreaterEqual(len(examples), 4)
        for ex in examples:
            with self.subTest(id=ex["id"]):
                a = analyzers[ex["tipo"]](ex["entrada"])
                self.assertEqual(a.level, ex["nivel_esperado"])


if __name__ == "__main__":
    unittest.main()
