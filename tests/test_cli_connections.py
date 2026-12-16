"""Conexões da CLI fecham mesmo quando o comando falha."""
import unittest
from unittest.mock import MagicMock, patch

from asm import cli


class CliConnectionsTest(unittest.TestCase):
    def test_fecha_em_sucesso_e_erro(self):
        for failing in (False, True):
            conn = MagicMock()

            @cli._command
            def command():
                cli._connect_for_command("unused")
                if failing:
                    raise ValueError("erro")

            with patch("asm.cli.connect", return_value=conn):
                if failing:
                    with self.assertRaises(ValueError):
                        command()
                else:
                    command()
            conn.close.assert_called_once_with()
