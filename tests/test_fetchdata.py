"""A página de download muda semanalmente; não gravar HTML como base Azure."""
import io
import tempfile
import unittest
from unittest.mock import patch

from asm.fetchdata import fetch_source


class FetchAzureTest(unittest.TestCase):
    def test_descobre_link_oficial_e_valida_json(self):
        page = (b'<a href="https://download.microsoft.com/download/a/b/c/'
                b'ServiceTags_Public_20261026.json">download</a>')
        with tempfile.TemporaryDirectory() as tmp, patch(
            "asm.fetchdata.urllib.request.urlopen",
            side_effect=[io.BytesIO(page), io.BytesIO(b'{"values": []}')],
        ) as urlopen:
            result = fetch_source("azure", tmp)
            self.assertTrue(result.ok)
            self.assertEqual(urlopen.call_count, 2)
            self.assertEqual(result.path.read_bytes(), b'{"values": []}')

    def test_nao_substitui_base_quando_link_ausente(self):
        with tempfile.TemporaryDirectory() as tmp:
            from pathlib import Path
            path = Path(tmp) / "azure-servicetags.json"
            path.write_bytes(b"anterior")
            with patch("asm.fetchdata.urllib.request.urlopen", return_value=io.BytesIO(b"html")):
                result = fetch_source("azure", tmp)
            self.assertFalse(result.ok)
            self.assertEqual(path.read_bytes(), b"anterior")
