"""Guarda estática do UI do webapp — roda offline, sem Flask e sem runtime JS.

Prefere um teste que falhe antes do fix: em 2026-12-18 o botão "próxima página"
da lista de ativos parou de responder porque `renderHosts` pintava o DOM mas
NÃO sincronizava `estado.hosts.pages` com a resposta da API — o handler do
clique comparava `page < pages` (1 < 1) e morria em silêncio, sem erro no
console. O guard de paginação só funciona se o estado for sincronizado no
render. Teste de fonte (estilo `test_sql_hygiene.py`): barato, offline e
pega exatamente a regressão que aconteceu.
"""
import pathlib
import re
import unittest

APP_JS = pathlib.Path(__file__).resolve().parents[1] / "asm" / "webapp" / "static" / "app.js"


class RenderHostsPaginacaoTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.source = APP_JS.read_text(encoding="utf-8")

    def test_render_hosts_sincroniza_estado_de_paginacao(self) -> None:
        m = re.search(r"function renderHosts\(data\) \{(.*?)\n\}", self.source, re.S)
        self.assertIsNotNone(m, "renderHosts não encontrada em app.js")
        corpo = m.group(1)
        for campo in ("pages", "total", "page"):
            self.assertRegex(
                corpo,
                rf"estado\.hosts\.{campo}\s*=\s*data\.{campo}",
                f"renderHosts não sincroniza estado.hosts.{campo} — o guard de "
                "paginação do clique compara contra estado e morre em silêncio",
            )

    def test_handler_de_paginacao_atualiza_a_url(self) -> None:
        # deep link: paginação é estado compartilhável (#/hosts?page=N)
        self.assertRegex(self.source, r"page-next[\s\S]{0,200}escreverHash\(\)")
        self.assertRegex(self.source, r"page-prev[\s\S]{0,200}escreverHash\(\)")

    def test_telas_ips_e_mudancas_registradas(self) -> None:
        # telas 7 (IPs) e 5 (mudanças) no roteador + dossiê de IP + roteamento
        # de entidade (host:/ip:/service: → dossiê certo; resto vira texto)
        self.assertRegex(self.source, r'ROTAS = \["overview", "hosts", "ips", "achados", "mudancas", "historico"\]')
        self.assertRegex(self.source, r"async function openIpDossier")
        self.assertRegex(self.source, r"async function loadMudancas")
        self.assertRegex(self.source, r"function abrirEntidade")

    def test_digest_pratico_na_tela_de_mudancas(self) -> None:
        # a tela 5 mostra o digest prático ANTES do diff bruto: veredito +
        # cards por classe (superfície, rotação, postura, TLS, stack, medida)
        # + ruído contado à parte (nunca escondido)
        self.assertRegex(self.source, r"function digestHtml")
        self.assertRegex(self.source, r"Mudança prática — o que aconteceu de verdade")
        self.assertRegex(self.source, r"digestHtml\(pratica, estado\.mud\.classe, d\)")
        self.assertRegex(self.source, r"function diffBrutoHtml")
        self.assertRegex(self.source, r"Ruído contado à parte")
        # uma classe por ABA (tabela em largura total + paginação), não
        # acordeão em card; ruído e diff bruto são abas próprias (nada fica
        # repetido embaixo de todas as abas)
        self.assertRegex(self.source, r'class="digest-tabs"')
        self.assertRegex(self.source, r"function digestPanelHtml")
        self.assertRegex(self.source, r"/diff/classe")
        self.assertRegex(self.source, r"digest-pager")
        self.assertNotIn("digest-card", self.source)
        for titulo in ("Superfície nova", "Desligou (virada)", "Não redescoberto",
                       "Rotação de endereços", "Postura HTTP", "TLS trocados",
                       "TLS vencendo", "Stack (server/tech/CDN)",
                       "Superfície medida (caminhos)", "Ruído", "Diff bruto"):
            self.assertIn(titulo, self.source)

    def test_historico_global_na_ui(self) -> None:
        # Entrega 3 (D88): tela consolidada global, paginada server-side,
        # sem depender da rodada selecionada; estado sincronizado no render.
        self.assertRegex(self.source, r"async function loadHistorico")
        self.assertRegex(self.source, r"function renderHistorico\(data\)")
        self.assertRegex(self.source, r"hist\.pages\s*=\s*data\.pages")
        self.assertIn("tab-historico", pathlib.Path(__file__).resolve().parents[1].joinpath(
            "asm/webapp/static/index.html").read_text(encoding="utf-8"))

    def test_status_de_rodada_traduzido_e_aviso_de_parcial(self) -> None:
        """Rodada parcial (interrompida/planned/running) não pode se passar por
        medição completa: status traduzido no seletor + aviso + achados que não
        dizem 'ambiente limpo' em rodada parcial (critério 1 do AGENTS)."""
        self.assertRegex(self.source, r"rotStatus\(r\.status\)")
        self.assertIn('"interrompida"', self.source)
        self.assertRegex(self.source, r"avisoRodadaParcial\(\)")
        self.assertRegex(self.source, r"NÃO é .ambiente limpo.")


if __name__ == "__main__":
    unittest.main()
