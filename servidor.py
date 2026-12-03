# -*- coding: utf-8 -*-
"""
====================================================================
 SIMULADOR DE VULNERABILIDADE ZIP SLIP  (CWE-22 / Path Traversal)
====================================================================

Artefato didatico de apoio ao TCC "Analise de seguranca ofensiva em
sistema critico" - estudo de caso Zip Slip no fluxo de importacao e
guarda de dados.

ESTE SOFTWARE E INTENCIONALMENTE VULNERAVEL.
Finalidade exclusiva: demonstracao academica controlada em ambiente
local (127.0.0.1). NAO deve ser exposto em rede nem usado em producao.

Reproduz os tres efeitos descritos no trabalho:
  1. Escrita FORA do diretorio de destino previsto.
  2. Modificacao de um arquivo ja existente.
  3. Alcance de regioes fora do diretorio da propria aplicacao.

Inclui um interruptor "modo seguro" que aplica a mitigacao (validacao
de confinamento do caminho) para demonstrar o antes/depois.

Requisitos: apenas Python 3.8+ (somente biblioteca padrao).
Execucao:   python servidor.py
Depois abra http://127.0.0.1:8000 no navegador.
"""

import html
import io
import os
import socketserver
import sys
import zipfile
from http.server import BaseHTTPRequestHandler

# --------------------------------------------------------------------
# Estrutura de pastas do "sistema" simulado
# --------------------------------------------------------------------
BASE = os.path.dirname(os.path.abspath(__file__))

# Destino PREVISTO da importacao (onde o sistema ACHA que esta escrevendo).
# Fica dois niveis abaixo da raiz do Simulador, para que um "../../" ja
# consiga escapar para a raiz do Simulador.
DESTINO = os.path.join(BASE, "area_do_sistema", "dados_importados")

# Area "sensivel" do sistema, com um arquivo pre-existente que pode ser
# sobrescrito pelo ataque (demonstra modificacao de arquivo existente).
AREA_SENSIVEL = os.path.join(BASE, "area_sensivel")
ARQ_SENSIVEL = os.path.join(AREA_SENSIVEL, "credenciais.conf")

HOST, PORTA = "127.0.0.1", 8000


def preparar_ambiente():
    """Cria a estrutura de pastas, o arquivo sensivel e garante os payloads."""
    os.makedirs(DESTINO, exist_ok=True)
    os.makedirs(AREA_SENSIVEL, exist_ok=True)
    if not os.path.exists(ARQ_SENSIVEL):
        with open(ARQ_SENSIVEL, "w", encoding="utf-8") as f:
            f.write(
                "# Arquivo de configuracao sensivel do sistema (SIMULADO)\n"
                "# Valor ORIGINAL - se este conteudo mudar, houve sobrescrita.\n"
                "usuario_admin = operador\n"
                "token_servico = ORIGINAL-NAO-COMPROMETIDO\n"
            )
    # Garante os payloads de demonstracao. O payload de caminho absoluto
    # precisa ser gerado AQUI porque depende do Desktop desta maquina.
    alvo_desktop = None
    try:
        import gerar_payloads
        pasta_payloads = os.path.join(BASE, "payloads")
        base_ok = all(
            os.path.exists(os.path.join(pasta_payloads, n))
            for n in ("importacao_legitima.zip", "payload_escape.zip",
                      "payload_overwrite.zip", "payload_fora_do_app.zip")
        )
        if not base_ok:
            gerar_payloads.gerar_base(verbose=False)
        # Regenera o payload_desktop sempre, para refletir o Desktop atual.
        alvo_desktop = gerar_payloads.gerar_desktop(verbose=False)
    except Exception as e:
        print(f" [aviso] nao foi possivel gerar o payload_desktop: {e}")
    return alvo_desktop


# --------------------------------------------------------------------
# Nucleo da extracao
# --------------------------------------------------------------------
def extrair_vulneravel(dados_zip, destino):
    """
    Extracao INGENUA - reproduz o padrao vulneravel encontrado no TCC.

    O nome da entrada vem do arquivo e e usado para montar o caminho de
    destino SEM qualquer validacao de confinamento. Uma entrada com
    "../" sobe de diretorio e escreve onde o atacante quiser.
    """
    resultados = []
    with zipfile.ZipFile(io.BytesIO(dados_zip)) as z:
        for nome in z.namelist():
            if nome.endswith("/"):
                continue  # pula diretorios
            # ---- PONTO VULNERAVEL -------------------------------------
            # os.path.join resolve "../" e permite sair de 'destino'.
            caminho_destino = os.path.join(destino, nome)
            # -----------------------------------------------------------
            os.makedirs(os.path.dirname(caminho_destino), exist_ok=True)
            with open(caminho_destino, "wb") as f:
                f.write(z.read(nome))
            resultados.append((nome, os.path.realpath(caminho_destino)))
    return resultados


def extrair_seguro(dados_zip, destino):
    """
    Extracao CORRIGIDA - aplica a mitigacao (CWE-22).

    Cada caminho final e canonizado e verificado: se nao estiver contido
    na raiz de destino, a entrada e rejeitada e nada e escrito.
    """
    resultados = []
    raiz = os.path.realpath(destino)
    with zipfile.ZipFile(io.BytesIO(dados_zip)) as z:
        for nome in z.namelist():
            if nome.endswith("/"):
                continue
            caminho_destino = os.path.join(destino, nome)
            caminho_real = os.path.realpath(caminho_destino)
            # ---- VALIDACAO DE CONFINAMENTO ----------------------------
            if caminho_real != raiz and not caminho_real.startswith(raiz + os.sep):
                resultados.append((nome, "BLOQUEADO - fora do destino previsto"))
                continue
            # -----------------------------------------------------------
            os.makedirs(os.path.dirname(caminho_destino), exist_ok=True)
            with open(caminho_destino, "wb") as f:
                f.write(z.read(nome))
            resultados.append((nome, os.path.realpath(caminho_destino)))
    return resultados


def dentro_do_destino(caminho_real):
    raiz = os.path.realpath(DESTINO)
    return caminho_real == raiz or caminho_real.startswith(raiz + os.sep)


# --------------------------------------------------------------------
# Interface web (HTML)
# --------------------------------------------------------------------
def pagina(corpo=""):
    return f"""<!DOCTYPE html>
<html lang="pt-br">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Simulador Zip Slip - TCC</title>
<style>
  * {{ box-sizing: border-box; }}
  body {{ font-family: -apple-system, Segoe UI, Roboto, sans-serif;
         background:#0f1420; color:#e7ecf5; margin:0; padding:40px 16px; }}
  .wrap {{ max-width:860px; margin:0 auto; }}
  h1 {{ font-size:22px; margin:0 0 4px; }}
  .sub {{ color:#8aa0bf; font-size:13px; margin-bottom:24px; }}
  .alerta {{ background:#2a1a1a; border:1px solid #6b2b2b; color:#f3b4b4;
            padding:10px 14px; border-radius:8px; font-size:13px; margin-bottom:24px; }}
  .card {{ background:#161d2e; border:1px solid #28344c; border-radius:12px;
          padding:24px; margin-bottom:20px; }}
  label.file {{ display:block; border:2px dashed #3a4a6b; border-radius:10px;
          padding:28px; text-align:center; cursor:pointer; background:#121a2a;
          transition:.15s; }}
  label.file:hover {{ border-color:#5b7fc7; background:#141f33; }}
  label.file span {{ color:#8aa0bf; font-size:13px; display:block; margin-top:6px; }}
  input[type=file] {{ display:none; }}
  .row {{ display:flex; align-items:center; gap:10px; margin-top:16px; font-size:14px; }}
  .btn {{ margin-top:18px; width:100%; padding:13px; border:0; border-radius:9px;
         background:#2f6df0; color:#fff; font-size:15px; font-weight:600; cursor:pointer; }}
  .btn:hover {{ background:#2258cc; }}
  code {{ background:#0c1220; padding:2px 6px; border-radius:5px; color:#9ecbff; font-size:12px; }}
  table {{ width:100%; border-collapse:collapse; margin-top:8px; font-size:13px; }}
  th, td {{ text-align:left; padding:8px 10px; border-bottom:1px solid #22304a; word-break:break-all; }}
  th {{ color:#8aa0bf; font-weight:600; }}
  .fora {{ color:#ff8a8a; font-weight:600; }}
  .dentro {{ color:#86e39a; }}
  .bloq {{ color:#ffd27a; }}
  .tag {{ display:inline-block; font-size:11px; padding:2px 8px; border-radius:20px; }}
  .tag.vuln {{ background:#3a1b1b; color:#ff9b9b; }}
  .tag.seg {{ background:#13341f; color:#86e39a; }}
  .dest {{ font-size:12px; color:#8aa0bf; margin-top:14px; }}
  .fileinfo {{ color:#86e39a; font-size:13px; margin-top:10px; }}
</style>
</head>
<body>
<div class="wrap">
  <h1>Importador de dados &mdash; Simulador de Zip Slip</h1>
  <div class="sub">Artefato de demonstracao do TCC &middot; CWE-22 (Path Traversal / Arbitrary File Write)</div>
  <div class="alerta">Ambiente intencionalmente vulneravel, somente para demonstracao academica local.</div>

  <div class="card">
    <form method="POST" action="/importar" enctype="multipart/form-data">
      <label class="file" for="arquivo">
        <strong>Import file</strong>
        <span id="nome-arquivo">Clique para selecionar um arquivo .zip para importar</span>
      </label>
      <input type="file" id="arquivo" name="arquivo" accept=".zip" required
             onchange="document.getElementById('nome-arquivo').textContent = this.files[0] ? this.files[0].name : '';">
      <div class="row">
        <input type="checkbox" id="seguro" name="seguro">
        <label for="seguro">Ativar <strong>modo seguro</strong> (aplicar a mitigacao / correcao)</label>
      </div>
      <button class="btn" type="submit">Importar arquivo</button>
    </form>
    <div class="dest">Destino previsto da importacao:<br><code>{html.escape(DESTINO)}</code></div>
  </div>
  {corpo}
</div>
</body>
</html>"""


def pagina_resultado(resultados, modo_seguro):
    tag = '<span class="tag seg">MODO SEGURO</span>' if modo_seguro else '<span class="tag vuln">MODO VULNERAVEL</span>'
    linhas = ""
    houve_escape = False
    for nome, destino_real in resultados:
        if destino_real.startswith("BLOQUEADO"):
            status = '<span class="bloq">BLOQUEADO</span>'
            caminho = '<span class="bloq">' + html.escape(destino_real) + "</span>"
        elif dentro_do_destino(destino_real):
            status = '<span class="dentro">dentro do destino</span>'
            caminho = html.escape(destino_real)
        else:
            status = '<span class="fora">FORA DO DESTINO</span>'
            caminho = '<span class="fora">' + html.escape(destino_real) + "</span>"
            houve_escape = True
        linhas += f"<tr><td><code>{html.escape(nome)}</code></td><td>{caminho}</td><td>{status}</td></tr>"

    if modo_seguro:
        resumo = "Correcao ativa: entradas que tentam sair do destino foram <strong>bloqueadas</strong>."
    elif houve_escape:
        resumo = ("<span class='fora'>Zip Slip confirmado:</span> ao menos uma entrada foi gravada "
                  "<strong>fora</strong> do diretorio de destino previsto.")
    else:
        resumo = "Importacao concluida. Todas as entradas ficaram dentro do destino (arquivo legitimo)."

    corpo = f"""
  <div class="card">
    <div style="display:flex;justify-content:space-between;align-items:center;">
      <strong>Resultado da extracao</strong> {tag}
    </div>
    <p style="font-size:14px;color:#c7d2e6;">{resumo}</p>
    <table>
      <tr><th>Entrada no .zip</th><th>Caminho real gravado em disco</th><th>Status</th></tr>
      {linhas}
    </table>
    <p style="margin-top:16px;"><a href="/" style="color:#9ecbff;">&larr; Importar outro arquivo</a></p>
  </div>"""
    return pagina(corpo)


# --------------------------------------------------------------------
# Parser simples de multipart/form-data (somente stdlib)
# --------------------------------------------------------------------
def parse_multipart(corpo, boundary):
    campos, arquivo = {}, None
    sep = b"--" + boundary
    partes = corpo.split(sep)
    for parte in partes:
        if not parte or parte in (b"--\r\n", b"--", b"\r\n"):
            continue
        if parte.startswith(b"\r\n"):
            parte = parte[2:]
        if parte.endswith(b"\r\n"):
            parte = parte[:-2]
        try:
            cabecalho, valor = parte.split(b"\r\n\r\n", 1)
        except ValueError:
            continue
        cab = cabecalho.decode("utf-8", "replace")
        if 'filename="' in cab:
            arquivo = valor  # bytes crus do zip
        else:
            # extrai name="..."
            nome = ""
            for token in cab.split(";"):
                token = token.strip()
                if token.startswith('name="'):
                    nome = token[6:].rstrip('"')
            campos[nome] = valor.decode("utf-8", "replace")
    return campos, arquivo


# --------------------------------------------------------------------
# Handler HTTP
# --------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    def _enviar(self, html_str, status=200):
        dados = html_str.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(dados)))
        self.end_headers()
        self.wfile.write(dados)

    def do_GET(self):
        if self.path in ("/", "/index.html"):
            self._enviar(pagina())
        else:
            self._enviar(pagina("<div class='card'>Pagina nao encontrada.</div>"), 404)

    def do_POST(self):
        if self.path != "/importar":
            self._enviar(pagina("<div class='card'>Rota invalida.</div>"), 404)
            return
        ctype = self.headers.get("Content-Type", "")
        if "boundary=" not in ctype:
            self._enviar(pagina("<div class='card'>Requisicao invalida.</div>"), 400)
            return
        boundary = ctype.split("boundary=", 1)[1].strip().strip('"').encode()
        tamanho = int(self.headers.get("Content-Length", 0))
        corpo = self.rfile.read(tamanho)
        campos, dados_zip = parse_multipart(corpo, boundary)

        if not dados_zip:
            self._enviar(pagina("<div class='card'>Nenhum arquivo recebido.</div>"), 400)
            return

        modo_seguro = campos.get("seguro") is not None
        try:
            if modo_seguro:
                resultados = extrair_seguro(dados_zip, DESTINO)
            else:
                resultados = extrair_vulneravel(dados_zip, DESTINO)
        except zipfile.BadZipFile:
            self._enviar(pagina("<div class='card'>O arquivo enviado nao e um .zip valido.</div>"), 400)
            return

        self._enviar(pagina_resultado(resultados, modo_seguro))

    def log_message(self, *a):
        pass  # silencia o log padrao


class Servidor(socketserver.ThreadingMixIn, socketserver.TCPServer):
    allow_reuse_address = True
    daemon_threads = True


def main():
    alvo_desktop = preparar_ambiente()
    print("=" * 60)
    print(" SIMULADOR ZIP SLIP - artefato didatico do TCC")
    print("=" * 60)
    print(f" Destino previsto : {DESTINO}")
    print(f" Area sensivel    : {ARQ_SENSIVEL}")
    if alvo_desktop:
        print(f" Payload Desktop  : {alvo_desktop}")
    print(f" Servidor em      : http://{HOST}:{PORTA}")
    print(" Pressione Ctrl+C para encerrar.")
    print("=" * 60)
    with Servidor((HOST, PORTA), Handler) as srv:
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            print("\nEncerrado.")


if __name__ == "__main__":
    # Permite trocar a porta: python servidor.py 9000
    if len(sys.argv) > 1:
        PORTA = int(sys.argv[1])
    main()
