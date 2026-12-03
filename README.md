# Simulador de Zip Slip — Artefato de demonstração do TCC

Ambiente mínimo e **intencionalmente vulnerável** a **Zip Slip** (CWE-22,
_Path Traversal / Arbitrary File Write_), criado para demonstrar, de forma
reproduzível e pública, a falha descrita no TCC — já que o sistema crítico
real é confidencial e não pode ser exibido.

O simulador reproduz os **três efeitos** documentados no trabalho:

1. **Escrita fora do diretório previsto** de extração.
2. **Modificação de um arquivo já existente** (sobrescrita).
3. **Alcance de regiões fora do diretório da própria aplicação.**

E ainda inclui um **modo seguro** (a mitigação), para mostrar o antes/depois.

> ⚠️ Uso exclusivamente acadêmico e local (`127.0.0.1`). Não exponha em rede
> nem utilize em ambiente de produção.

---

## Requisitos

- **Python 3.8+** (usa somente a biblioteca padrão — não precisa instalar nada).
- Para conferir se já está instalado, abra o terminal e digite: `python --version`
  (ou `py --version` no Windows).

---

## Como executar

Abra o terminal (Prompt de Comando ou PowerShell) **dentro desta pasta** e rode:

```
python servidor.py
```

Depois abra no navegador: **http://127.0.0.1:8000**

Você verá a caixa **"Import file"**. (Para encerrar o servidor: `Ctrl + C`.)

Os arquivos `.zip` de demonstração já vêm prontos na pasta `payloads/`.
Se quiser gerá-los novamente (ou alterá-los), rode: `python gerar_payloads.py`

---

## Estrutura

```
Simulador/
├─ servidor.py              # servidor web com a extração vulnerável + modo seguro
├─ gerar_payloads.py        # gera os .zip de demonstração
├─ payloads/
│  ├─ importacao_legitima.zip     # arquivo normal (comportamento esperado)
│  ├─ payload_escape.zip          # escapa para a raiz do Simulador
│  ├─ payload_overwrite.zip       # sobrescreve um arquivo existente
│  └─ payload_fora_do_app.zip     # escapa para FORA da pasta Simulador
└─ (criados na 1ª execução:)
   ├─ area_do_sistema/dados_importados/   # destino PREVISTO da importação
   ├─ area_sensivel/credenciais.conf      # arquivo sensível pré-existente
   └─ payloads/payload_desktop.zip        # caminho ABSOLUTO para o seu Desktop
```

O **destino previsto** da importação fica em
`area_do_sistema/dados_importados/`. Como ele está dois níveis abaixo da raiz
do Simulador, uma entrada de `.zip` com o nome `../../alvo` já consegue escapar.

O `payload_desktop.zip` é diferente: ele usa um **caminho absoluto** (ex.:
`C:\Users\voce\Desktop\ZIPSLIP_DESKTOP.txt`) como nome da entrada. Por isso é
**gerado automaticamente ao iniciar o servidor**, já apontando para o Desktop
real da máquina — o servidor imprime o caminho exato no terminal ao subir.

---

## Roteiro sugerido para a defesa

**1. Mostrar o funcionamento legítimo**
Importe `importacao_legitima.zip` (modo seguro **desligado**). Resultado: os
arquivos caem **dentro** de `dados_importados/` — tudo verde, comportamento normal.

**2. Demonstrar o Zip Slip (escape do destino)**
Importe `payload_escape.zip`. A tabela de resultado mostra a entrada
`../../ZIPSLIP_PROVA.txt` gravada **FORA** do destino, na raiz do Simulador
(marcado em vermelho). Abra a pasta e mostre o arquivo `ZIPSLIP_PROVA.txt` lá.

**3. Demonstrar modificação de arquivo existente**
Abra `area_sensivel/credenciais.conf` e mostre o valor original
(`token_servico = ORIGINAL-NAO-COMPROMETIDO`). Importe `payload_overwrite.zip`
e abra o arquivo de novo: o conteúdo foi **substituído** pelo ataque. Isso
reproduz o "modificação de arquivos existentes" do trabalho.

**4. Demonstrar alcance fora da aplicação (opcional)**
Importe `payload_fora_do_app.zip`. O arquivo `ZIPSLIP_FORA_DO_SIMULADOR.txt`
aparece na pasta **acima** do Simulador (`TCC II`), demonstrando que a escrita
alcança regiões externas ao diretório da aplicação. No sistema real, somado ao
**contexto privilegiado** de execução, é isso que amplia o impacto.

**4b. Demonstrar a variante de caminho absoluto (Desktop)**
Importe `payload_desktop.zip`. A entrada é um caminho absoluto, então a
extração ignora totalmente o destino previsto e grava
`ZIPSLIP_DESKTOP.txt` diretamente no seu **Desktop**. É a forma mais direta de
mostrar escrita arbitrária: o atacante escolhe o caminho completo do destino.

**5. Mostrar a correção (mitigação)**
Repita o passo 2, agora com **modo seguro ligado** (marque a caixa antes de
importar). A entrada maliciosa aparece como **BLOQUEADA** e nada é gravado fora
do destino. Esse é o comportamento esperado após a correção.

---

## Onde está a vulnerabilidade (para explicar na banca)

No arquivo `servidor.py`, função `extrair_vulneravel`:

```python
caminho_destino = os.path.join(destino, nome)   # <-- nome vem do .zip, sem validação
with open(caminho_destino, "wb") as f:
    f.write(z.read(nome))
```

O nome da entrada (`nome`) vem diretamente do arquivo compactado. Quando ele
contém `../`, o `os.path.join` **sobe de diretório** e a escrita ocorre fora da
raiz pretendida. E quando o nome é um **caminho absoluto** (ex.:
`C:\Users\voce\Desktop\...`), o `os.path.join` **descarta o destino** e grava
exatamente no caminho indicado. Nos dois casos, nenhuma verificação garante que
o caminho final permanece confinado ao destino.

A correção está em `extrair_seguro`: o caminho final é **canonizado**
(`os.path.realpath`) e comparado com a raiz do destino; se sair dela, a entrada
é **rejeitada**. Este é o controle recomendado para CWE-22.

---

## Referências

- Snyk — _Zip Slip Vulnerability_ (2018).
- CWE-22 — _Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')_.
