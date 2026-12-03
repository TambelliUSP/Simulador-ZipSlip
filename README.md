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

## Referências

- Snyk — _Zip Slip Vulnerability_ (2018).
- CWE-22 — _Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')_.
