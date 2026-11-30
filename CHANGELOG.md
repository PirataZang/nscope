# Changelog

Formato baseado em [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/); versionamento semântico.

## [Não lançado]

### Adicionado
- Histórico de execuções: cada scan da sessão fica guardado e aparece na lista *Execuções* em Resultados. `s` salva tudo numa pasta `nscope-historico-<data>/` (índice, relatório, XML e saída de cada execução) na pasta onde o terminal foi aberto.
- Aba **Editar** (5): o comando inteiro num bloco editável; o texto é lido a cada tecla, vira as opções das outras abas e cada parte é explicada embaixo. Flags desconhecidas vão para o campo de flags extras. `Esc` desfaz.

- 13 opções do manual oficial do nmap que faltavam: `--resolve-all`, `--unique`, `--disable-arp-ping`, `--discovery-ignore-rst`, `--allports`, `--max-os-tries`, `--script-timeout`, `--randomize-hosts`, `--adler32`, `--servicedb`, `--versiondb`, `--nsock-engine` e `--release-memory`.
- 10 perfis novos: versão rápida, detectar sistema operacional, SO e versão, SO em ritmo discreto, TCP+UDP+SO em ritmo discreto, DNS/NTP/SNMP/VPN por UDP, bancos de dados, acesso remoto, hosts que bloqueiam ping e rota até o alvo.
- Aba Editar: lista *Adicionar ao comando* com recursos (técnica, UDP, SO, versão, portas, velocidade T0 a T5, discrição, saída) que `Enter` liga e desliga. Cada recurso mostra com ▲/▼ quanto soma ou tira da visibilidade, e a visibilidade atual fica logo abaixo do comando.
- Ajuda: tópico *Opções do nmap* com a referência de todas as opções, uma seção por tópico (exemplo de uso, o que faz, quando usar, cuidado), e a lista de nomes antigos que o nmap aceita. Cada opção traz um exemplo de comando completo, e um teste garante que todos são válidos.
- Ajuda: `→` ou `Enter` entra no tópico e as setas passam a rolar o texto (`←` ou `Esc` volta aos tópicos). Barra de rolagem, `Home`/`End` e roda do mouse sobre o texto.

- Resultados mostram tudo o que o XML do nmap traz além das portas (conferido com o `nmap.dtd` oficial): palpites de SO com confiança, família, geração, tipo de aparelho e CPE; SO e aparelho revelados pelos serviços quando não há `-O`; tempo ligado; latência; distância em saltos; fabricante do MAC; CPE de cada serviço; scripts de antes e depois do scan. Serviços cujo nome foi só deduzido pela porta aparecem com `?`, como no nmap.
- Distro Linux: o `-O` só estima o kernel ("Linux 2.6.9 - 2.6.33"); os Resultados listam, organizadas por distro, as versões de Ubuntu LTS, Debian, RHEL/CentOS/Rocky/Alma e SLES cujo kernel padrão cai nessa faixa. Quando o banner de um serviço revela a distro (OpenSSH do Ubuntu, pacote `+deb10`, "(Debian)" no Apache...), ela aparece como a resposta mais provável, com a versão quando dá para saber.
- Resultados: faixa fixa com o resumo do host (nome, estado, SO, contagem de portas por estado) e detalhes do host com SO, serviços e versões, rede, rota e scripts. O relatório salvo inclui os mesmos dados.
- Resultados: o painel de detalhes recebe foco (`Enter`, ou `→` depois das portas) e as setas rolam o texto; `Esc` ou `←` volta. Barra de rolagem, `Home`/`End`, e a roda do mouse rola o painel embaixo do ponteiro.

### Mudado
- Na aba Editar, `e` abre o comando para edição em texto (`Enter` passou a ligar e desligar o recurso selecionado).
- Visibilidade: `-T0`/`-T1` reduzem mais que `-T2`, e `--scan-delay`/`--max-rate` contam como ritmo limitado.
- No Linux/macOS o nscope abre com sudo por padrão (`--sem-sudo` pula). Arquivos salvos continuam com o usuário que chamou o sudo como dono.
- Removida a janela "Sim, tenho autorização" para alvos fora da rede local; no lugar, um aviso na aba Alvo.
- `s` em Resultados salva o histórico inteiro em vez de um relatório só.
- No Linux e no macOS o nscope se reabre com `sudo` ao iniciar e pede a senha, sem precisar de `sudo "$(command -v nscope)"`. Se a senha falhar, abre como usuário comum. `--sem-sudo` desliga.
- Abas Alvo, Comando, Execução e Ajuda reorganizadas: alvo em destaque com validação logo abaixo, resumo do comando em tabela, explicações com recuo alinhado e avisos agrupados por nível, andamento da execução em tabela e Ajuda dividida em tópicos.
- As abas passam a ser 8 (Execução é a 6, Resultados a 7, Ajuda a 8). Em terminais de 80 colunas os nomes ficam abreviados.

### Corrigido
- Backspace não apagava em terminais que mandam `^H` (como o terminal padrão do Kali). Na aba Configurar a mesma tecla trocava de sub-aba.

## [0.1.0] — não publicado

### Adicionado
- TUI em português (ratatui) com 7 abas: Alvo, Perfis, Configurar (9 sub-abas), Comando, Execução, Resultados, Ajuda.
- Catálogo de ~110 opções do nmap como dados, com explicações (o que faz, quando usar, cuidado) e selos de privilégio.
- Barra de comando fixa e colorida, cópia por OSC 52, explicação de cada pedaço, resumo "em palavras simples" e visibilidade estimada.
- 16 perfis prontos; busca global `/`; navegador de scripts NSE.
- Análise antes de executar (erros, avisos, informações) com atalho para a opção responsável.
- Execução do nmap sem shell, progresso, cancelamento, confirmação de autorização e limpeza de temporários.
- Resultados a partir do XML (hosts · portas · detalhes), filtro "só abertas", base de portas, relatório Markdown (`s`), `nscope --open`.
- `--print-command`, `--print-catalog`; `docs/CATALOGO.md` gerado do catálogo.
- NO_COLOR, 16 cores, tamanho mínimo 80x24, mouse opcional, restauração do terminal em pânico/Ctrl+C.
- CI (fmt, clippy, testes em Linux/macOS/Windows, audit, deny) e pipeline de release (binários, SBOM, checksums, atestado) — *o pipeline de release ainda não foi executado*.
