# Changelog — SiemTool

Histórico de versões da extensão. Datas de dezembro de 2026, conforme os commits do repositório local.

## 1.8.0 — 21/12/2026

- Onboarding de primeira abertura em instalação nova: introdução dispensável de três passos (tradutor SIEM, extrair IOCs + consultar todos, reputação e chaves próprias), com Pular/Próximo/Concluir e botão "Ver introdução novamente" nas configurações. Instalação existente não vê a introdução retroativamente.
- Capturas da ficha de loja refeitas com a interface atual (sete SIEMs, cards 2x2, extração de IOCs e lote com selos) e captura promocional atualizada.
- Capturas de uso (seis, 1280x800) e vídeo de uso narrado em PT-BR com legendas, gerados da Blue real com dados genéricos de exemplo.

## Pacotes Edge e Firefox — 22/12/2026

- `tools/build_packages.py` gera os três pacotes publicáveis de uma vez, com a mesma trava contra código da aba Red: Chrome/Brave (`dist/siemtool-blue-1.8.0.zip`), Edge (`dist/siemtool-edge-1.8.0.zip`, conteúdo idêntico à Blue — Edge é Chromium e suporta a Side Panel API) e Firefox (`dist/siemtool-firefox-1.8.0.zip`).
- Pacote Firefox adaptado: `sidebar_action` no lugar de `side_panel`, background em event page, `browser_specific_settings.gecko` com id e declaração de coleta de dados exigida pelo AMO, comando `_execute_sidebar_action` e guardas onde a API de painel lateral do Chromium não existe. Validado com `web-ext lint`: 0 erros.
- Fichas de loja do Edge e do Firefox em `store/`, com justificativas de permissão e notas de revisão. Nenhuma submissão feita ainda.

## 1.7.0 — 21/12/2026

- Reputação em lote da lista de IOCs extraídos: "Consultar todos" consulta até 25 indicadores por rodada, um por vez, reaproveitando o cache local, com progresso, cancelamento entre indicadores e parada ao atingir limite de fonte.
- Selo por item (Malicioso / Suspeito / Sem detecção conhecida / Sem fonte / Erro / Não consultado) com a fonte que pesou e marcadores de cache/parcial; clique abre o detalhe completo.
- "Copiar resumo" defanged da lista com vereditos, pronto para o ticket. E-mail não é enviado a fonte alguma; URL consulta o host. IPv6 passou a ser consultável também na reputação individual.

## 1.6.0 — 21/12/2026

- Cache local de reputação: resultado sem erro de fonte guardado por até 6 horas (até 50 indicadores), com selo "Cache de HH:MM", botão "Atualizar" e "Limpar cache de reputação" nas configurações. Resultado parcial não entra no cache; adicionar chave ou trocar idioma invalida a entrada.
- Exportar/importar configurações em JSON versionado, com validação estrita na importação. A exportação padrão nunca inclui chaves, histórico nem cache; exportar com chaves é um botão separado, com confirmação explícita.
- Período e negação do tradutor passam a persistir como padrão entre aberturas.

## 1.5.0 — 21/12/2026

- Extrair IOCs da página: um clique lê o texto visível da aba ativa e lista IPs, domínios, URLs, hashes e e-mails (inclusive formas defanged), agrupados, deduplicados e processados 100% localmente. Clique num IOC preenche o tradutor; lista copiável em forma defanged.
- Permissão `scripting` + `activeTab` para a leitura no clique; se o navegador exigir, pede permissão opcional só para o site da aba atual, nunca para todos os sites.
- Botões Defang (copia o indicador em forma segura, sem alterar o campo) e Refang (normaliza o valor defanged no campo).

## 1.4.0 — 21/12/2026

- Fallback em todas as consultas de reputação: WHOIS (Who-Dat) cai para o RDAP oficial, geolocalização (FreeIPAPI) para o ipwho.is, Team Cymru do DNS da Cloudflare para o Google DNS e IP público para o api64.ipify.org, com linha discreta "Fonte: … (fallback)" quando o substituto responde.
- Fontes com chave (VirusTotal, MalwareBazaar, AbuseIPDB) repetem uma vez em falha de rede/timeout/5xx antes da rotação de chaves; ThreatMiner, CIRCL e urlscan repetem também em limite de requisições. Erro 404 com significado nunca aciona fallback.
- Registrador de domínio `.br` passa a mostrar o servidor WHOIS quando a fonte não traz o nome. Falha de rede esperada não polui mais a página de erros da extensão.

## 1.3.0 — 20/12/2026

- Reputação inteira em inglês quando a interface está em EN: abas, vereditos, erros, exportação TXT e relatório de impressão, com datas no locale do idioma.
- Histórico de traduções: copiar query de card ou "Copiar Todas" também registra o indicador no histórico (antes só consultas de reputação alimentavam). Limite do histórico sobe de 10 para 20.
- Correção: o idioma salvo nas configurações agora é carregado ao abrir o painel.

## 1.2.0 — 20/12/2026

- Três SIEMs novos no tradutor, totalizando sete: Elastic (KQL/ECS), Google Chronicle (YARA-L/UDM) e CrowdStrike LogScale (CQL), com cards, checkboxes de visibilidade e inclusão no "Copiar Todas".
- Cards do tradutor responsivos à largura do painel: 2 colunas (2x2) a partir de 520px e 3 colunas a partir de 1280px.
- Ficha de loja atualizada para sete SIEMs e resumos dentro do limite de 132 caracteres.

## 1.1.0 — 20/12/2026

- Interface PT/EN com seletor Automático/Português/English nas configurações, persistido; nome e descrição da extensão localizados (`_locales`).
- Detecção automática reforçada: IPv6, e-mail como usuário e normalização de indicador defanged (`8.8.8[.]8`, `hxxp://`, `[at]`) aplicada no campo, com selo "Detectado: <campo>".

## 1.0.2 — 20/12/2026

- Correções de correção dos templates: tabelas e campos do Sentinel conforme a documentação, QRadar com campos padrão e busca em payload onde não há custom property garantida, WQL tratado como filtro da API do manager do Wazuh e período por linguagem.
- Escape de valores por linguagem de consulta; linha de comando com vírgula não quebra mais em múltiplos valores.
- Painel de transferência da aba Red ligado (IP/porta/URL/arquivo/usuário/senha) e rótulos de comandos corrigidos.
- Menu de contexto funciona com o painel já aberto; vereditos honestos ("Sem detecção conhecida", "Sem proxy detectado").

## 1.0.1 — 20/12/2026

- Correções críticas de segurança e privacidade: escape de HTML em tudo que vem de API ou do usuário (tela, relatório de impressão e cards), erro de indicador sem destruir as abas de reputação e limpeza completa de estado entre consultas.
- Nada é consultado ao abrir o painel; removida a leitura de interfaces de rede locais e as permissões `tabs`/`system.network`.
- Chaves de API mascaradas, com botões para limpar histórico e apagar chaves; texto de privacidade nas configurações.
- Nome SiemTool em tudo, rodapé sem promessa falsa de "zero telemetria" e sem link quebrado. Repositório Git local, README e suíte de testes criados.
- Versão Blue publicável separada da completa: build que gera o pacote só com tradutor + reputação e falha se código da aba Red vazar; ficha de loja e política de privacidade em `store/`.

## 1.0.0 — anterior a 20/12/2026

- Versão original de uso pessoal: tradutor para Wazuh, Splunk, Sentinel e QRadar e consulta de reputação de IP, domínio e hash, com aba Red local de comandos de estudo. Auditada integralmente em 20/12/2026, o que gerou as correções das versões seguintes.
