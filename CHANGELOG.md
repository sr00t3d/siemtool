# Changelog — SiemTool

Histórico de versões da extensão. A numeração pública começa na **1.0.0**, primeira release pública, em 22/12/2026. Antes disso houve um ciclo de desenvolvimento interno (numeração interna 1.0–1.8, dezembro de 2026), registrado abaixo como pré-release para não perder o histórico; os números internos não foram publicados em loja nenhuma.

## 1.2.0 — 23/12/2026

- Relatório completo: exportação TXT e relatório para impressão/PDF ganham as seções das fontes novas (Shodan, GreyNoise, AlienVault OTX, URLhaus, ThreatFox) e da última CVE consultada (OSV/NVD), quando o resultado existe (consulta atual ou cache); fonte ausente não vira seção inventada e o HTML do PDF continua escapado.
- Query em lote da lista de IOCs extraídos: botão "Gerar queries do lote" preenche os cards com a query combinada (OR dentro e entre campos onde a sintaxe permite; blocos comentados por campo nas plataformas de tabelas; Sigma em documentos YAML separados), agrupando por tipo, com teto de 100 IOCs e aviso do que ficou de fora. CVE não vira query. Copiável por destino e compatível com o botão Abrir.
- Dois destinos novos: CrowdStrike Falcon (CQL) e Microsoft Defender Advanced Hunting (KQL, tabelas Device*), com período, negação, múltiplos valores e curingas; cards nascem ocultos, com checkbox em Exibir SIEMs, URL de console própria e integração com lote/Sigma/Copiar Todas. Templates de schema comum; confira o campo no seu ambiente.
- Favoritos de query: fixar busca do histórico com a estrela, nome editável, reaplicar com um clique e remover; persistência local própria (limpar histórico não apaga favorito), incluídos no exportar/importar configurações com validação estrita.
- Tema claro e atalhos de teclado: seletor Escuro/Claro/Automático (sistema) persistido e incluído no backup de configurações; Alt+F foca o valor, Alt+S configurações, Alt+H histórico, Alt+1…9,0 copia o card visível na posição e `/` foca o valor fora de campos de texto, sem roubar teclas durante a digitação.
- Descrições/resumos de loja seguem sem enumerar marcas (Yellow Argon); lista completa só no README/página. Nada submetido a loja nesta versão sem ordem do autor.

## 1.1.0 — 22/12/2026

- Exportar Sigma: card com regra Sigma YAML gerada localmente a partir de campo, valor, período (como comentário, Sigma não tem janela) e negação, com escape YAML correto e sem tag ATT&CK inventada.
- Fontes de reputação novas com chave própria do usuário (configurações, mascaradas, rotação e retry no padrão existente): Shodan (portas, organização, CVEs do host) e GreyNoise (classificação do IP); AlienVault OTX (pulses), URLhaus e ThreatFox da abuse.ch (IP/domínio/hash). Sem chave, a aba diz desativado e o lote trata como sem fonte, sem veredito inventado. Selos do lote atualizados com critérios documentados por fonte.
- CVE na extração de IOCs da página: reconhece CVE-AAAA-NNNN(+), lista junto e, ao clicar, consulta OSV.dev sem chave com fallback para o NVD (severidade e resumo). CVE não entra na reputação nem é enviada a fontes de IP/domínio/hash.
- Abrir no SIEM: URL de console opcional por plataforma nas configurações, com placeholder `{query}` (sem placeholder, a query vai como parâmetro `q=`); botão Abrir por card só aparece com URL configurada e só envia a query ao endereço do próprio usuário, em nova aba. Só http/https.
- LOLBAS/LOLDrivers local: base offline embutida com 50 binários Windows conhecidos por abuso; ao digitar processo conhecido (nome ou caminho), selo local com técnica resumida PT/EN e link de referência. Sem rede.
- Host permissions novas só dos domínios das fontes novas e de CVE. Exportar/importar configurações cobre as chaves novas (sem chaves por padrão) e as URLs de console. Privacidade e fichas em `store/` atualizadas. Nada submetido a loja nesta versão sem ordem do autor.

## 1.0.1 — 22/12/2026

- Botões no rodapé do painel: Site, GitHub e Doar.
- Resumo da extensão sem enumerar marcas (rejeição da Chrome Web Store por spam de palavra-chave, Yellow Argon).

## 1.0.0 — 22/12/2026 (primeira release pública)

Consolida todo o desenvolvimento interno registrado abaixo. O que a 1.0.0 entrega:

- Tradutor SIEM para sete plataformas — Wazuh (DQL/Lucene/WQL), Splunk (SPL), Microsoft Sentinel (KQL), IBM QRadar (AQL), Elastic (KQL/ECS), Google Chronicle (YARA-L/UDM) e CrowdStrike LogScale (CQL) — com período, negação, múltiplos valores, curingas, cards responsivos (2x2 no painel lateral) e detecção automática do tipo de indicador, inclusive defanged.
- Extração de IOCs da página no clique (IPs, domínios, URLs, hashes e e-mails, inclusive defanged), 100% local, com lista copiável defanged e botões Defang/Refang.
- Reputação de IP, domínio e hash em fontes sem chave (Team Cymru, ThreatMiner, CIRCL Hashlookup, urlscan.io, WHOIS/RDAP, geolocalização) e nas chaves próprias do usuário (VirusTotal, MalwareBazaar, AbuseIPDB), com fallback em todas as consultas, reputação em lote de até 25 indicadores com selo por item, cache local de 6 horas e exportação em TXT/PDF. Veredito honesto: sem fonte com veredito, diz "Sem fonte", sem inventar resultado.
- Interface PT/EN persistida, histórico de 20 buscas, exportar/importar configurações (sem chaves por padrão), onboarding de primeira abertura e menu de contexto "Traduzir no SiemTool".
- Pacotes publicáveis gerados de uma vez por `tools/build_packages.py`, só com tradutor + reputação (sem a aba Red da versão completa local, com trava no build): Chrome/Brave (`dist/siemtool-blue-1.0.0.zip`), Edge (`dist/siemtool-edge-1.0.0.zip`) e Firefox (`dist/siemtool-firefox-1.0.0.zip`, `sidebar_action` + declaração de coleta de dados do AMO, `web-ext lint` com 0 erros).
- Materiais de ficha em `store/`: descrições PT/EN, fichas Edge/Firefox, política de privacidade PT/EN, capturas 1280x800, capturas de uso e vídeo de uso narrado em PT-BR. Repositório público só com a versão Blue. Nenhuma submissão a loja feita ainda.

## Desenvolvimento interno (pré-release)

Numeração interna de dezembro de 2026, anterior à primeira release pública. Datas conforme os commits do repositório local.

### Interno 1.8.0 — 21/12/2026

- Onboarding de primeira abertura em instalação nova: introdução dispensável de três passos (tradutor SIEM, extrair IOCs + consultar todos, reputação e chaves próprias), com Pular/Próximo/Concluir e botão "Ver introdução novamente" nas configurações. Instalação existente não vê a introdução retroativamente.
- Capturas da ficha de loja refeitas com a interface atual (sete SIEMs, cards 2x2, extração de IOCs e lote com selos) e captura promocional atualizada.
- Capturas de uso (seis, 1280x800) e vídeo de uso narrado em PT-BR com legendas, gerados da Blue real com dados genéricos de exemplo.

### Pacotes Edge e Firefox (interno) — 22/12/2026

- `tools/build_packages.py` gera os três pacotes publicáveis de uma vez, com a mesma trava contra código da aba Red: Chrome/Brave (`dist/siemtool-blue-1.8.0.zip`), Edge (`dist/siemtool-edge-1.8.0.zip`, conteúdo idêntico à Blue — Edge é Chromium e suporta a Side Panel API) e Firefox (`dist/siemtool-firefox-1.8.0.zip`).
- Pacote Firefox adaptado: `sidebar_action` no lugar de `side_panel`, background em event page, `browser_specific_settings.gecko` com id e declaração de coleta de dados exigida pelo AMO, comando `_execute_sidebar_action` e guardas onde a API de painel lateral do Chromium não existe. Validado com `web-ext lint`: 0 erros.
- Fichas de loja do Edge e do Firefox em `store/`, com justificativas de permissão e notas de revisão. Nenhuma submissão feita ainda.

### Interno 1.7.0 — 21/12/2026

- Reputação em lote da lista de IOCs extraídos: "Consultar todos" consulta até 25 indicadores por rodada, um por vez, reaproveitando o cache local, com progresso, cancelamento entre indicadores e parada ao atingir limite de fonte.
- Selo por item (Malicioso / Suspeito / Sem detecção conhecida / Sem fonte / Erro / Não consultado) com a fonte que pesou e marcadores de cache/parcial; clique abre o detalhe completo.
- "Copiar resumo" defanged da lista com vereditos, pronto para o ticket. E-mail não é enviado a fonte alguma; URL consulta o host. IPv6 passou a ser consultável também na reputação individual.

### Interno 1.6.0 — 21/12/2026

- Cache local de reputação: resultado sem erro de fonte guardado por até 6 horas (até 50 indicadores), com selo "Cache de HH:MM", botão "Atualizar" e "Limpar cache de reputação" nas configurações. Resultado parcial não entra no cache; adicionar chave ou trocar idioma invalida a entrada.
- Exportar/importar configurações em JSON versionado, com validação estrita na importação. A exportação padrão nunca inclui chaves, histórico nem cache; exportar com chaves é um botão separado, com confirmação explícita.
- Período e negação do tradutor passam a persistir como padrão entre aberturas.

### Interno 1.5.0 — 21/12/2026

- Extrair IOCs da página: um clique lê o texto visível da aba ativa e lista IPs, domínios, URLs, hashes e e-mails (inclusive formas defanged), agrupados, deduplicados e processados 100% localmente. Clique num IOC preenche o tradutor; lista copiável em forma defanged.
- Permissão `scripting` + `activeTab` para a leitura no clique; se o navegador exigir, pede permissão opcional só para o site da aba atual, nunca para todos os sites.
- Botões Defang (copia o indicador em forma segura, sem alterar o campo) e Refang (normaliza o valor defanged no campo).

### Interno 1.4.0 — 21/12/2026

- Fallback em todas as consultas de reputação: WHOIS (Who-Dat) cai para o RDAP oficial, geolocalização (FreeIPAPI) para o ipwho.is, Team Cymru do DNS da Cloudflare para o Google DNS e IP público para o api64.ipify.org, com linha discreta "Fonte: … (fallback)" quando o substituto responde.
- Fontes com chave (VirusTotal, MalwareBazaar, AbuseIPDB) repetem uma vez em falha de rede/timeout/5xx antes da rotação de chaves; ThreatMiner, CIRCL e urlscan repetem também em limite de requisições. Erro 404 com significado nunca aciona fallback.
- Registrador de domínio `.br` passa a mostrar o servidor WHOIS quando a fonte não traz o nome. Falha de rede esperada não polui mais a página de erros da extensão.

### Interno 1.3.0 — 20/12/2026

- Reputação inteira em inglês quando a interface está em EN: abas, vereditos, erros, exportação TXT e relatório de impressão, com datas no locale do idioma.
- Histórico de traduções: copiar query de card ou "Copiar Todas" também registra o indicador no histórico (antes só consultas de reputação alimentavam). Limite do histórico sobe de 10 para 20.
- Correção: o idioma salvo nas configurações agora é carregado ao abrir o painel.

### Interno 1.2.0 — 20/12/2026

- Três SIEMs novos no tradutor, totalizando sete: Elastic (KQL/ECS), Google Chronicle (YARA-L/UDM) e CrowdStrike LogScale (CQL), com cards, checkboxes de visibilidade e inclusão no "Copiar Todas".
- Cards do tradutor responsivos à largura do painel: 2 colunas (2x2) a partir de 520px e 3 colunas a partir de 1280px.
- Ficha de loja atualizada para sete SIEMs e resumos dentro do limite de 132 caracteres.

### Interno 1.1.0 — 20/12/2026

- Interface PT/EN com seletor Automático/Português/English nas configurações, persistido; nome e descrição da extensão localizados (`_locales`).
- Detecção automática reforçada: IPv6, e-mail como usuário e normalização de indicador defanged (`8.8.8[.]8`, `hxxp://`, `[at]`) aplicada no campo, com selo "Detectado: <campo>".

### Interno 1.0.2 — 20/12/2026

- Correções de correção dos templates: tabelas e campos do Sentinel conforme a documentação, QRadar com campos padrão e busca em payload onde não há custom property garantida, WQL tratado como filtro da API do manager do Wazuh e período por linguagem.
- Escape de valores por linguagem de consulta; linha de comando com vírgula não quebra mais em múltiplos valores.
- Painel de transferência da aba Red ligado (IP/porta/URL/arquivo/usuário/senha) e rótulos de comandos corrigidos.
- Menu de contexto funciona com o painel já aberto; vereditos honestos ("Sem detecção conhecida", "Sem proxy detectado").

### Interno 1.0.1 — 20/12/2026

- Correções críticas de segurança e privacidade: escape de HTML em tudo que vem de API ou do usuário (tela, relatório de impressão e cards), erro de indicador sem destruir as abas de reputação e limpeza completa de estado entre consultas.
- Nada é consultado ao abrir o painel; removida a leitura de interfaces de rede locais e as permissões `tabs`/`system.network`.
- Chaves de API mascaradas, com botões para limpar histórico e apagar chaves; texto de privacidade nas configurações.
- Nome SiemTool em tudo, rodapé sem promessa falsa de "zero telemetria" e sem link quebrado. Repositório Git local, README e suíte de testes criados.
- Versão Blue publicável separada da completa: build que gera o pacote só com tradutor + reputação e falha se código da aba Red vazar; ficha de loja e política de privacidade em `store/`.

### Interno 1.0.0 — anterior a 20/12/2026

- Versão original de uso pessoal: tradutor para Wazuh, Splunk, Sentinel e QRadar e consulta de reputação de IP, domínio e hash, com aba Red local de comandos de estudo. Auditada integralmente em 20/12/2026, o que gerou as correções das versões seguintes.
