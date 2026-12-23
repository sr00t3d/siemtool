# SiemTool

Extensão de navegador (Manifest V3, painel lateral) para analistas de SOC e times de detecção e resposta: traduz um indicador para a sintaxe de sete SIEMs e consulta a reputação de IP, domínio e hash em fontes públicas e nas APIs que o próprio usuário configurar. Interface em português e inglês.

Versão atual: **1.0.0** (primeira release pública). Histórico em [CHANGELOG.md](CHANGELOG.md).

**Projeto:** [perciocastelo.com.br/projetos/br/siemtool.html](https://perciocastelo.com.br/projetos/br/siemtool.html) · [English](https://perciocastelo.com.br/projetos/en/siemtool.html) · **Privacidade:** [política publicada](https://perciocastelo.com.br/projetos/siemtool/privacidade.html) · **Download:** [release v1.0.1](https://github.com/sr00t3d/siemtool/releases/tag/v1.0.1)

## Capturas e vídeo

![Um indicador, sete SIEMs](docs/captura-1280x800.png)

![Da página ao veredito: IOCs extraídos e reputação em lote](docs/captura-reputacao-1280x800.png)

| Extrair IOCs da página | Consultar todos |
|---|---|
| ![Extrair IOCs da página](docs/uso-02-extrair-iocs.png) | ![Consultar todos](docs/uso-03-consultar-todos.png) |

**Vídeo de uso (64 s, com narração):**



https://github.com/user-attachments/assets/34bdf25e-cac2-4467-a457-a3247501aded



## Recursos

### Tradutor SIEM

Digite ou cole um indicador — IP de origem/destino, usuário, processo, Event ID, hash, domínio/URL ou linha de comando — e a extensão gera a consulta pronta para copiar em:

- **Wazuh** — DQL, Lucene e WQL (filtro da API do manager)
- **Splunk** — SPL
- **Microsoft Sentinel** — KQL
- **IBM QRadar** — AQL
- **Elastic** — KQL (ECS)
- **Google Chronicle** — YARA-L (UDM)
- **CrowdStrike LogScale** — CQL

Período (24h, 7d, 30d), negação (NOT), múltiplos valores e curingas são traduzidos para a sintaxe de cada plataforma. Os cards se adaptam à largura do painel (2x2 na largura típica do painel lateral) e cada SIEM pode ser mostrado ou ocultado. "Copiar Todas" copia as consultas visíveis de uma vez.

**Detecção automática:** ao colar o valor, a extensão reconhece o tipo (IPv4, IPv6, hash MD5/SHA-1/SHA-256, domínio, URL, e-mail, processo, Event ID, linha de comando) e ajusta o campo, inclusive a partir de formas defanged como `8.8.8[.]8` ou `hxxp://evil(.)com`. Selecionar um texto em qualquer página e usar o menu de contexto "Traduzir no SiemTool" também funciona, com o painel aberto ou fechado.

Os templates assumem o schema comum de cada plataforma (Wazuh 4.x com Sysmon, tabelas Defender/Sentinel, CIM do Splunk, QRadar padrão, ECS no Elastic/LogScale, UDM no Chronicle). Confira o nome do campo no seu ambiente antes de usar em produção.

### Extrair IOCs da página

Um clique em "Extrair IOCs da página" lê o texto visível da aba ativa e lista localmente IPs, domínios, URLs, hashes e e-mails, inclusive formas defanged, agrupados por tipo e sem duplicados. Clicar num IOC preenche o tradutor e gera as consultas. Nada dessa leitura sai do navegador.

### Reputação de indicadores

Para IP, domínio e hash, a consulta roda em fontes que não pedem chave — Team Cymru, ThreatMiner, CIRCL Hashlookup, urlscan.io, WHOIS/RDAP e geolocalização de IP — e, se você configurar suas próprias chaves gratuitas, também **VirusTotal**, **MalwareBazaar** e **AbuseIPDB**. Sem chave, a fonte correspondente diz que está sem chave; o veredito nunca é inventado ("Sem detecção conhecida", "Sem fonte" quando nenhuma fonte com veredito respondeu).

- **Fallback em todas as consultas:** se a fonte primária falhar (rede, timeout, erro 5xx), uma fonte equivalente responde — WHOIS cai para o RDAP oficial, geolocalização para o ipwho.is, DNS para o Google DNS — e a aba indica "Fonte: … (fallback)". Fontes com chave repetem uma vez antes de rotacionar para a próxima chave configurada.
- **Reputação em lote:** "Consultar todos" na lista de IOCs extraídos consulta até 25 indicadores por rodada, um por vez, com selo por item (Malicioso / Suspeito / Sem detecção conhecida / Sem fonte / Erro), progresso, cancelamento e resumo defanged copiável para o ticket. E-mail não é enviado a fonte alguma.
- **Cache local:** resultado sem erro de fonte fica em cache no navegador por até 6 horas (até 50 indicadores), com selo "Cache de HH:MM" e botão "Atualizar" para forçar consulta nova.
- **Exportação:** relatório em TXT ou para impressão/PDF, no idioma da interface.

### Defang / Refang

"Defang" copia o indicador atual em forma segura para ticket e chat (`8[.]8[.]8[.]8`, `hxxps://evil[.]com`), sem alterar o campo. "Refang" normaliza um valor defanged colado no campo para a forma real. A lista de IOCs extraídos também pode ser copiada defanged.

### Configurações

- Idioma da interface: Automático, Português ou English (persistido).
- Chaves de API próprias (VirusTotal, MalwareBazaar, AbuseIPDB), mascaradas na tela, com botões para limpar histórico, apagar chaves e limpar o cache de reputação.
- **Exportar/importar configurações** em arquivo JSON versionado. A exportação padrão nunca inclui chaves, histórico nem cache; há um botão separado, com confirmação explícita, para exportar incluindo as chaves.
- Histórico das últimas 20 buscas e consultas, reaplicável com um clique.
- Introdução (onboarding) de três passos na primeira abertura de instalação nova; pode ser revista nas configurações.

Atalho sugerido para abrir o painel: `Ctrl+Shift+Y` (`Command+Shift+Y` no macOS).

## Instalar para testar

Publicada na [Microsoft Edge Add-ons](https://microsoftedge.microsoft.com/addons/detail/abnckkpikkgnoenmodgcjoldgpjaniii) e na [Chrome Web Store](https://chromewebstore.google.com/detail/dehnkfdnandddmdoghiobcgpbgclbkje); Firefox em análise. Este repositório contém a versão pública (tradutor SIEM + reputação).

### Chrome, Brave e Edge

1. Abra `chrome://extensions` (Chrome), `brave://extensions` (Brave) ou `edge://extensions` (Edge).
2. Ative o modo de desenvolvedor.
3. "Carregar sem compactação" e selecione a raiz deste repositório.
4. Clique no ícone da extensão ou use `Ctrl+Shift+Y` para abrir o painel lateral.

### Firefox

O pacote do Firefox (barra lateral via `sidebar_action`) é gerado a partir deste código no projeto de origem; o `manifest.json` desta raiz é o de Chromium (`side_panel`).

## Privacidade

Resumo coerente com a política completa em `store/privacidade-pt.md` (EN: `store/privacidade-en.md`):

- Nada é consultado ao abrir o painel, e não há telemetria nem analytics. O IP público só é buscado ao clicar no selo "IP: consultar".
- O indicador só é enviado às fontes da consulta que você disparar (individual ou em lote de até 25, só ao clicar em "Consultar todos"). Cada fonte recebe apenas o indicador e, quando aplicável, a sua chave daquela fonte.
- A extração de IOCs lê o texto visível da aba ativa somente no clique e processa tudo localmente; o conteúdo da página não é enviado a servidor algum.
- Chaves de API, histórico (até 20), cache de reputação (até 6 horas, até 50 indicadores) e preferências ficam só neste navegador (`chrome.storage.local`, sem sincronização) e podem ser apagados nas configurações.
- Use apenas chaves de API suas e respeite os limites de cada serviço. Não envie indicadores que você não possa compartilhar com as fontes consultadas.

## Estrutura

```
manifest.json          Manifest MV3 (Chromium, painel lateral)
popup.html/.css/.js    Painel lateral: tradutor, reputação, IOCs, configurações
service-worker.js      Background: menu de contexto, abertura do painel
_locales/              Nome e descrição da extensão em PT-BR e EN
icons/                 Ícones 16/48/128
store/                 Política de privacidade PT/EN
CHANGELOG.md           Histórico de versões
```

## Licença

Apache-2.0. Veja o arquivo [LICENSE](LICENSE).
