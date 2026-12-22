# Política de Privacidade — SiemTool

Última atualização: 21 de dezembro de 2026.

A SiemTool é uma extensão de navegador que traduz consultas entre plataformas SIEM e consulta a reputação de indicadores (IP, domínio e hash). Esta política explica quais dados saem do seu navegador, quando e para onde.

## O que a extensão NÃO faz

- Não coleta telemetria, analytics ou dados de uso.
- Não consulta nada automaticamente ao abrir o painel.
- Não lê o conteúdo das páginas que você visita, com uma exceção pedida por você: ao clicar em "Extrair IOCs da página", o texto visível da aba ativa é lido e varrido localmente em busca de indicadores (IP, domínio, URL, hash, e-mail). Nada dessa leitura sai do navegador nem é guardado por si só; indicadores extraídos só são enviados se você depois disparar uma consulta (individual ou em lote, abaixo). O menu de contexto usa apenas o texto que você selecionar e mandar traduzir.
- Não sincroniza nem envia para o desenvolvedor suas chaves de API, histórico ou configurações.

## O que fica no seu navegador

Guardados localmente (`chrome.storage.local`, sem sincronização):

- Preferências de exibição dos SIEMs.
- Histórico das últimas buscas e consultas (até 20 indicadores), apagável nas configurações.
- Um cache local dos resultados de reputação por até 6 horas (até 50 indicadores), para não repetir a mesma consulta às fontes; apagável nas configurações em "Limpar cache de reputação". Limpar o histórico não apaga o cache, e vice-versa.
- Se você exportar as configurações, o arquivo gerado fica onde você salvar: ele nunca inclui histórico nem cache, e só inclui chaves de API se você usar o botão específico e confirmar o aviso de segredo. Importar um arquivo de configurações só altera o que está nele.
- As chaves de API que você mesmo cadastrar (VirusTotal, MalwareBazaar, AbuseIPDB), apagáveis nas configurações.
- Um cache de até 1 hora do seu IP público, somente se você clicar no selo "IP: consultar".

## O que é enviado para terceiros, e quando

Somente quando você dispara uma consulta de reputação, o indicador consultado (IP, domínio ou hash) é enviado às fontes daquela consulta:

- Hash: Team Cymru (via Cloudflare DNS; se falhar, via Google DNS), ThreatMiner, CIRCL Hashlookup e, se configurados, VirusTotal e MalwareBazaar.
- IP: serviço de geolocalização (FreeIPAPI; se falhar, ipwho.is) e, se configurados, AbuseIPDB e VirusTotal.
- Domínio: WHOIS/RDAP (who-dat; se falhar, RDAP oficial via rdap.org, que redireciona ao registry do domínio), urlscan.io e, se configurado, VirusTotal.
- IP público: api.ipify.org (se falhar, api64.ipify.org), apenas ao clicar no selo correspondente.
- Consulta em lote: ao clicar em "Consultar todos" na lista de IOCs extraídos, até 25 indicadores por rodada são consultados um por vez nas mesmas fontes acima (URL consulta o host; e-mail não é enviado a fonte alguma). Indicador com resultado válido no cache local não é consultado de novo. Se uma fonte atingir o limite de requisições, o lote é interrompido.

Cada serviço recebe apenas o indicador e, quando aplicável, a sua chave de API daquele serviço. O tratamento nesses serviços segue as políticas de privacidade deles. Não envie indicadores que você não possa compartilhar com essas fontes.

## Contato

Dúvidas sobre privacidade: contato@perciocastelo.com.br
