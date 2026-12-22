// Escape de HTML para qualquer dado externo (API, usuario, selecao) antes de innerHTML.
function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
  }[c]));
}
const esc = escapeHtml;

// Validacao de indicadores
function isValidHash(value) {
  return /^[a-fA-F0-9]{32}$/.test(value) || /^[a-fA-F0-9]{40}$/.test(value) || /^[a-fA-F0-9]{64}$/.test(value);
}
function isValidDomain(value) {
  return /^(?=.{4,253}$)([a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,63}$/.test(value);
}

// fetch com timeout: nenhuma consulta fica pendurada para sempre
async function fetchWithTimeout(url, options = {}, timeoutMs = 15000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    return await fetch(url, { ...options, signal: controller.signal });
  } finally {
    clearTimeout(timer);
  }
}

// Fallback/retry das consultas de reputacao.
// Falha que aciona fallback ou retry: excecao de rede, timeout, status >= 500
// e 429 apenas onde nao ha rotacao de chave. Status com significado (404 do
// VirusTotal/RDAP, 401/403 de credencial) NAO e falha: volta para o chamador.
function isRetryableStatus(status, retry429 = false) {
  return status >= 500 || (retry429 && status === 429);
}

// Retry unico automatico para fontes sem alternativa publica equivalente.
async function fetchWithRetry(url, options = {}, opts = {}) {
  try {
    const res = await fetchWithTimeout(url, options, opts.timeoutMs);
    if (!isRetryableStatus(res.status, opts.retry429)) return res;
  } catch (err) {
    // rede/timeout: cai para a segunda (e ultima) tentativa abaixo
  }
  return fetchWithTimeout(url, options, opts.timeoutMs);
}

// Tenta cada fonte em ordem; devolve { value, json, status, source,
// usedFallback, failures }. attempt.transform(json, status) normaliza o shape
// e pode lancar para contar como falha daquela fonte. Se todas falharem,
// lanca Error com .failures = [{ name, status?, error? }].
async function fetchJsonWithFallback(attempts, opts = {}) {
  const failures = [];
  for (let i = 0; i < attempts.length; i++) {
    const attempt = attempts[i];
    let res;
    try {
      res = await fetchWithTimeout(attempt.url, attempt.options || {}, opts.timeoutMs);
    } catch (err) {
      failures.push({ name: attempt.name, error: String((err && err.message) || err) });
      continue;
    }
    if (isRetryableStatus(res.status, opts.retry429)) {
      failures.push({ name: attempt.name, status: res.status });
      continue;
    }
    let json = null;
    try {
      json = await res.json();
    } catch (err) {
      // 200 sem JSON e falha da fonte; status aceito (ex.: 404 RDAP) pode vir
      // sem corpo JSON e segue para o transform com json = null.
      if (res.status === 200) {
        failures.push({ name: attempt.name, status: res.status, error: 'invalid-json' });
        continue;
      }
    }
    let value;
    try {
      value = attempt.transform ? attempt.transform(json, res.status) : json;
    } catch (err) {
      failures.push({ name: attempt.name, status: res.status, error: String((err && err.message) || err) });
      continue;
    }
    return { value, json, status: res.status, source: attempt.name, usedFallback: i > 0, failures };
  }
  const err = new Error('all-sources-failed');
  err.failures = failures;
  throw err;
}

// RDAP oficial -> mesmo shape do Who-Dat que renderWhoisReport/exportacao consomem.
function normalizeRdapWhois(json, status) {
  if (status === 404) {
    return { isRegistered: false, registrar: { name: null }, dates: {}, nameservers: [] };
  }
  const data = json || {};
  const eventDate = (action) => {
    const ev = (data.events || []).find(e => e && e.eventAction === action);
    return ev ? ev.eventDate : null;
  };
  let registrarName = null;
  const findRegistrar = (entities) => {
    for (const ent of entities || []) {
      if (!ent) continue;
      if ((ent.roles || []).includes('registrar')) {
        const vcard = Array.isArray(ent.vcardArray) ? ent.vcardArray[1] : null;
        const fn = Array.isArray(vcard) ? vcard.find(v => Array.isArray(v) && v[0] === 'fn') : null;
        if (fn && fn[3]) return fn[3];
      }
      const nested = findRegistrar(ent.entities);
      if (nested) return nested;
    }
    return null;
  };
  registrarName = findRegistrar(data.entities);
  return {
    isRegistered: true,
    registrar: { name: registrarName },
    dates: {
      created: eventDate('registration'),
      expires: eventDate('expiration'),
      updated: eventDate('last changed')
    },
    nameservers: (data.nameservers || []).map(ns => ({ name: ns && ns.ldhName })).filter(ns => ns.name),
    status: data.status || []
  };
}

// ipwho.is -> mesmo shape do FreeIPAPI. Sem bloco security, isProxy = null
// (desconhecido), nunca "sem proxy" inventado.
function normalizeIpwhois(json) {
  if (!json || json.success === false) {
    throw new Error('ipwho.is: ' + ((json && json.message) || 'resposta invalida'));
  }
  const conn = json.connection || {};
  const sec = json.security;
  let isProxy = null;
  if (sec && ('proxy' in sec || 'vpn' in sec || 'tor' in sec)) {
    isProxy = Boolean(sec.proxy || sec.vpn || sec.tor);
  }
  return {
    countryName: json.country || null,
    countryCode: json.country_code || '',
    regionName: json.region || null,
    cityName: json.city || null,
    zipCode: json.postal || null,
    asnOrganization: conn.org || conn.isp || null,
    asn: conn.asn != null ? String(conn.asn).replace(/^AS/i, '') : null,
    isProxy
  };
}

// ---- i18n PT/EN: Auto segue o idioma do navegador; seletor nas configuracoes ----
const I18N = {
  pt: {
    showSiems: 'Exibir SIEMs', copyAll: 'Copiar Todas', exclude: 'Excluir (NOT)',
    schemaNote: 'Templates assumem schema comum (Wazuh 4.x + Sysmon, Defender/Sentinel, CIM do Splunk, QRadar padrão, ECS do Elastic, UDM do Chronicle, LogScale estilo ECS). Confira o campo no seu ambiente.',
    searchField: 'Campo de Busca', period: 'Período', noLimit: 'Sem Limite',
    last24h: 'Últimas 24h', last7d: 'Últimos 7 dias', last30d: 'Últimos 30 dias',
    searchValue: 'Valor de Pesquisa',
    placeholder: 'Insira o IP, usuário, processo ou curinga (ex: 192.168.1.*)...',
    checkReputation: 'Consultar Reputação', copy: 'Copiar', waiting: 'Aguardando entrada...',
    ipQuery: 'IP: consultar', settings: 'Configurações', closePanel: 'Fechar Painel Lateral',
    history: 'Histórico', clear: 'Limpar', detected: 'Detectado',
    footer: 'Desenvolvido por Percio Castelo • Consultas externas só quando você pede', footerSite: 'Site', footerDonate: 'Doar',
    enableVt: 'Ativar consulta ao VirusTotal', enableMb: 'Ativar consulta ao MalwareBazaar',
    enableAbuse: 'Ativar consulta ao AbuseIPDB',
    vtKeys: 'Chaves de API do VirusTotal (uma por linha)',
    mbKeys: 'Chaves de API do MalwareBazaar (uma por linha)',
    abuseKeys: 'Chaves de API do AbuseIPDB (uma por linha)',
    keyHelp: 'Se uma chave atingir o limite da sua conta, a próxima da lista é tentada. Use só chaves suas.',
    defaultTab: 'Aba Padrão ao Iniciar',
    defaultTabHelp: 'Escolha qual visualização será carregada automaticamente ao abrir a extensão.',
    showKeys: 'Mostrar chaves de API',
    privacyNote: 'As chaves ficam salvas só neste navegador, sem sincronização. O indicador consultado (IP, domínio ou hash) é enviado apenas às fontes da consulta que você disparar.',
    clearHistory: 'Limpar histórico', clearKeys: 'Apagar chaves salvas',
    saveSettings: 'Salvar Configurações', language: 'Idioma da interface',
    langAuto: 'Automático (navegador)', copied: 'Copiado!',
    unknown: 'Desconhecido',
    unknownF: 'Desconhecida',
    noDataNotChecked: 'Sem dados ou não consultado.',
    noDataDisabled: 'Sem dados, desativado ou não encontrado.',
    noDataNotFound: 'Sem dados ou não encontrado.',
    never: 'Nunca',
    yes: 'SIM',
    no: 'NÃO',
    noWord: 'Não',
    malicious: 'Malicioso',
    suspicious: 'Suspeito',
    noDetection: 'Sem detecção',
    noKnownDetection: 'Sem detecção conhecida',
    detectionPct: 'de Detecção',
    detectionWord: 'detecção',
    notFound: 'Não Encontrado',
    notFound404: 'Não Encontrado (404)',
    notInBase: 'Não encontrado nesta base',
    notListedBase: 'Não cadastrado nesta base',
    disabled: 'Desativado',
    verdict: 'Veredito',
    country: 'País',
    regionState: 'Região/Estado',
    region: 'Região',
    city: 'Cidade',
    isp: 'Provedor (ISP)',
    zipCode: 'Código Postal',
    connectionType: 'Tipo de Conexão',
    proxyDetected: 'VPN / Proxy Detectado',
    noProxy: 'Sem proxy detectado',
    abuseScore: 'Score de Confiança de Abuso',
    abuseConfidence: 'Confiança de Abuso',
    totalReports: 'Total de Reportes',
    totalReportsAlt: 'Total de Relatórios',
    reportsWord: 'reportes',
    lastReport: 'Último Reporte',
    lastReportLower: 'Último reporte',
    usageCategory: 'Categoria de Uso',
    noReports: 'Sem reportes (0%)',
    registrationCountry: 'País de Registro',
    domainWord: 'Domínio',
    registrar: 'Registrador',
    creation: 'Criação',
    expiration: 'Expiração',
    updated: 'Atualização',
    dnsServers: 'Servidores DNS',
    dnsServersNs: 'Servidores DNS (NS)',
    domainAge: 'Idade do Domínio',
    age: 'Idade',
    notRegistered: 'Não Registrado',
    notRegisteredStatus: 'Não Registrado / Sem dados ativos',
    newlyCreatedDomain: 'Domínio Recém-Criado',
    oldDomain: 'Domínio antigo',
    pageTitle: 'Título da Página',
    noTitle: 'Sem Título',
    serverIp: 'IP do Servidor',
    webServer: 'Servidor Web',
    requests: 'Requisições',
    totalRequests: 'Total de Requisições',
    reportLink: 'Link do Relatório',
    viewReport: 'Ver Relatório ↗',
    scanFound: 'Scan encontrado',
    noHistory: 'Sem Histórico',
    scanDate: 'Data do Escaneamento',
    originCountry: 'País de Origem',
    origin: 'Origem',
    providerAsn: 'Provedor (ASN)',
    clickToCheckIp: 'Clique para consultar este IP no SiemTool',
    fileWord: 'Arquivo',
    size: 'Tamanho',
    typeWord: 'Tipo',
    firstSeen: 'Primeira vez visto',
    lastSeen: 'Última vez visto',
    firstSeenCap: 'Primeira Vez Visto',
    lastSeenCap: 'Última Vez Visto',
    firstSeenShort: 'Primeira Vista',
    signature: 'Assinatura',
    unknownSignature: 'Assinatura desconhecida',
    sampleFound: 'Amostra Encontrada',
    knownSample: 'Amostra Conhecida',
    trustLevel: 'Nível de Confiança',
    knownMalicious: 'Conhecido Malicioso',
    threatSource: 'Fonte de Ameaça',
    baseTrust: 'Confiança da Base',
    foundInBase: 'Encontrado na Base',
    sourceWord: 'Fonte',
    lastDetection: 'Última Detecção',
    lastUpdate: 'Última atualização',
    reputationWord: 'Reputação',
    reputationVotes: 'Reputação (Votos)',
    votesWord: 'Votos',
    positiveVotes: 'Votos Positivos',
    negativeVotes: 'Votos Negativos',
    selectedEngines: 'Motores Selecionados',
    maliciousPl: 'Maliciosos',
    suspiciousPl: 'Suspeitos',
    harmlessPl: 'Inofensivos',
    checkHash: 'Consultar Reputação do Hash',
    checkIp: 'Consultar Reputação do IP',
    checkDomain: 'Consultar Reputação do Domínio',
    repIp: 'Reputação do IP',
    repDomain: 'Reputação do Domínio',
    repHash: 'Reputação do Hash',
    clearHistoryConfirm: 'Limpar todo o histórico de consultas?',
    clearKeysConfirm: 'Apagar todas as chaves de API salvas neste navegador?',
    queryErrorCode: 'Erro na consulta (Código {n}).',
    apiErrorCode: 'Erro na API (Código {n}).',
    unknownError: 'Erro desconhecido na consulta.',
    unknownErrorShort: 'Erro desconhecido',
    rateLimit: 'Limite de requisições excedido em todas as chaves (429).',
    invalidCreds: 'Credenciais de API inválidas em todas as chaves (401/403).',
    netFail: 'Falha na conexão de rede com {name}.',
    netFailVt: 'Falha na conexão de rede com o VirusTotal.',
    netFailWhoDat: 'Falha na conexão de rede com a API Who-Dat.',
    fallbackSource: 'Fonte: {name} (fallback)',
    allSourcesFailed: 'Falha na consulta: {primary} e o fallback ({fallback}) não responderam.',
    proxyUnknown: 'Proxy: desconhecido',
    extractIocs: 'Extrair IOCs da página', defang: 'Defang', refang: 'Refang',
    copyDefangedList: 'Copiar lista defanged', closeIocPanel: 'Fechar lista de IOCs',
    iocPanelTitle: 'IOCs da página ({n})', iocExtracting: 'Extraindo...',
    iocNone: 'Nenhum IOC encontrado nesta página.',
    iocTruncated: 'Lista truncada: {n} IOCs encontrados no total.',
    iocExtractError: 'Não foi possível ler esta aba (página interna, loja, PDF ou permissão). Clique no ícone da extensão nesta aba e tente de novo.',
    iocIpv4: 'IPv4', iocIpv6: 'IPv6', iocDomain: 'Domínios', iocUrl: 'URLs',
    iocHash: 'Hashes', iocEmail: 'E-mails',
    defangedCopied: 'Copiado defanged: {value}',
    defangNotApplicable: 'Defang não se aplica a este valor (só URL, IP, domínio ou e-mail).',
    refanged: 'Valor normalizado (refang).',
    refangNothing: 'Nada para normalizar neste valor.',
    defangedListCopied: 'Lista defanged copiada.',
    copyFailed: 'Não foi possível copiar.',
    batchCheckAll: 'Consultar todos', batchCancel: 'Cancelar',
    batchBusy: 'Já há uma consulta em andamento; aguarde terminar.',
    batchCopySummary: 'Copiar resumo', batchSummaryCopied: 'Resumo copiado.',
    batchProgress: 'Consultando {done}/{total}…',
    batchDone: 'Lote concluído: {done}/{total} consultados.',
    batchLimitNotice: '{skipped} indicador(es) ficaram de fora do limite de {limit} por rodada.',
    batchRateLimitNotice: 'Uma fonte atingiu o limite (429); o lote foi interrompido para não martelar a API e os restantes não foram consultados.',
    batchCancelledNotice: 'Lote cancelado; os resultados já obtidos foram mantidos e os restantes não foram consultados.',
    batchNoSource: 'Sem fonte', batchError: 'Erro', batchNotChecked: 'Não consultado',
    batchCacheWord: 'cache', batchPartialWord: 'parcial',
    batchSummaryTitle: 'Resumo de reputação dos IOCs',
    batchDetailVt: '{malicious} malicioso(s), {suspicious} suspeito(s) de {total} engines',
    batchDetailAbuse: 'score de abuso {score}%',
    batchDetailMb: 'amostra conhecida ({signature})',
    batchDetailCymru: '{pct}% de detecção',
    batchDetailCircl: 'hash conhecido como malicioso',
    batchDetailThreatMiner: 'amostra conhecida na base',
    batchDetailProxy: 'proxy/VPN/Tor detectado',
    batchDetailNewDomain: 'domínio criado há menos de 30 dias',
    batchDetailClean: 'sem detecção em {sources}',
    batchDetailError: 'fontes com erro: {sources}',
    batchDetailNoSource: 'nenhuma fonte de reputação para e-mail',
    batchDetailNoVerdict: 'nenhuma fonte com veredito respondeu',
    batchReasonLimit: 'fora do limite de {limit} por rodada',
    batchReasonCancelled: 'lote cancelado antes deste indicador',
    batchReasonRateLimit: 'lote interrompido por limite de uma fonte (429)',
    checking: 'Consultando {name}...',
    geolocation: 'Geolocalização',
    disabledVt: 'O VirusTotal está desativado ou sem chaves de API configuradas.',
    disabledMb: 'O MalwareBazaar está desativado ou sem chaves de API configuradas.',
    disabledAbuse: 'O AbuseIPDB está desativado ou sem chave de API configurada.',
    clickGear: 'Clique na engrenagem ⚙️ no topo para configurar.',
    hashNotInVt: 'Este hash não foi encontrado no banco de dados do VirusTotal.',
    ipNotInVt: 'Este IP não foi encontrado no banco de dados do VirusTotal.',
    domainNotInVt: 'Este domínio não foi encontrado no banco de dados do VirusTotal.',
    absenceNote: 'Ausência no banco não prova que é limpo: pode ser raro ou nunca ter sido enviado para análise.',
    hashNotInThreatMiner: 'Este hash não foi encontrado na base de dados do ThreatMiner.',
    hashNotInCircl: 'Este hash não foi encontrado na base de dados do CIRCL Hashlookup.',
    hashNotInMb: 'Este hash não consta no banco de dados do MalwareBazaar (Abuse.ch).',
    hashNotInCymru1: 'Este hash não consta na base de dados de reputação do Cymru MHR (Status NXDOMAIN).',
    hashNotInCymru2: 'Isso indica que o arquivo não é classificado como malicioso por esta base.',
    cymruNote: 'Nota: O Team Cymru MHR funciona prioritariamente com hashes MD5 e SHA-1.',
    cymruAbout: 'O Malware Hash Registry (MHR) do Team Cymru é um serviço público que contém informações de reputação compiladas de múltiplos motores antivírus.',
    serviceUnavailable: 'Serviço Indisponível (Erro {n})',
    threatMinerDown: 'A API do ThreatMiner está instável ou offline neste momento.',
    circlUnsupported: 'Formato de hash não suportado pelo CIRCL.',
    theDomain: 'O domínio',
    domainAvailable: 'está disponível para registro ou não possui dados de WHOIS ativos.',
    noScan: 'Nenhum escaneamento recente encontrado para este domínio no urlscan.io.',
    popupBlocked: 'Pop-up bloqueado pelo navegador. Por favor, permita pop-ups para exportar o relatório PDF.',
    invalidIpTitle: 'Endereço IP Inválido',
    invalidIpDetail: 'O endereço informado não corresponde a um IP IPv4 válido (ex: 8.8.8.8). Verifique se há curingas ou caracteres inválidos.',
    invalidDomainTitle: 'Domínio Inválido',
    invalidDomainDetail: 'O formato do domínio é inválido (ex: google.com). Verifique o valor e certifique-se de que não inseriu um IP.',
    invalidHashTitle: 'Hash Inválido ({n} caracteres)',
    invalidHashDetail: 'Um hash válido é hexadecimal com 32 caracteres (MD5), 40 (SHA-1) ou 64 (SHA-256).',
    txtIpTitle: 'RELATÓRIO UNIFICADO DE IP',
    txtDomainTitle: 'RELATÓRIO UNIFICADO DE DOMÍNIO',
    txtHashTitle: 'RELATÓRIO UNIFICADO DE AMEAÇA',
    generatedAt: 'Gerado em',
    analyzedIp: 'IP Analisado',
    analyzedDomain: 'Domínio Analisado',
    analyzedHash: 'Hash Analisado',
    geoSectionTxt: '1. GEOLOCALIZAÇÃO & CONEXÃO (FreeIPAPI):',
    vtIpSectionTxt: '3. VIRUSTOTAL (REPUTAÇÃO IP):',
    vtDomainSectionTxt: '3. VIRUSTOTAL (DOMÍNIO):',
    ipReportTitle: 'Relatório de Reputação do IP',
    domainReportTitle: 'Relatório de Reputação do Domínio',
    hashReportTitle: 'Relatório Unificado de Reputação de Hash',
    queryDate: 'Data da Consulta',
    geoSection: '1. Geolocalização & Informações do Provedor',
    abuseSection: '2. Relatórios de Abuso (AbuseIPDB)',
    vtVerdictsSection: '3. Vereditos (VirusTotal)',
    whoisSection: '1. Registro & WHOIS (RDAP)',
    urlscanSection: '2. Comportamento & Atividade (urlscan.io)',
    daysWord: 'dias',
    yearsWord: 'ano(s)',
    andWord: 'e',
    createdRecently: 'Criado recentemente!',
    historyEmpty: 'Nenhuma busca recente.',
    removeHistory: 'Remover do histórico',
    exportTxtTitle: 'Exportar TXT',
    exportPdfTitle: 'Exportar PDF',
    collapseExpand: 'Recolher/Expandir',
    closeWord: 'Fechar',
    waitingCheck: 'Aguardando consulta...',
    searchHistory: 'Histórico de Pesquisa',
    clearField: 'Limpar campo',
    reportFile: 'Relatorio',
    domainFile: 'Dominio',
    reputationFile: 'Reputacao',
    cachedAt: 'Cache de {time}',
    refresh: 'Atualizar',
    cacheSource: 'Fonte: cache local de {time}',
    clearRepCache: 'Limpar cache de reputação',
    clearRepCacheConfirm: 'Limpar o cache local de reputação (resultados guardados por até 6 horas)?',
    repCacheCleared: 'Cache de reputação limpo.',
    exportSettings: 'Exportar configurações',
    exportSettingsWithKeys: 'Exportar com chaves de API',
    importSettings: 'Importar configurações',
    configBackupHelp: 'O arquivo de configurações não inclui histórico nem cache. Exportar com chaves grava segredos no arquivo: guarde-o em local seguro.',
    exportKeysConfirm: 'ATENÇÃO: o arquivo conterá suas chaves de API em texto puro (segredos). Qualquer pessoa com o arquivo poderá usá-las. Exportar mesmo assim?',
    settingsExported: 'Configurações exportadas.',
    settingsExportedWithKeys: 'Configurações exportadas COM chaves de API. Guarde o arquivo em local seguro.',
    importConfirm: 'Importar estas configurações e sobrescrever as atuais?',
    importConfirmWithKeys: 'Importar estas configurações e sobrescrever as atuais, incluindo as chaves de API salvas?',
    settingsImported: 'Configurações importadas.',
    importInvalid: 'Arquivo de configurações inválido: nada foi alterado.',
    importFailed: 'Não foi possível importar: nada foi alterado.',
    introStep1Title: 'Traduza entre SIEMs',
    introStep1Body: 'Cole um indicador — IP, domínio, hash, usuário, processo — e copie a query pronta para Wazuh, Splunk, Sentinel, QRadar, Elastic, Chronicle e LogScale.',
    introStep2Title: 'Extraia IOCs da página',
    introStep2Body: 'Numa página de alerta ou relatório, clique em Extrair IOCs da página para listar IPs, domínios, URLs e hashes. Depois, Consultar todos traz o veredito de cada um.',
    introStep3Title: 'Reputação e chaves',
    introStep3Body: 'Várias fontes funcionam sem chave. VirusTotal, AbuseIPDB e MalwareBazaar pedem sua chave gratuita nas configurações; sem chave, o selo diz Sem fonte em vez de inventar um veredito.',
    introSkip: 'Pular', introNext: 'Próximo', introFinish: 'Concluir',
    introClose: 'Fechar introdução',
    showIntroAgain: 'Ver introdução novamente',
    fields: { source_ip: 'IP de Origem', destination_ip: 'IP de Destino', user_name: 'Nome de Usuário', process_name: 'Nome do Processo', file_hash: 'Hash de Arquivo', domain_name: 'Domínio / URL', event_id: 'ID do Evento', command_line: 'Linha de Comando' }
  },
  en: {
    showSiems: 'Show SIEMs', copyAll: 'Copy All', exclude: 'Exclude (NOT)',
    schemaNote: 'Templates assume each platform\'s common schema (Wazuh 4.x + Sysmon, Defender/Sentinel, Splunk CIM, standard QRadar, Elastic ECS, Chronicle UDM, LogScale ECS-like). Verify the field in your environment.',
    searchField: 'Search Field', period: 'Time Range', noLimit: 'No Limit',
    last24h: 'Last 24h', last7d: 'Last 7 days', last30d: 'Last 30 days',
    searchValue: 'Search Value',
    placeholder: 'Enter an IP, user, process or wildcard (e.g. 192.168.1.*)...',
    checkReputation: 'Check Reputation', copy: 'Copy', waiting: 'Waiting for input...',
    ipQuery: 'IP: check', settings: 'Settings', closePanel: 'Close Side Panel',
    history: 'History', clear: 'Clear', detected: 'Detected',
    footer: 'Built by Percio Castelo • External checks only when you ask', footerSite: 'Website', footerDonate: 'Donate',
    enableVt: 'Enable VirusTotal checks', enableMb: 'Enable MalwareBazaar checks',
    enableAbuse: 'Enable AbuseIPDB checks',
    vtKeys: 'VirusTotal API keys (one per line)',
    mbKeys: 'MalwareBazaar API keys (one per line)',
    abuseKeys: 'AbuseIPDB API keys (one per line)',
    keyHelp: 'If a key hits your account limit, the next one is tried. Use only your own keys.',
    defaultTab: 'Default Tab on Open',
    defaultTabHelp: 'Choose which view loads automatically when the extension opens.',
    showKeys: 'Show API keys',
    privacyNote: 'Keys are stored only in this browser, never synced. The indicator you check (IP, domain or hash) is sent only to the sources of the check you trigger.',
    clearHistory: 'Clear history', clearKeys: 'Delete saved keys',
    saveSettings: 'Save Settings', language: 'Interface language',
    langAuto: 'Automatic (browser)', copied: 'Copied!',
    unknown: 'Unknown',
    unknownF: 'Unknown',
    noDataNotChecked: 'No data or not checked.',
    noDataDisabled: 'No data, disabled or not found.',
    noDataNotFound: 'No data or not found.',
    never: 'Never',
    yes: 'YES',
    no: 'NO',
    noWord: 'No',
    malicious: 'Malicious',
    suspicious: 'Suspicious',
    noDetection: 'No detection',
    noKnownDetection: 'No known detection',
    detectionPct: 'detection',
    detectionWord: 'detection',
    notFound: 'Not Found',
    notFound404: 'Not Found (404)',
    notInBase: 'Not found in this database',
    notListedBase: 'Not listed in this database',
    disabled: 'Disabled',
    verdict: 'Verdict',
    country: 'Country',
    regionState: 'Region/State',
    region: 'Region',
    city: 'City',
    isp: 'Provider (ISP)',
    zipCode: 'ZIP Code',
    connectionType: 'Connection Type',
    proxyDetected: 'VPN / Proxy Detected',
    noProxy: 'No proxy detected',
    abuseScore: 'Abuse Confidence Score',
    abuseConfidence: 'Abuse Confidence',
    totalReports: 'Total Reports',
    totalReportsAlt: 'Total Reports',
    reportsWord: 'reports',
    lastReport: 'Last Report',
    lastReportLower: 'Last report',
    usageCategory: 'Usage Category',
    noReports: 'No reports (0%)',
    registrationCountry: 'Registration Country',
    domainWord: 'Domain',
    registrar: 'Registrar',
    creation: 'Created',
    expiration: 'Expires',
    updated: 'Updated',
    dnsServers: 'DNS Servers',
    dnsServersNs: 'DNS Servers (NS)',
    domainAge: 'Domain Age',
    age: 'Age',
    notRegistered: 'Not Registered',
    notRegisteredStatus: 'Not Registered / No active data',
    newlyCreatedDomain: 'Newly Created Domain',
    oldDomain: 'Established domain',
    pageTitle: 'Page Title',
    noTitle: 'Untitled',
    serverIp: 'Server IP',
    webServer: 'Web Server',
    requests: 'Requests',
    totalRequests: 'Total Requests',
    reportLink: 'Report Link',
    viewReport: 'View Report ↗',
    scanFound: 'Scan found',
    noHistory: 'No History',
    scanDate: 'Scan Date',
    originCountry: 'Country of Origin',
    origin: 'Origin',
    providerAsn: 'Provider (ASN)',
    clickToCheckIp: 'Click to check this IP in SiemTool',
    fileWord: 'File',
    size: 'Size',
    typeWord: 'Type',
    firstSeen: 'First seen',
    lastSeen: 'Last seen',
    firstSeenCap: 'First Seen',
    lastSeenCap: 'Last Seen',
    firstSeenShort: 'First Seen',
    signature: 'Signature',
    unknownSignature: 'Unknown signature',
    sampleFound: 'Sample Found',
    knownSample: 'Known Sample',
    trustLevel: 'Trust Level',
    knownMalicious: 'Known Malicious',
    threatSource: 'Threat Source',
    baseTrust: 'Database Trust',
    foundInBase: 'Found in Database',
    sourceWord: 'Source',
    lastDetection: 'Last Detection',
    lastUpdate: 'Last updated',
    reputationWord: 'Reputation',
    reputationVotes: 'Reputation (Votes)',
    votesWord: 'Votes',
    positiveVotes: 'Positive Votes',
    negativeVotes: 'Negative Votes',
    selectedEngines: 'Selected Engines',
    maliciousPl: 'Malicious',
    suspiciousPl: 'Suspicious',
    harmlessPl: 'Harmless',
    checkHash: 'Check Hash Reputation',
    checkIp: 'Check IP Reputation',
    checkDomain: 'Check Domain Reputation',
    repIp: 'IP Reputation',
    repDomain: 'Domain Reputation',
    repHash: 'Hash Reputation',
    clearHistoryConfirm: 'Clear the entire search history?',
    clearKeysConfirm: 'Delete all API keys saved in this browser?',
    queryErrorCode: 'Check failed (code {n}).',
    apiErrorCode: 'API error (code {n}).',
    unknownError: 'Unknown error during check.',
    unknownErrorShort: 'Unknown error',
    rateLimit: 'Rate limit exceeded on all keys (429).',
    invalidCreds: 'Invalid API credentials on all keys (401/403).',
    netFail: 'Network connection to {name} failed.',
    netFailVt: 'Network connection to VirusTotal failed.',
    netFailWhoDat: 'Network connection to the Who-Dat API failed.',
    fallbackSource: 'Source: {name} (fallback)',
    allSourcesFailed: 'Check failed: {primary} and the fallback ({fallback}) did not respond.',
    proxyUnknown: 'Proxy: unknown',
    extractIocs: 'Extract IOCs from page', defang: 'Defang', refang: 'Refang',
    copyDefangedList: 'Copy defanged list', closeIocPanel: 'Close IOC list',
    iocPanelTitle: 'Page IOCs ({n})', iocExtracting: 'Extracting...',
    iocNone: 'No IOCs found on this page.',
    iocTruncated: 'List truncated: {n} IOCs found in total.',
    iocExtractError: 'Could not read this tab (internal page, store, PDF or permission). Click the extension icon on this tab and try again.',
    iocIpv4: 'IPv4', iocIpv6: 'IPv6', iocDomain: 'Domains', iocUrl: 'URLs',
    iocHash: 'Hashes', iocEmail: 'Emails',
    defangedCopied: 'Copied defanged: {value}',
    defangNotApplicable: 'Defang does not apply to this value (URL, IP, domain or email only).',
    refanged: 'Value normalized (refang).',
    refangNothing: 'Nothing to normalize in this value.',
    defangedListCopied: 'Defanged list copied.',
    copyFailed: 'Could not copy.',
    batchCheckAll: 'Check all', batchCancel: 'Cancel',
    batchBusy: 'A check is already running; wait for it to finish.',
    batchCopySummary: 'Copy summary', batchSummaryCopied: 'Summary copied.',
    batchProgress: 'Checking {done}/{total}…',
    batchDone: 'Batch complete: {done}/{total} checked.',
    batchLimitNotice: '{skipped} indicator(s) were left out of the {limit}-per-run limit.',
    batchRateLimitNotice: 'A source hit its rate limit (429); the batch was stopped so the API is not hammered and the rest were not checked.',
    batchCancelledNotice: 'Batch cancelled; results already obtained were kept and the rest were not checked.',
    batchNoSource: 'No source', batchError: 'Error', batchNotChecked: 'Not checked',
    batchCacheWord: 'cache', batchPartialWord: 'partial',
    batchSummaryTitle: 'IOC reputation summary',
    batchDetailVt: '{malicious} malicious, {suspicious} suspicious of {total} engines',
    batchDetailAbuse: 'abuse score {score}%',
    batchDetailMb: 'known sample ({signature})',
    batchDetailCymru: '{pct}% detection',
    batchDetailCircl: 'hash known as malicious',
    batchDetailThreatMiner: 'known sample in the database',
    batchDetailProxy: 'proxy/VPN/Tor detected',
    batchDetailNewDomain: 'domain created less than 30 days ago',
    batchDetailClean: 'no detection in {sources}',
    batchDetailError: 'sources with errors: {sources}',
    batchDetailNoSource: 'no reputation source for email',
    batchDetailNoVerdict: 'no verdict-bearing source answered',
    batchReasonLimit: 'outside the {limit}-per-run limit',
    batchReasonCancelled: 'batch cancelled before this indicator',
    batchReasonRateLimit: 'batch stopped by a source rate limit (429)',
    checking: 'Checking {name}...',
    geolocation: 'Geolocation',
    disabledVt: 'VirusTotal is disabled or has no API keys configured.',
    disabledMb: 'MalwareBazaar is disabled or has no API keys configured.',
    disabledAbuse: 'AbuseIPDB is disabled or has no API key configured.',
    clickGear: 'Click the gear ⚙️ at the top to configure.',
    hashNotInVt: 'This hash was not found in the VirusTotal database.',
    ipNotInVt: 'This IP was not found in the VirusTotal database.',
    domainNotInVt: 'This domain was not found in the VirusTotal database.',
    absenceNote: 'Absence from the database does not prove it is clean: it may be rare or never submitted for analysis.',
    hashNotInThreatMiner: 'This hash was not found in the ThreatMiner database.',
    hashNotInCircl: 'This hash was not found in the CIRCL Hashlookup database.',
    hashNotInMb: 'This hash is not in the MalwareBazaar (Abuse.ch) database.',
    hashNotInCymru1: 'This hash is not in the Cymru MHR reputation database (NXDOMAIN status).',
    hashNotInCymru2: 'This means the file is not classified as malicious by this database.',
    cymruNote: 'Note: Team Cymru MHR works primarily with MD5 and SHA-1 hashes.',
    cymruAbout: 'Team Cymru’s Malware Hash Registry (MHR) is a public service with reputation data compiled from multiple antivirus engines.',
    serviceUnavailable: 'Service Unavailable (error {n})',
    threatMinerDown: 'The ThreatMiner API is unstable or offline right now.',
    circlUnsupported: 'Hash format not supported by CIRCL.',
    theDomain: 'The domain',
    domainAvailable: 'is available for registration or has no active WHOIS data.',
    noScan: 'No recent scan found for this domain on urlscan.io.',
    popupBlocked: 'Pop-up blocked by the browser. Please allow pop-ups to export the PDF report.',
    invalidIpTitle: 'Invalid IP Address',
    invalidIpDetail: 'The value is not a valid IPv4 address (e.g. 8.8.8.8). Check for wildcards or invalid characters.',
    invalidDomainTitle: 'Invalid Domain',
    invalidDomainDetail: 'The domain format is invalid (e.g. google.com). Check the value and make sure it is not an IP.',
    invalidHashTitle: 'Invalid Hash ({n} characters)',
    invalidHashDetail: 'A valid hash is hexadecimal with 32 characters (MD5), 40 (SHA-1) or 64 (SHA-256).',
    txtIpTitle: 'UNIFIED IP REPORT',
    txtDomainTitle: 'UNIFIED DOMAIN REPORT',
    txtHashTitle: 'UNIFIED THREAT REPORT',
    generatedAt: 'Generated at',
    analyzedIp: 'Analyzed IP',
    analyzedDomain: 'Analyzed Domain',
    analyzedHash: 'Analyzed Hash',
    geoSectionTxt: '1. GEOLOCATION & CONNECTION (FreeIPAPI):',
    vtIpSectionTxt: '3. VIRUSTOTAL (IP REPUTATION):',
    vtDomainSectionTxt: '3. VIRUSTOTAL (DOMAIN):',
    ipReportTitle: 'IP Reputation Report',
    domainReportTitle: 'Domain Reputation Report',
    hashReportTitle: 'Unified Hash Reputation Report',
    queryDate: 'Check Date',
    geoSection: '1. Geolocation & Provider Information',
    abuseSection: '2. Abuse Reports (AbuseIPDB)',
    vtVerdictsSection: '3. Verdicts (VirusTotal)',
    whoisSection: '1. Registration & WHOIS (RDAP)',
    urlscanSection: '2. Behavior & Activity (urlscan.io)',
    daysWord: 'days',
    yearsWord: 'year(s)',
    andWord: 'and',
    createdRecently: 'Created recently!',
    historyEmpty: 'No recent searches.',
    removeHistory: 'Remove from history',
    exportTxtTitle: 'Export TXT',
    exportPdfTitle: 'Export PDF',
    collapseExpand: 'Collapse/Expand',
    closeWord: 'Close',
    waitingCheck: 'Waiting for check...',
    searchHistory: 'Search History',
    clearField: 'Clear field',
    reportFile: 'Report',
    domainFile: 'Domain',
    reputationFile: 'Reputation',
    cachedAt: 'Cached {time}',
    refresh: 'Refresh',
    cacheSource: 'Source: local cache from {time}',
    clearRepCache: 'Clear reputation cache',
    clearRepCacheConfirm: 'Clear the local reputation cache (results kept for up to 6 hours)?',
    repCacheCleared: 'Reputation cache cleared.',
    exportSettings: 'Export settings',
    exportSettingsWithKeys: 'Export with API keys',
    importSettings: 'Import settings',
    configBackupHelp: 'The settings file never includes history or cache. Exporting with keys writes secrets to the file: keep it somewhere safe.',
    exportKeysConfirm: 'WARNING: the file will contain your API keys in plain text (secrets). Anyone with the file can use them. Export anyway?',
    settingsExported: 'Settings exported.',
    settingsExportedWithKeys: 'Settings exported WITH API keys. Keep the file somewhere safe.',
    importConfirm: 'Import these settings and overwrite the current ones?',
    importConfirmWithKeys: 'Import these settings and overwrite the current ones, including saved API keys?',
    settingsImported: 'Settings imported.',
    importInvalid: 'Invalid settings file: nothing was changed.',
    importFailed: 'Could not import: nothing was changed.',
    introStep1Title: 'Translate between SIEMs',
    introStep1Body: 'Paste an indicator — IP, domain, hash, user, process — and copy the ready-made query for Wazuh, Splunk, Sentinel, QRadar, Elastic, Chronicle and LogScale.',
    introStep2Title: 'Extract IOCs from the page',
    introStep2Body: 'On an alert or report page, click Extract IOCs from page to list IPs, domains, URLs and hashes. Then Check all brings back a verdict for each one.',
    introStep3Title: 'Reputation and keys',
    introStep3Body: 'Several sources work without a key. VirusTotal, AbuseIPDB and MalwareBazaar ask for your own free key in settings; without one, the badge says No source instead of inventing a verdict.',
    introSkip: 'Skip', introNext: 'Next', introFinish: 'Done',
    introClose: 'Close intro',
    showIntroAgain: 'Show intro again',
    fields: { source_ip: 'Source IP', destination_ip: 'Destination IP', user_name: 'User Name', process_name: 'Process Name', file_hash: 'File Hash', domain_name: 'Domain / URL', event_id: 'Event ID', command_line: 'Command Line' }
  }
};
let currentLang = 'pt';
function t(key) { return (I18N[currentLang] && I18N[currentLang][key]) || I18N.pt[key] || key; }
function fieldLabel(key) {
  return (I18N[currentLang].fields && I18N[currentLang].fields[key]) ||
    (dictionary.fields[key] && dictionary.fields[key].label) || key;
}
function resolveLang(pref) {
  if (pref === 'pt' || pref === 'en') return pref;
  const nav = (typeof chrome !== 'undefined' && chrome.i18n && chrome.i18n.getUILanguage)
    ? chrome.i18n.getUILanguage() : (navigator.language || 'pt');
  return String(nav).toLowerCase().startsWith('pt') ? 'pt' : 'en';
}
function applyI18n() {
  document.querySelectorAll('[data-i18n]').forEach((el) => { el.textContent = t(el.dataset.i18n); });
  document.querySelectorAll('[data-i18n-placeholder]').forEach((el) => { el.placeholder = t(el.dataset.i18nPlaceholder); });
  document.querySelectorAll('[data-i18n-title]').forEach((el) => { el.title = t(el.dataset.i18nTitle); el.setAttribute('aria-label', t(el.dataset.i18nTitle)); });
  const timeSel = document.getElementById('select_time');
  if (timeSel) {
    const labels = { none: 'noLimit', '24h': 'last24h', '7d': 'last7d', '30d': 'last30d' };
    [...timeSel.options].forEach((o) => { if (labels[o.value]) o.textContent = t(labels[o.value]); });
  }
  document.documentElement.lang = currentLang === 'pt' ? 'pt-BR' : 'en';
}
function updateDetectedHint(detected) {
  const hint = document.getElementById('detected-hint');
  if (!hint) return;
  if (detected) {
    hint.textContent = t('detected') + ': ' + fieldLabel(detected);
    hint.classList.remove('hidden');
  } else {
    hint.classList.add('hidden');
  }
}

// Static Schema Dictionary matching Specification
const dictionary = {
  "fields": {
    "source_ip": {
      "label": "IP de Origem",
      "mappings": {
        "wazuh_dashboard_dql": "data.srcip: \"{value}\"",
        "wazuh_dashboard_lucene": "data.srcip:\"{value}\"",
        "wazuh_api_wql": "ip={value}",
        "splunk_splunk": "src_ip=\"{value}\"",
        "sentinel_kql": "DeviceNetworkEvents | where LocalIP == \"{value}\"",
        "qradar_aql": "SELECT * FROM events WHERE sourceip = '{value}'",
        "elastic_kql": "source.ip: \"{value}\"",
        "chronicle_yaral": "$e.principal.ip = \"{value}\"",
        "logscale": "source.ip=\"{value}\""
      }
    },
    "destination_ip": {
      "label": "IP de Destino",
      "mappings": {
        "wazuh_dashboard_dql": "data.dstip: \"{value}\"",
        "wazuh_dashboard_lucene": "data.dstip:\"{value}\"",
        "wazuh_api_wql": "ip={value}",
        "splunk_splunk": "dest_ip=\"{value}\"",
        "sentinel_kql": "DeviceNetworkEvents | where RemoteIP == \"{value}\"",
        "qradar_aql": "SELECT * FROM events WHERE destinationip = '{value}'",
        "elastic_kql": "destination.ip: \"{value}\"",
        "chronicle_yaral": "$e.target.ip = \"{value}\"",
        "logscale": "destination.ip=\"{value}\""
      }
    },
    "user_name": {
      "label": "Nome de Usuário",
      "mappings": {
        "wazuh_dashboard_dql": "data.win.eventdata.targetUserName: \"{value}\"",
        "wazuh_dashboard_lucene": "data.win.eventdata.targetUserName:\"{value}\"",
        "wazuh_api_wql": "WQL filtra a API do manager (agentes/inventário/regras), não alertas. Para este campo use DQL/Lucene no dashboard.",
        "splunk_splunk": "user=\"{value}\"",
        "sentinel_kql": "DeviceLogonEvents | where AccountName == \"{value}\"",
        "qradar_aql": "SELECT * FROM events WHERE username = '{value}'",
        "elastic_kql": "user.name: \"{value}\"",
        "chronicle_yaral": "$e.principal.user.userid = \"{value}\"",
        "logscale": "user.name=\"{value}\""
      }
    },
    "process_name": {
      "label": "Nome do Processo",
      "mappings": {
        "wazuh_dashboard_dql": "data.win.eventdata.image: \"{value}\"",
        "wazuh_dashboard_lucene": "data.win.eventdata.image:\"{value}\"",
        "wazuh_api_wql": "WQL filtra a API do manager (agentes/inventário/regras), não alertas. Para este campo use DQL/Lucene no dashboard.",
        "splunk_splunk": "process_name=\"{value}\"",
        "sentinel_kql": "DeviceProcessEvents | where FileName == \"{value}\"",
        "qradar_aql": "SELECT * FROM events WHERE UTF8(payload) ILIKE '%{value}%'",
        "elastic_kql": "process.name: \"{value}\"",
        "chronicle_yaral": "$e.principal.process.file.names = \"{value}\"",
        "logscale": "process.name=\"{value}\""
      }
    },
    "event_id": {
      "label": "ID do Evento",
      "mappings": {
        "wazuh_dashboard_dql": "data.win.system.eventID: \"{value}\"",
        "wazuh_dashboard_lucene": "data.win.system.eventID:{value}",
        "wazuh_api_wql": "id={value}",
        "splunk_splunk": "EventCode=\"{value}\"",
        "sentinel_kql": "SecurityEvent | where tostring(EventID) == \"{value}\"",
        "qradar_aql": "SELECT * FROM events WHERE UTF8(payload) ILIKE '%{value}%'",
        "elastic_kql": "event.code: \"{value}\"",
        "chronicle_yaral": "$e.metadata.product_event_type = \"{value}\"",
        "logscale": "event.code=\"{value}\""
      }
    },
    "file_hash": {
      "label": "Hash de Arquivo",
      "mappings": {
        "wazuh_dashboard_dql": "data.win.eventdata.hashes: \"{value}\"",
        "wazuh_dashboard_lucene": "data.win.eventdata.hashes:\"{value}\"",
        "wazuh_api_wql": "WQL filtra a API do manager (agentes/inventário/regras), não alertas. Para este campo use DQL/Lucene no dashboard.",
        "splunk_splunk": "file_hash=\"{value}\"",
        "sentinel_kql": "DeviceFileEvents | where SHA256 == \"{value}\" or SHA1 == \"{value}\" or MD5 == \"{value}\"",
        "qradar_aql": "SELECT * FROM events WHERE UTF8(payload) ILIKE '%{value}%'",
        "elastic_kql": "file.hash.*: \"{value}\"",
        "chronicle_yaral": "($e.principal.process.file.sha256 = \"{value}\" or $e.principal.process.file.sha1 = \"{value}\" or $e.principal.process.file.md5 = \"{value}\")",
        "logscale": "file.hash.sha256=\"{value}\""
      }
    },
    "domain_name": {
      "label": "Domínio / URL",
      "mappings": {
        "wazuh_dashboard_dql": "data.win.eventdata.queryName: \"{value}\"",
        "wazuh_dashboard_lucene": "data.win.eventdata.queryName:\"{value}\"",
        "wazuh_api_wql": "WQL filtra a API do manager (agentes/inventário/regras), não alertas. Para este campo use DQL/Lucene no dashboard.",
        "splunk_splunk": "query=\"{value}\"",
        "sentinel_kql": "DeviceNetworkEvents | where RemoteUrl has \"{value}\"",
        "qradar_aql": "SELECT * FROM events WHERE UTF8(payload) ILIKE '%{value}%'",
        "elastic_kql": "(dns.question.name: \"{value}\" or url.domain: \"{value}\")",
        "chronicle_yaral": "$e.network.dns.questions.name = \"{value}\"",
        "logscale": "dns.question.name=\"{value}\""
      }
    },
    "command_line": {
      "label": "Linha de Comando",
      "mappings": {
        "wazuh_dashboard_dql": "data.win.eventdata.commandLine: \"{value}\"",
        "wazuh_dashboard_lucene": "data.win.eventdata.commandLine:\"{value}\"",
        "wazuh_api_wql": "WQL filtra a API do manager (agentes/inventário/regras), não alertas. Para este campo use DQL/Lucene no dashboard.",
        "splunk_splunk": "CommandLine=\"{value}\"",
        "sentinel_kql": "DeviceProcessEvents | where ProcessCommandLine has \"{value}\"",
        "qradar_aql": "SELECT * FROM events WHERE UTF8(payload) ILIKE '%{value}%'",
        "elastic_kql": "process.command_line: \"{value}\"",
        "chronicle_yaral": "$e.principal.process.command_line = \"{value}\"",
        "logscale": "process.command_line=\"{value}\""
      }
    }
  }
};

// Wildcard translation logic
function applyWildcardConversion(siem, template, cleanValue) {
  const hasWildcard = cleanValue.includes('*') || cleanValue.includes('?');
  let result = template;
  let finalValue = cleanValue;

  if (hasWildcard) {
    if (siem === 'sentinel_kql') {
      result = result.replace(/==/g, 'like').replace(/\bhas\b/g, 'like');
      // Wrap in quotes if not already quoted in template
      if (!result.includes('"{value}"') && !result.includes('\'{value}\'')) {
        result = result.replace(/{value}/g, '"{value}"');
      }
    } else if (siem === 'qradar_aql') {
      result = result.replace(/=/g, 'LIKE');
      finalValue = finalValue.replace(/\*/g, '%').replace(/\?/g, '_');
      // Wrap in single quotes if not already quoted in template
      if (!result.includes('\'{value}\'') && !result.includes('"{value}"')) {
        result = result.replace(/{value}/g, "'{value}'");
      }
    } else if (siem === 'wazuh_api_wql') {
      // WQL: use contains/like operator ~ instead of =
      result = result.replace(/=/g, '~');
      // WQL does not support wildcard asterisk * - strip it so pattern matches with ~
      finalValue = finalValue.replace(/\*/g, '').replace(/\?/g, '').replace(/\.+$/, '');
    } else if (siem === 'wazuh_dashboard_dql' || siem === 'wazuh_dashboard_lucene') {
      // For single term wildcards (no spaces), strip the quotes to allow Lucene/DQL wildcards to function
      if (!cleanValue.includes(' ')) {
        result = result.replace(/"{value}"/g, '{value}');
      }
    }
  }
  return result.replace(/{value}/g, finalValue);
}

// Dynamic chronological mapping
function applyTimeRange(siem, query, timeValue) {
  if (timeValue === 'none') return query;
  
  if (siem.startsWith('wazuh_')) {
    const period = timeValue === '24h' ? '24h' : (timeValue === '7d' ? '7d' : '30d');
    if (siem === 'wazuh_api_wql') {
      return query; // WQL (API do manager) nao filtra alertas por tempo
    } else if (siem === 'wazuh_dashboard_lucene') {
      return `${query} AND @timestamp:[now-${period} TO now]`;
    } else {
      return `${query} AND @timestamp >= "now-${period}"`;
    }
  } else if (siem === 'splunk_splunk') {
    const period = timeValue === '24h' ? '24h' : (timeValue === '7d' ? '7d' : '30d');
    return `${query} earliest=-${period}`;
  } else if (siem === 'sentinel_kql') {
    const period = timeValue === '24h' ? '24h' : (timeValue === '7d' ? '7d' : '30d');
    return `${query} | where TimeGenerated > ago(${period})`;
  } else if (siem === 'qradar_aql') {
    const label = timeValue === '24h' ? '24 HOURS' : (timeValue === '7d' ? '7 DAYS' : '30 DAYS');
    return `${query} LAST ${label}`;
  } else if (siem === 'elastic_kql') {
    const period = timeValue === '24h' ? '24h' : (timeValue === '7d' ? '7d' : '30d');
    return `${query} and @timestamp >= now-${period}`;
  }
  // chronicle_yaral e logscale: o periodo e o range da propria interface de busca
  return query;
}

// Apply query negation mapping
function applyNegation(siem, query) {
  if (siem === 'wazuh_api_wql') {
    // WQL negation: replace '=' with '!=' and '~' with '!~'
    // If it has multiple conditions joined by ',' (OR), we need to change WQL joining to ';' (AND) for negation
    let negated = query.replace(/=/g, '!=').replace(/~/g, '!=');
    if (negated.includes(',')) {
      negated = negated.replace(/,/g, ';');
    }
    return negated;
  } else if (siem === 'sentinel_kql') {
    if (query.includes(' | where ')) {
      return query.replace(' | where ', ' | where not(') + ')';
    }
    return `not(${query})`;
  } else if (siem === 'qradar_aql') {
    if (query.includes(' WHERE ')) {
      return query.replace(' WHERE ', ' WHERE NOT (') + ')';
    }
    return `NOT (${query})`;
  } else {
    return `NOT (${query})`;
  }
}

// Generate all target queries
function generateQueries(fieldName, rawValue, timeRange, isNegation) {
  const fieldConfig = dictionary.fields[fieldName];
  if (!fieldConfig) return null;

  // Split by comma to support multiple values (command line keeps its commas)
  const values = fieldName === 'command_line'
    ? [rawValue.trim()].filter(v => v.length > 0)
    : rawValue.split(',').map(v => v.trim()).filter(v => v.length > 0);
  if (values.length === 0) return null;

  const outputs = {};
  for (const [siem, template] of Object.entries(fieldConfig.mappings)) {
    if (template.startsWith('WQL filtra')) { outputs[siem] = template; continue; }
    // Determine the logical OR operator
    let orOperator = ' OR ';
    if (siem === 'sentinel_kql') {
      orOperator = ' or ';
    } else if (siem === 'wazuh_api_wql') {
      orOperator = ',';
    }

    // Split template into prefix (e.g. table name or SELECT statement) and the actual condition
    let prefix = '';
    let conditionTemplate = template;
    
    if (template.includes(' | where ')) {
      const parts = template.split(' | where ');
      prefix = parts[0] + ' | where ';
      conditionTemplate = parts[1];
    } else if (template.includes(' WHERE ')) {
      const parts = template.split(' WHERE ');
      prefix = parts[0] + ' WHERE ';
      conditionTemplate = parts[1];
    }

    // Process each value with escape rules per language and wildcard logic
    const conditions = values.map(val => {
      let cleanVal = val.trim();
      if (siem === 'qradar_aql') {
        cleanVal = cleanVal.replace(/'/g, "''"); // AQL: aspas simples dobradas
      } else if (siem === 'wazuh_api_wql') {
        cleanVal = cleanVal.replace(/;/g, '%3B').replace(/,/g, '%2C'); // separadores do WQL
      } else {
        cleanVal = cleanVal.replace(/\\/g, '\\\\').replace(/"/g, '\\"');
      }
      return applyWildcardConversion(siem, conditionTemplate, cleanVal);
    });

    let baseQuery = '';
    if (conditions.length === 1) {
      baseQuery = prefix + conditions[0];
    } else {
      if (siem === 'wazuh_api_wql') {
        baseQuery = prefix + conditions.join(orOperator);
      } else {
        baseQuery = prefix + '(' + conditions.join(orOperator) + ')';
      }
    }

    // Apply negation if enabled
    if (isNegation) {
      baseQuery = applyNegation(siem, baseQuery);
    }

    // Apply chronological mapping
    let finalQuery = applyTimeRange(siem, baseQuery, timeRange);
    outputs[siem] = finalQuery;
  }
  return outputs;
}

// Extract domain from a URL or raw string
function extractDomain(input) {
  let str = input.trim();
  if (!str) return '';
  // Remove protocol and www if present
  str = str.replace(/^(https?:\/\/)?(www\.)?/i, '');
  // Split by path or port
  str = str.split('/')[0];
  str = str.split(':')[0];
  return str.toLowerCase();
}

// Auto detect field based on input format
// Normaliza indicador "defanged" colado de relatorio: 8.8.8[.]8, hxxp://, dominio(.)com
function normalizeIndicator(value) {
  return String(value ?? '')
    .replace(/hxxps?:\/\//gi, (m) => m.toLowerCase().startsWith('hxxps') ? 'https://' : 'http://')
    .replace(/\[\.\]|\(\.\)|\{\.\}/g, '.')
    .replace(/\[at\]|\(at\)|\[@\]/gi, '@')
    .replace(/\[:\]/g, ':')
    .trim();
}

function autoDetectField(value) {
  const val = normalizeIndicator(value);
  if (!val) return null;

  // 1. IP (IPv4 or IPv4 pattern with wildcard)
  const ipPattern = /^(\d{1,3}|\*)\.(\d{1,3}|\*)\.(\d{1,3}|\*)\.(\d{1,3}|\*)$/;
  const ipSinglePattern = /^\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}$/;
  if (ipSinglePattern.test(val) || ipPattern.test(val) || val.split(',').every(v => ipSinglePattern.test(v.trim()) || ipPattern.test(v.trim()))) {
    return 'source_ip'; // Default to IP de Origem
  }

  // 1b. IPv6 (com ou sem compressao ::)
  if (/^([0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}$/.test(val) && val.includes(':')) {
    return 'source_ip';
  }

  // 1c. E-mail -> usuario
  if (/^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/.test(val)) {
    return 'user_name';
  }

  // 2. Hash: MD5 (32 hex), SHA-1 (40 hex), SHA-256 (64 hex)
  const sha256Pattern = /^[a-fA-F0-9]{64}$/;
  const md5Pattern = /^[a-fA-F0-9]{32}$/;
  const sha1Pattern = /^[a-fA-F0-9]{40}$/;
  if (sha256Pattern.test(val) || md5Pattern.test(val) || sha1Pattern.test(val) || val.split(',').every(v => sha256Pattern.test(v.trim()) || md5Pattern.test(v.trim()) || sha1Pattern.test(v.trim()))) {
    return 'file_hash';
  }

  // 3. Event ID: numbers, e.g. 4624, 4625, 46*, or lists of numbers
  const eventIdPattern = /^\d+\*?$/;
  if (eventIdPattern.test(val) || val.split(',').every(v => eventIdPattern.test(v.trim()))) {
    return 'event_id';
  }

  // 4. Command Line (contains arguments like ' /' or ' -', or path separators and spaces)
  if (val.includes(' ') && (val.includes('/') || val.includes('\\') || val.includes('-') || val.includes('/'))) {
    return 'command_line';
  }

  // 5. Process name (ends in .exe, .sh, .bin or matches process formats)
  if (val.toLowerCase().endsWith('.exe') || val.toLowerCase().endsWith('.sh') || val.toLowerCase().endsWith('.bin')) {
    return 'process_name';
  }

  // 6. Domain Name / URL (supports subdomains, protocols, and paths)
  const domainUrlPattern = /^(https?:\/\/)?([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}(:[0-9]+)?(\/.*)?$/;
  if (domainUrlPattern.test(val) || val.split(',').every(v => domainUrlPattern.test(v.trim()))) {
    return 'domain_name';
  }

  return null;
}


// ---- Lote 4: extracao de IOCs e defang/refang (nucleo puro, testavel) ----
// Extensoes de arquivo que nao sao TLD: "popup.js"/"setup.exe" em texto de
// pagina e nome de arquivo, nao dominio. Tradeoff assumido: um dominio real
// terminado nelas (ex.: evil.zip) nao e extraido como dominio.
const IOC_FILE_EXTENSIONS = new Set(('exe dll sys msi bat cmd js ts jsx tsx sh py rb pl php aspx jsp jar class ' +
  'json html htm css scss map png jpg jpeg gif svg ico pdf zip rar 7z tar gz doc docx xls xlsx ppt pptx ' +
  'txt log csv xml yml yaml ini cfg conf bin dat tmp bak old mp3 mp4 avi mov wav iso img dmg deb rpm apk ' +
  'scr vbs wsf hta lnk reg inf cer crt pem key sql db sqlite woff ttf eot md').split(' '));

function isValidIpv4(value) {
  const parts = String(value).split('.');
  return parts.length === 4 && parts.every((p) => /^\d{1,3}$/.test(p) && Number(p) <= 255 &&
    (p === '0' || !p.startsWith('0')));
}

function isValidIpv6(value) {
  const val = String(value).trim();
  if (!val.includes(':')) return false;
  // IPv4 mapeado no fim (::ffff:192.0.2.1)
  let rest = val;
  let v4Groups = 0;
  const lastColon = val.lastIndexOf(':');
  const tail = val.slice(lastColon + 1);
  if (tail.includes('.')) {
    if (!isValidIpv4(tail)) return false;
    rest = val.slice(0, lastColon + 1) + '0';
    v4Groups = 1; // o grupo placeholder + o IPv4 contam como 2 no total
  }
  const halves = rest.split('::');
  if (halves.length > 2) return false;
  const groupsOf = (s) => (s === '' ? [] : s.split(':'));
  const left = groupsOf(halves[0]);
  const right = halves.length === 2 ? groupsOf(halves[1]) : [];
  const all = left.concat(right);
  if (!all.every((g) => /^[0-9a-fA-F]{1,4}$/.test(g))) return false;
  const total = all.length + v4Groups;
  if (halves.length === 2) return total < 8;
  return total === 8;
}

// Extrai IOCs de um texto (visivel da pagina). Formas defanged sao
// normalizadas antes da varredura, entao 8.8.8[.]8 e hxxp://evil(.)com
// entram na lista ja na forma real. Retorna grupos por tipo, total sem
// truncar e se a lista foi truncada no limite.
function extractIocs(text, limit = 200) {
  const groups = { ipv4: [], ipv6: [], domain: [], url: [], hash: [], email: [] };
  if (typeof text !== 'string' || !text) return { groups, total: 0, truncated: false };
  let work = text
    .replace(/hxxps?:\/\//gi, (m) => (m.toLowerCase().startsWith('hxxps') ? 'https://' : 'http://'))
    .replace(/\[\:\]/g, ':')
    .replace(/\s*(?:\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\))\s*/gi, '.')
    .replace(/\s*(?:\[at\]|\(at\)|\[@\])\s*/gi, '@');
  const found = [];
  const seen = new Set();
  const add = (type, value, index) => {
    const key = type + ':' + value.toLowerCase();
    if (seen.has(key)) return;
    seen.add(key);
    found.push({ type, value, index });
  };
  const blank = (match, offset) => ' '.repeat(match.length);

  // URLs primeiro: o host dentro dela nao conta de novo como dominio/IP
  work = work.replace(/https?:\/\/[^\s<>"'`]+/gi, (match, offset) => {
    let url = match.replace(/[.,;:!?]+$/, '');
    while (/[)\]}]$/.test(url) && !url.includes(url.endsWith(')') ? '(' : url.endsWith(']') ? '[' : '{')) {
      url = url.slice(0, -1).replace(/[.,;:!?]+$/, '');
    }
    const host = url.replace(/^https?:\/\//i, '').split(/[/?#]/)[0].split('@').pop().replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
    if (isValidDomain(host) || isValidIpv4(host) || isValidIpv6(host)) add('url', url, offset);
    return blank(match);
  });
  // E-mails: o dominio dentro dele nao conta de novo
  work = work.replace(/[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}/g, (match, offset) => {
    const at = match.lastIndexOf('@');
    const domain = match.slice(at + 1).toLowerCase();
    if (isValidDomain(domain) && !IOC_FILE_EXTENSIONS.has(domain.split('.').pop())) {
      add('email', match.slice(0, at) + '@' + domain, offset);
    }
    return blank(match);
  });
  // Hashes MD5/SHA-1/SHA-256 com fronteira: hex maior nao casa parcial
  work = work.replace(/(?<![0-9a-fA-F])(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])/g, (match, offset) => {
    add('hash', match.toLowerCase(), offset);
    return blank(match);
  });
  // IPv6: exige "::" ou os 8 grupos, senao horario (12:30:45) e MAC viram lixo
  work = work.replace(/(?<![0-9a-fA-F:.])(?:[0-9a-fA-F]{0,4}:){2,7}(?:[0-9a-fA-F]{1,4}|\d{1,3}(?:\.\d{1,3}){3})(?![0-9a-fA-F:.])/g, (match, offset) => {
    if ((match.includes('::') || match.split(':').length === 8) && isValidIpv6(match)) {
      add('ipv6', match.toLowerCase(), offset);
      return blank(match);
    }
    return match;
  });
  // IPv6 terminado em "::" (2001:db8::), que a regex acima nao alcanca
  work = work.replace(/(?<![0-9a-fA-F:.])[0-9a-fA-F]{1,4}(?::[0-9a-fA-F]{1,4})*::(?![0-9a-fA-F:.])/g, (match, offset) => {
    if (isValidIpv6(match)) {
      add('ipv6', match.toLowerCase(), offset);
      return blank(match);
    }
    return match;
  });
  // IPv4: octeto > 255 fora; 1.2.3.4.5 nao casa os 4 primeiros
  work = work.replace(/(?<![\d.])\d{1,3}(?:\.\d{1,3}){3}(?![\d.])/g, (match, offset) => {
    if (isValidIpv4(match)) add('ipv4', match, offset);
    return blank(match);
  });
  // Dominios restantes
  work.replace(/(?<![\w.-])(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}(?![\w-])/g, (match, offset) => {
    const domain = match.toLowerCase();
    if (isValidDomain(domain) && !IOC_FILE_EXTENSIONS.has(domain.split('.').pop())) {
      add('domain', domain, offset);
    }
    return match;
  });

  found.sort((a, b) => a.index - b.index);
  const total = found.length;
  const kept = total > limit ? found.slice(0, limit) : found;
  for (const item of kept) groups[item.type].push(item.value);
  return { groups, total, truncated: total > limit };
}

// Defang: forma segura para compartilhar (hxxp, [.], [at], [:]).
// So URL/IP/dominio/e-mail reconhecivel; qualquer outra coisa retorna null
// para a UI avisar sem mutilar o valor (processo, linha de comando, hash).
function defangIndicator(value) {
  const val = normalizeIndicator(value);
  if (!val || /\s/.test(val)) return null;
  const urlMatch = val.match(/^(https?):\/\/([^/?#]+)(.*)$/i);
  if (urlMatch) {
    const authority = urlMatch[2];
    const host = authority.split('@').pop().replace(/:\d+$/, '').replace(/^\[|\]$/g, '');
    if (!isValidDomain(host) && !isValidIpv4(host) && !isValidIpv6(host)) return null;
    const safeAuthority = isValidIpv6(host)
      ? authority.replace(/@/g, '[at]')
      : authority.replace(/@/g, '[at]').replace(/\./g, '[.]').replace(/:/g, '[:]');
    return 'hxxp' + (urlMatch[1].toLowerCase() === 'https' ? 's' : '') + '://' + safeAuthority + urlMatch[3];
  }
  const at = val.lastIndexOf('@');
  if (at > 0) {
    const domain = val.slice(at + 1);
    if (!isValidDomain(domain)) return null;
    return val.slice(0, at) + '[at]' + domain.replace(/\./g, '[.]');
  }
  if (isValidIpv4(val)) return val.replace(/\./g, '[.]');
  if (isValidIpv6(val)) return val.replace(/:/g, '[:]');
  if (isValidDomain(val) && !IOC_FILE_EXTENSIONS.has(val.split('.').pop().toLowerCase())) {
    return val.replace(/\./g, '[.]');
  }
  return null;
}

// Refang: desfaz o defang (reusa a normalizacao existente)
function refangIndicator(value) {
  return normalizeIndicator(value);
}


// IP publico: so e consultado quando o usuario clica (opt-in), com cache de 1h.
async function getOrFetchPublicIp() {
  const ONE_HOUR = 60 * 60 * 1000;
  let cachedIp = '';
  let lastFetch = 0;
  try {
    const data = await chrome.storage.local.get(['cachedPublicIp', 'lastIpFetchTime']);
    cachedIp = data.cachedPublicIp || '';
    lastFetch = data.lastIpFetchTime || 0;
  } catch (err) {
    console.warn('Failed to read cached IP from storage:', err);
  }
  if (cachedIp && (Date.now() - lastFetch) <= ONE_HOUR) {
    return cachedIp;
  }
  try {
    const result = await fetchJsonWithFallback([
      { name: 'api.ipify.org', url: 'https://api.ipify.org?format=json' },
      { name: 'api64.ipify.org', url: 'https://api64.ipify.org?format=json' }
    ], { retry429: true });
    const json = result.value;
    if (!json || !json.ip) throw new Error('Resposta sem IP');
    await chrome.storage.local.set({ cachedPublicIp: json.ip, lastIpFetchTime: Date.now() });
    return json.ip;
  } catch (err) {
    console.warn('Failed to fetch public IP via ipify (primary and fallback):', err);
    return cachedIp || 'Desconhecido';
  }
}


// ---- Lote 5: cache de reputacao + exportar/importar configuracoes (nucleo puro) ----
const REP_CACHE_TTL_MS = 6 * 60 * 60 * 1000;
const REP_CACHE_MAX_ENTRIES = 50;
const CONFIG_SIEMS = ['wazuh', 'splunk', 'sentinel', 'qradar', 'elastic', 'chronicle', 'logscale'];

function repCacheKey(type, indicator) {
  return type + ':' + String(indicator || '').trim().toLowerCase();
}

// Remove expiradas/invalidas e poda as mais antigas alem do teto.
function pruneRepCache(cache, now = Date.now(), ttlMs = REP_CACHE_TTL_MS, maxEntries = REP_CACHE_MAX_ENTRIES) {
  const entries = Object.entries(cache && typeof cache === 'object' ? cache : {})
    .filter(([, e]) => e && typeof e === 'object' && Number.isFinite(e.cachedAt) && (now - e.cachedAt) < ttlMs && (now - e.cachedAt) >= 0)
    .sort((a, b) => b[1].cachedAt - a[1].cachedAt)
    .slice(0, maxEntries);
  return Object.fromEntries(entries);
}

function getValidRepCacheEntry(cache, type, indicator, now = Date.now(), signature = null) {
  const entry = (cache && typeof cache === 'object') ? cache[repCacheKey(type, indicator)] : null;
  if (!entry || !Number.isFinite(entry.cachedAt)) return null;
  if ((now - entry.cachedAt) >= REP_CACHE_TTL_MS || (now - entry.cachedAt) < 0) return null;
  if (signature !== null && entry.signature !== signature) return null;
  if (!entry.reports || typeof entry.reports !== 'object' || !entry.tabsHtml || typeof entry.tabsHtml !== 'object') return null;
  return entry;
}

// Decisao: resultado com qualquer fonte em erro NAO entra no cache. Congelar
// uma falha parcial por 6h esconderia a recuperacao da fonte e gastaria o
// selo de cache num veredito incompleto; nova tentativa sempre e possivel.
// Fonte desativada/sem chave ou "nao encontrado" nao e erro e pode cachear
// (a assinatura de configuracao invalida o cache se chaves/idioma mudarem).
function shouldCacheRepResult(tabHtmlList) {
  if (!Array.isArray(tabHtmlList) || tabHtmlList.length === 0) return false;
  return tabHtmlList.every(html => typeof html === 'string' && html.length > 0 &&
    !html.includes('vt-error') && !html.includes('vt-loading'));
}

function buildConfigExport(settings, apiKeys, includeKeys, exportedAt) {
  const out = { app: 'siemtool', version: 1, exportedAt: exportedAt || new Date().toISOString(), settings: settings || {} };
  if (includeKeys) out.apiKeys = apiKeys || {};
  return out;
}

// Validacao estrita do arquivo importado (dado externo). Chaves desconhecidas
// sao ignoradas; tipo/valor fora do esperado em chave conhecida recusa tudo.
function validateConfigImport(obj) {
  const invalid = { ok: false, settings: null, apiKeys: null };
  if (!obj || typeof obj !== 'object' || Array.isArray(obj)) return invalid;
  if (obj.app !== 'siemtool' || obj.version !== 1) return invalid;
  if (obj.exportedAt !== undefined && typeof obj.exportedAt !== 'string') return invalid;
  if (!obj.settings || typeof obj.settings !== 'object' || Array.isArray(obj.settings)) return invalid;
  const s = obj.settings;
  const settings = {};
  const boolMap = (value) => {
    if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
    const out = {};
    for (const [k, v] of Object.entries(value)) {
      if (!CONFIG_SIEMS.includes(k)) continue;
      if (typeof v !== 'boolean') return null;
      out[k] = v;
    }
    return out;
  };
  if (s.uiLanguage !== undefined) {
    if (!['auto', 'pt', 'en'].includes(s.uiLanguage)) return invalid;
    settings.uiLanguage = s.uiLanguage;
  }
  if (s.defaultTab !== undefined) {
    if (!['blue', 'red'].includes(s.defaultTab)) return invalid;
    settings.defaultTab = s.defaultTab;
  }
  if (s.timeRange !== undefined) {
    if (!['none', '24h', '7d', '30d'].includes(s.timeRange)) return invalid;
    settings.timeRange = s.timeRange;
  }
  for (const key of ['excludeMode', 'vtEnabled', 'mbEnabled', 'abuseipdbEnabled']) {
    if (s[key] !== undefined) {
      if (typeof s[key] !== 'boolean') return invalid;
      settings[key] = s[key];
    }
  }
  for (const key of ['siemVisibility', 'cardCollapseStates']) {
    if (s[key] !== undefined) {
      const parsed = boolMap(s[key]);
      if (parsed === null) return invalid;
      settings[key] = parsed;
    }
  }
  let apiKeys = null;
  if (obj.apiKeys !== undefined) {
    if (!obj.apiKeys || typeof obj.apiKeys !== 'object' || Array.isArray(obj.apiKeys)) return invalid;
    apiKeys = {};
    for (const key of ['vt', 'mb', 'abuseipdb']) {
      const value = obj.apiKeys[key];
      if (value === undefined) continue;
      if (!Array.isArray(value) || value.length > 20) return invalid;
      const cleaned = [];
      for (const item of value) {
        if (typeof item !== 'string' || item.trim().length === 0 || item.trim().length > 512) return invalid;
        cleaned.push(item.trim());
      }
      apiKeys[key] = cleaned;
    }
  }
  return { ok: true, settings, apiKeys };
}


// ---- Lote 6: reputacao em lote da lista de IOCs (nucleo puro, testavel) ----
// Planejador, veredito-resumo e texto do resumo separados da rede/DOM.
// Criterios reusados dos selos individuais ja codificados: VirusTotal
// malicious>0 / suspicious>0; AbuseIPDB score>=50 malicioso, >0 suspeito;
// MalwareBazaar amostra encontrada; Cymru MHR deteccao >0%; CIRCL
// KnownMalicious; proxy/VPN/Tor e dominio com menos de 30 dias suspeitos.
// Unico mapeamento novo, documentado: amostra presente no ThreatMiner (que
// nao tem selo de veredito proprio) conta como suspeito, nunca como limpo.
const IOC_BATCH_LIMIT = 25;
const IOC_GROUP_ORDER = ['ipv4', 'ipv6', 'domain', 'url', 'hash', 'email'];
const IOC_LABEL_KEY_BY_TYPE = {
  ipv4: 'iocIpv4', ipv6: 'iocIpv6', domain: 'iocDomain',
  url: 'iocUrl', hash: 'iocHash', email: 'iocEmail'
};

// IOC extraido -> alvo de reputacao. URL consulta o host; e-mail nao tem
// fonte de reputacao (null, vira "sem fonte" sem veredito inventado).
function iocRepTarget(type, value) {
  const val = String(value || '').trim();
  if (!val) return null;
  if (type === 'ipv4' || type === 'ipv6') return { repType: 'ip', indicator: val.toLowerCase() };
  if (type === 'domain') return { repType: 'domain', indicator: val.toLowerCase() };
  if (type === 'hash') return { repType: 'hash', indicator: val.toLowerCase() };
  if (type === 'url') {
    let authority = val.replace(/^https?:\/\//i, '').split(/[/?#]/)[0].split('@').pop();
    let host = authority;
    if (authority.startsWith('[')) {
      const close = authority.indexOf(']');
      host = close > 0 ? authority.slice(1, close) : '';
    } else {
      host = authority.split(':')[0];
    }
    host = host.toLowerCase();
    if (isValidIpv4(host) || isValidIpv6(host)) return { repType: 'ip', indicator: host };
    if (isValidDomain(host)) return { repType: 'domain', indicator: host };
    return null;
  }
  return null;
}

// Plano do lote na ordem exibida (grupos do painel). Teto de 25 indicadores
// consultaveis por rodada: os alem do teto ficam "skipped-limit" e o aviso
// diz quantos. E-mail nao consome teto (nao consulta). Item com cache
// valido (cachedKeys = queryKeys) entra como "cache": nao gasta rede.
// Duplicado de indicador ja planejado (ex.: URL e dominio do mesmo host)
// reusa o resultado da primeira ocorrencia.
function planIocBatch(groups, options = {}) {
  const limit = Number.isFinite(options.limit) ? options.limit : IOC_BATCH_LIMIT;
  const cachedKeys = new Set(options.cachedKeys || []);
  const items = [];
  const seenQuery = new Set();
  let consultable = 0;
  let skipped = 0;
  for (const type of IOC_GROUP_ORDER) {
    const list = (groups && Array.isArray(groups[type])) ? groups[type] : [];
    for (const value of list) {
      const item = {
        key: type + ':' + String(value).toLowerCase(), type, value,
        repType: null, indicator: null, queryKey: null,
        action: 'no-source', duplicate: false
      };
      const target = iocRepTarget(type, value);
      if (target) {
        item.repType = target.repType;
        item.indicator = target.indicator;
        item.queryKey = target.repType + ':' + target.indicator;
        consultable++;
        if (consultable > limit) {
          item.action = 'skipped-limit';
          skipped++;
        } else {
          item.action = cachedKeys.has(item.queryKey) ? 'cache' : 'check';
          item.duplicate = seenQuery.has(item.queryKey);
          seenQuery.add(item.queryKey);
        }
      }
      items.push(item);
    }
  }
  return { items, total: items.length, consultable, skipped, limit };
}

// Resultados iniciais: e-mail "sem fonte" e fora-do-teto "nao consultado"
// ja nascem marcados, para o resumo nunca esconder indicador da lista.
function initialBatchResults(plan) {
  const results = {};
  for (const item of plan.items) {
    if (item.action === 'no-source') {
      results[item.key] = { level: 'no-source', source: null, detailKey: 'batchDetailNoSource', detailParams: {}, partial: false, rateLimited: false, fromCache: false };
    } else if (item.action === 'skipped-limit') {
      results[item.key] = { level: 'not-checked', source: null, detailKey: 'batchReasonLimit', detailParams: { limit: plan.limit }, partial: false, rateLimited: false, fromCache: false, reason: 'limit' };
    }
  }
  return results;
}

// Cancelamento ou parada por limite: quem nao foi consultado fica marcado,
// quem ja tem resultado mantem. Retorna copia, nao altera o original.
function markBatchRemaining(plan, results, reason) {
  const out = { ...(results || {}) };
  for (const item of plan.items) {
    if ((item.action === 'check' || item.action === 'cache') && !out[item.key]) {
      out[item.key] = {
        level: 'not-checked', source: null,
        detailKey: reason === 'rate-limit' ? 'batchReasonRateLimit' : 'batchReasonCancelled',
        detailParams: { limit: plan.limit }, partial: false,
        rateLimited: reason === 'rate-limit', fromCache: false, reason
      };
    }
  }
  return out;
}

const BATCH_SOURCE_NAMES = {
  vt: 'VirusTotal', mb: 'MalwareBazaar', abuseipdb: 'AbuseIPDB',
  cymru: 'Team Cymru MHR', circl: 'CIRCL Hashlookup', threatminer: 'ThreatMiner',
  ipgeo: 'FreeIPAPI/ipwho.is', whois: 'WHOIS/RDAP', urlscan: 'urlscan.io'
};

// Veredito-resumo de um indicador a partir dos relatorios das fontes.
// reports: { vt, mb, abuseipdb, cymru, circl, threatminer, ipgeo, whois,
// urlscan } (mesmos shapes dos last*Report/cache). sourceStates por fonte:
// 'ok' | 'not-found' | 'disabled' | 'error' | 'rate-limit'.
// "Sem deteccao conhecida" exige fonte com veredito respondendo limpa;
// contexto sozinho (geo, WHOIS velho, scan encontrado) nao prova limpeza:
// sem fonte com veredito e sem erro, o nivel e "sem fonte".
function summarizeBatchVerdict(repType, reports = {}, sourceStates = {}, now = Date.now()) {
  const r = reports || {};
  const states = sourceStates || {};
  const signals = [];
  const cleanSources = [];
  const errorSources = [];
  let rateLimited = false;
  for (const [source, state] of Object.entries(states)) {
    if (state === 'rate-limit') { rateLimited = true; errorSources.push(BATCH_SOURCE_NAMES[source] || source); }
    else if (state === 'error') errorSources.push(BATCH_SOURCE_NAMES[source] || source);
  }
  const signal = (level, source, priority, detailKey, detailParams) =>
    signals.push({ level, source, priority, detailKey, detailParams: detailParams || {} });

  // VirusTotal (hash/IP/dominio): malicious>0, depois suspicious>0
  const vtStats = r.vt && r.vt.attributes ? r.vt.attributes.last_analysis_stats : null;
  if (vtStats) {
    const malicious = vtStats.malicious || 0;
    const suspicious = vtStats.suspicious || 0;
    const total = malicious + suspicious + (vtStats.harmless || 0) + (vtStats.undetected || 0);
    const params = { malicious, suspicious, total };
    if (malicious > 0) signal('malicious', 'VirusTotal', 1, 'batchDetailVt', params);
    else if (suspicious > 0) signal('suspicious', 'VirusTotal', 1, 'batchDetailVt', params);
    else cleanSources.push('VirusTotal');
  } else if (states.vt === 'not-found') cleanSources.push('VirusTotal');

  // AbuseIPDB: score>=50 malicioso, >0 suspeito, 0 sem deteccao
  const abuseInfo = r.abuseipdb && r.abuseipdb.data ? r.abuseipdb.data : null;
  if (abuseInfo && Number.isFinite(abuseInfo.abuseConfidenceScore)) {
    const score = abuseInfo.abuseConfidenceScore;
    if (score >= 50) signal('malicious', 'AbuseIPDB', 5, 'batchDetailAbuse', { score });
    else if (score > 0) signal('suspicious', 'AbuseIPDB', 2, 'batchDetailAbuse', { score });
    else cleanSources.push('AbuseIPDB');
  }

  // MalwareBazaar: amostra encontrada = conhecida; hash_not_found = limpo
  if (r.mb && r.mb.query_status === 'ok' && Array.isArray(r.mb.data) && r.mb.data.length > 0) {
    const signature = r.mb.data[0] && r.mb.data[0].signature;
    if (signature) signal('malicious', 'MalwareBazaar', 2, 'batchDetailMb', { signature });
    else signal('malicious', 'MalwareBazaar', 2, 'knownSample', {});
  } else if (r.mb && r.mb.query_status === 'hash_not_found') cleanSources.push('MalwareBazaar');

  // Team Cymru MHR: TXT com deteccao >0%; sem resposta = fora da base
  if (r.cymru && Array.isArray(r.cymru.Answer) && r.cymru.Answer.length > 0) {
    const txt = String(r.cymru.Answer[0].data || '').replace(/"/g, '').trim();
    const pct = parseInt((txt.split(' ')[1] || '0'), 10) || 0;
    if (pct > 0) signal('malicious', 'Team Cymru MHR', 3, 'batchDetailCymru', { pct });
    else cleanSources.push('Team Cymru MHR');
  } else if (r.cymru) cleanSources.push('Team Cymru MHR');

  // CIRCL Hashlookup: KnownMalicious; presente sem isso ou 404 = limpo
  if (r.circl && r.circl['KnownMalicious']) {
    signal('malicious', 'CIRCL Hashlookup', 4, 'batchDetailCircl', {});
  } else if (r.circl || states.circl === 'not-found') cleanSources.push('CIRCL Hashlookup');

  // ThreatMiner: amostra presente = suspeito (mapeamento documentado acima)
  if (r.threatminer && String(r.threatminer.status_code) === '200' &&
      Array.isArray(r.threatminer.results) && r.threatminer.results.length > 0) {
    signal('suspicious', 'ThreatMiner', 3, 'batchDetailThreatMiner', {});
  } else if (r.threatminer) cleanSources.push('ThreatMiner');

  // Geolocalizacao: proxy/VPN/Tor = suspeito; sem proxy nao prova limpeza
  if (r.ipgeo && r.ipgeo.isProxy === true) {
    signal('suspicious', 'FreeIPAPI/ipwho.is', 4, 'batchDetailProxy', {});
  }

  // WHOIS: dominio com menos de 30 dias = suspeito (mesmo criterio do selo)
  const created = r.whois && r.whois.isRegistered && r.whois.dates ? r.whois.dates.created : null;
  if (created && (now - new Date(created).getTime()) < 30 * 24 * 60 * 60 * 1000) {
    signal('suspicious', 'WHOIS/RDAP', 5, 'batchDetailNewDomain', {});
  }

  const partial = errorSources.length > 0;
  const pick = (level) => signals.filter(x => x.level === level).sort((a, b) => a.priority - b.priority)[0];
  const chosen = pick('malicious') || pick('suspicious');
  if (chosen) {
    return { level: chosen.level, source: chosen.source, detailKey: chosen.detailKey, detailParams: chosen.detailParams, partial, rateLimited, errorSources, fromCache: false };
  }
  if (cleanSources.length > 0) {
    return { level: 'clean', source: cleanSources[0], detailKey: 'batchDetailClean', detailParams: { sources: cleanSources.join(', ') }, partial, rateLimited, errorSources, fromCache: false };
  }
  if (errorSources.length > 0) {
    return { level: 'error', source: errorSources[0], detailKey: 'batchDetailError', detailParams: { sources: errorSources.join(', ') }, partial: false, rateLimited, errorSources, fromCache: false };
  }
  return { level: 'no-source', source: null, detailKey: repType ? 'batchDetailNoVerdict' : 'batchDetailNoSource', detailParams: {}, partial: false, rateLimited, errorSources, fromCache: false };
}

const BATCH_LEVEL_LABEL_KEYS = {
  malicious: 'malicious', suspicious: 'suspicious', clean: 'noKnownDetection',
  'no-source': 'batchNoSource', error: 'batchError', 'not-checked': 'batchNotChecked'
};

function batchDetailText(result, translate) {
  if (!result || !result.detailKey) return '';
  let text = translate(result.detailKey);
  for (const [k, v] of Object.entries(result.detailParams || {})) {
    text = text.replace('{' + k + '}', String(v));
  }
  return text;
}

// Resumo copiavel para ticket: agrupado na ordem exibida, uma linha por
// indicador, defanged onde aplicavel, com veredito, fonte que pesou,
// detalhe e marcadores de cache/parcial.
function buildIocBatchSummary(plan, results, translate) {
  const lines = [translate('batchSummaryTitle')];
  let currentType = null;
  for (const item of plan.items) {
    if (item.type !== currentType) {
      currentType = item.type;
      lines.push(translate(IOC_LABEL_KEY_BY_TYPE[item.type]) + ':');
    }
    const result = (results || {})[item.key] || { level: 'not-checked' };
    const extras = [];
    if (result.source) extras.push(result.source);
    const detail = batchDetailText(result, translate);
    if (detail) extras.push(detail);
    if (result.fromCache) extras.push(translate('batchCacheWord'));
    if (result.partial) extras.push(translate('batchPartialWord'));
    const label = translate(BATCH_LEVEL_LABEL_KEYS[result.level] || 'batchNotChecked');
    lines.push('- ' + (defangIndicator(item.value) || item.value) + ' — ' + label +
      (extras.length ? ' (' + extras.join('; ') + ')' : ''));
  }
  return lines.join('\n');
}


// ---- Lote 7: onboarding de primeira abertura (nucleo puro) ----
// Instalacao existente (qualquer configuracao/historico salvo) nunca ve a
// introducao retroativa: ela ja usa a extensao. So instalacao nova, sem
// nada salvo e sem a flag, ve a sequencia uma vez.
const ONBOARDING_EXISTING_KEYS = [
  'queryHistory', 'uiLanguage', 'siemVisibility', 'cardCollapseStates',
  'defaultTab', 'timeRange', 'excludeMode', 'reputationCache',
  'cachedPublicIp', 'vtEnabled', 'vtApiKeys', 'mbEnabled', 'mbApiKeys',
  'mbApiKey', 'abuseipdbEnabled', 'abuseipdbApiKeys', 'abuseipdbApiKey'
];
function hasExistingInstallData(data) {
  if (!data || typeof data !== 'object') return false;
  return ONBOARDING_EXISTING_KEYS.some((key) => {
    const v = data[key];
    if (v === undefined || v === null) return false;
    if (Array.isArray(v)) return v.length > 0;
    if (typeof v === 'object') return Object.keys(v).length > 0;
    if (typeof v === 'string') return v.length > 0;
    return true; // booleano/numero salvo = usuario ja configurou algo
  });
}
function shouldShowOnboarding(data) {
  if (!data || typeof data !== 'object') return true;
  if (data.onboardingDone) return false;
  return !hasExistingInstallData(data);
}
const ONBOARDING_STEP_COUNT = 3;
function clampOnboardingStep(step) {
  const n = Number.isFinite(step) ? Math.trunc(step) : 0;
  return Math.min(Math.max(n, 0), ONBOARDING_STEP_COUNT - 1);
}

// Setup popup behaviors on load
document.addEventListener('DOMContentLoaded', async () => {
  const selectField = document.getElementById('select_field');
  const selectTime = document.getElementById('select_time');
  const inputValue = document.getElementById('input_value');
  const clearBtn = document.getElementById('clear-btn');
  const closePanelBtn = document.getElementById('close-panel-btn');

  const outputWazuh = document.getElementById('output_wazuh');
  const outputSplunk = document.getElementById('output_splunk');
  const outputSentinel = document.getElementById('output_sentinel');
  const outputQradar = document.getElementById('output_qradar');
  const outputElastic = document.getElementById('output_elastic');
  const outputChronicle = document.getElementById('output_chronicle');
  const outputLogscale = document.getElementById('output_logscale');

  let activeWazuhTab = 'dql'; // Default sub-tab


  // Close panel button click handler
  if (closePanelBtn) {
    closePanelBtn.addEventListener('click', () => {
      window.close();
    });
  }

  // Load and apply card collapse and visibility states from storage
  let cardCollapseStates = {};
  let siemVisibility = {
    wazuh: true,
    splunk: true,
    sentinel: true,
    qradar: true,
    elastic: false,
    chronicle: false,
    logscale: false
  };
  try {
    const data = await chrome.storage.local.get(['cardCollapseStates', 'siemVisibility']);
    cardCollapseStates = data.cardCollapseStates || {};
    if (data.siemVisibility) {
      siemVisibility = { ...siemVisibility, ...data.siemVisibility };
    }

    document.querySelectorAll('.card').forEach(card => {
      const siemName = card.getAttribute('data-siem');
      if (cardCollapseStates[siemName]) {
        card.classList.add('collapsed');
      }
    });
  } catch (err) {
    console.warn('Failed to load storage preferences:', err);
  }

  // Apply visibility states to checkboxes and cards
  const siems = ['wazuh', 'splunk', 'sentinel', 'qradar', 'elastic', 'chronicle', 'logscale'];
  siems.forEach(siem => {
    const checkbox = document.getElementById(`show-${siem}`);
    const card = document.getElementById(`card-${siem}`);
    if (checkbox && card) {
      const isVisible = siemVisibility[siem];
      checkbox.checked = isVisible;
      card.style.display = isVisible ? '' : 'none';

      // Wire change listener to toggle visibility and persist preference
      checkbox.addEventListener('change', async () => {
        const checked = checkbox.checked;
        card.style.display = checked ? '' : 'none';
        siemVisibility[siem] = checked;
        try {
          await chrome.storage.local.set({ siemVisibility });
        } catch (err) {
          console.error('Failed to save SIEM visibility states:', err);
        }
      });
    }
  });

  // Wire card header click toggles for collapse/expand action
  document.querySelectorAll('.card-header').forEach(header => {
    header.addEventListener('click', async (e) => {
      // Ignore click if it came from interactive header actions (copy button, wazuh tabs)
      if (e.target.closest('.copy-btn') || e.target.closest('.wazuh-tabs')) {
        return;
      }
      
      const card = header.closest('.card');
      const siemName = card.getAttribute('data-siem');
      card.classList.toggle('collapsed');
      
      // Persist collapse state
      const isCollapsed = card.classList.contains('collapsed');
      cardCollapseStates[siemName] = isCollapsed;
      try {
        await chrome.storage.local.set({ cardCollapseStates });
      } catch (err) {
        console.error('Failed to save card collapse states:', err);
      }
    });
  });

  // Bind Wazuh sub-tab click events
  document.querySelectorAll('.wazuh-tab').forEach(tabBtn => {
    tabBtn.addEventListener('click', () => {
      document.querySelectorAll('.wazuh-tab').forEach(btn => btn.classList.remove('active'));
      tabBtn.classList.add('active');
      activeWazuhTab = tabBtn.getAttribute('data-wazuh-target');
      updateOutputs();
    });
  });

  // Populate dynamic select dropdown from schema
  function populateFields() {
    const current = selectField.value;
    selectField.innerHTML = '';
    for (const key of Object.keys(dictionary.fields)) {
      const option = document.createElement('option');
      option.value = key;
      option.textContent = fieldLabel(key);
      selectField.appendChild(option);
    }
    if (current) selectField.value = current;
  }
  populateFields();

  // Live updates compilation handler
  function updateOutputs() {
    const value = inputValue.value;
    const selectedField = selectField.value;
    const selectedTime = selectTime.value;
    const isNegation = document.getElementById('exclude-mode')?.checked || false;

    // Show/hide clear button
    if (value.length > 0) {
      clearBtn.style.display = 'block';
    } else {
      clearBtn.style.display = 'none';
    }

    const wazuhWarning = document.getElementById('wazuh-wql-warning');
    const wazuhCopyEncoded = document.getElementById('wazuh-copy-encoded');

    if (!value.trim()) {
      outputWazuh.value = '';
      outputSplunk.value = '';
      outputSentinel.value = '';
      outputQradar.value = '';
      if (outputElastic) outputElastic.value = '';
      if (outputChronicle) outputChronicle.value = '';
      if (outputLogscale) outputLogscale.value = '';
      if (wazuhWarning) wazuhWarning.classList.add('hidden');
      if (wazuhCopyEncoded) wazuhCopyEncoded.classList.add('hidden');
      return;
    }

    const queries = generateQueries(selectedField, value, selectedTime, isNegation);
    if (queries) {
      if (activeWazuhTab === 'dql') {
        outputWazuh.value = queries.wazuh_dashboard_dql || '';
        if (wazuhWarning) wazuhWarning.classList.add('hidden');
        if (wazuhCopyEncoded) wazuhCopyEncoded.classList.add('hidden');
      } else if (activeWazuhTab === 'lucene') {
        outputWazuh.value = queries.wazuh_dashboard_lucene || '';
        if (wazuhWarning) wazuhWarning.classList.add('hidden');
        if (wazuhCopyEncoded) wazuhCopyEncoded.classList.add('hidden');
      } else if (activeWazuhTab === 'wql') {
        const qVal = queries.wazuh_api_wql || '';
        outputWazuh.value = qVal;
        if (wazuhCopyEncoded) wazuhCopyEncoded.classList.remove('hidden');
        if (wazuhWarning) {
          if (qVal.includes(';')) {
            wazuhWarning.classList.remove('hidden');
          } else {
            wazuhWarning.classList.add('hidden');
          }
        }
      }
      outputSplunk.value = queries.splunk_splunk || '';
      outputSentinel.value = queries.sentinel_kql || '';
      outputQradar.value = queries.qradar_aql || '';
      if (outputElastic) outputElastic.value = queries.elastic_kql || '';
      if (outputChronicle) outputChronicle.value = queries.chronicle_yaral || '';
      if (outputLogscale) outputLogscale.value = queries.logscale || '';
    } else {
      if (wazuhWarning) wazuhWarning.classList.add('hidden');
    }
  }

  let userHasSelectedField = false;

  // Bind live event listeners
  inputValue.addEventListener('input', () => {
    const normalized = normalizeIndicator(inputValue.value);
    if (normalized !== inputValue.value.trim() && /\[\.\]|\(\.\)|hxxp/i.test(inputValue.value)) {
      inputValue.value = normalized;
    }
    const val = inputValue.value.trim();
    if (!val) {
      userHasSelectedField = false;
    }
    const detected = val ? autoDetectField(val) : null;
    if (!userHasSelectedField && detected) {
      selectField.value = detected;
    }
    updateDetectedHint(detected);
    updateOutputs();
  });

  inputValue.addEventListener('keydown', (e) => {
    if (e.key === 'Enter') {
      e.preventDefault();
      const checkBtn = document.getElementById('reputation-check-btn');
      const container = document.getElementById('reputation-trigger-container');
      if (container && !container.classList.contains('hidden') && checkBtn) {
        checkBtn.click();
      }
    }
  });

  selectField.addEventListener('change', () => {
    if (inputValue.value.trim()) {
      userHasSelectedField = true;
    }
    updateOutputs();
  });

  selectTime.addEventListener('change', () => {
    updateOutputs();
    chrome.storage.local.set({ timeRange: selectTime.value }).catch(() => {});
  });

  const excludeModeCheckbox = document.getElementById('exclude-mode');
  if (excludeModeCheckbox) {
    excludeModeCheckbox.addEventListener('change', () => {
      updateOutputs();
      chrome.storage.local.set({ excludeMode: excludeModeCheckbox.checked }).catch(() => {});
    });
  }

  // Clear button click handler
  clearBtn.addEventListener('click', () => {
    inputValue.value = '';
    inputValue.focus();
    userHasSelectedField = false;
    updateOutputs();
  });

  // Selecao do menu de contexto: vale na abertura e com o painel ja aberto
  async function applyStagedSelection(selection) {
    if (!selection) return;
    inputValue.value = selection;
    userHasSelectedField = false;
    const detected = autoDetectField(selection);
    if (detected) {
      selectField.value = detected;
    }
    updateOutputs();
    try {
      await chrome.storage.session.remove('lastSelection');
      await chrome.action.setBadgeText({ text: '' });
    } catch (err) {
      console.warn('Failed to clear staged selection:', err);
    }
  }

  try {
    const { lastSelection } = await chrome.storage.session.get('lastSelection');
    await applyStagedSelection(lastSelection);
    chrome.storage.onChanged.addListener((changes, area) => {
      if (area === 'session' && changes.lastSelection && changes.lastSelection.newValue) {
        applyStagedSelection(changes.lastSelection.newValue);
      }
    });
  } catch (err) {
    console.warn('Staged selection API unavailable:', err);
  }

  // Trigger initial update to translate any pre-filled or staged inputs
  updateOutputs();

  // Active tab context detection
  try {
    const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
    if (tab && tab.url) {
      const url = tab.url.toLowerCase();
      let matchedSiem = null;

      if (url.includes('wazuh') || url.includes(':55000') || url.includes(':4443') || url.includes(':5601') || url.includes('opensearch') || url.includes('securitydashboards')) {
        matchedSiem = 'wazuh';
      } else if (url.includes('splunk') || url.includes(':8000')) {
        matchedSiem = 'splunk';
      } else if (url.includes('sentinel.azure.com') || url.includes('portal.azure.com') || url.includes('security.microsoft.com')) {
        matchedSiem = 'sentinel';
      } else if (url.includes('qradar') || url.includes('console.ibm')) {
        matchedSiem = 'qradar';
      }

      if (matchedSiem) {
        // Highlight active card
        const card = document.getElementById(`card-${matchedSiem}`);
        if (card) {
          card.classList.add('context-highlight');
        }
      }
    }
  } catch (err) {
    console.warn('Context detection unavailable in this scope:', err);
  }

  // Handle Copy to Clipboard Actions
  async function performCopy(button, textVal) {
    if (!textVal) return;
    try {
      await navigator.clipboard.writeText(textVal);
      if (inputValue.value.trim()) addToHistory(inputValue.value, selectField.value);
      
      // Update UI state to success
      button.classList.add('success');
      const btnText = button.querySelector('.btn-text');
      const copyIcon = button.querySelector('.copy-icon');
      const checkIcon = button.querySelector('.check-icon');
      
      const originalText = btnText ? btnText.textContent : t('copy');
      if (btnText) btnText.textContent = t('copied');
      if (copyIcon) copyIcon.classList.add('hidden');
      if (checkIcon) checkIcon.classList.remove('hidden');

      // Reset after timeout
      setTimeout(() => {
        button.classList.remove('success');
        if (btnText) btnText.textContent = originalText;
        if (copyIcon) copyIcon.classList.remove('hidden');
        if (checkIcon) checkIcon.classList.add('hidden');
      }, 1500);

    } catch (copyErr) {
      console.error('Copy action failed:', copyErr);
    }
  }

  // Wire buttons copy triggers
  document.querySelectorAll('.copy-btn').forEach(btn => {
    btn.addEventListener('click', (e) => {
      e.stopPropagation(); // Avoid triggering card collapse or card click copy
      const targetId = btn.getAttribute('data-target');
      if (!targetId) return; // Skip if no data-target (like wazuh-copy-encoded)
      const textarea = document.getElementById(targetId);
      if (textarea) {
        performCopy(btn, textarea.value);
      }
    });
  });

  // Wire URL-encoded copy for Wazuh WQL
  const wazuhCopyEncoded = document.getElementById('wazuh-copy-encoded');
  if (wazuhCopyEncoded) {
    wazuhCopyEncoded.addEventListener('click', (e) => {
      e.stopPropagation();
      const val = outputWazuh.value;
      if (val) {
        // Encode semicolon (;) as %3B and comma (,) as %2C as per WQL specification
        const encoded = val.replace(/;/g, '%3B').replace(/,/g, '%2C');
        performCopy(wazuhCopyEncoded, encoded);
      }
    });
  }

  // Wire card body click copy triggers
  document.querySelectorAll('.card-body').forEach(body => {
    body.addEventListener('click', () => {
      const textarea = body.querySelector('textarea');
      const card = body.closest('.card');
      const btn = card.querySelector('.copy-btn');
      if (textarea && btn) {
        performCopy(btn, textarea.value);
      }
    });
  });

  // Wire Copy All Button
  const copyAllBtn = document.getElementById('copy-all-btn');
  if (copyAllBtn) {
    copyAllBtn.addEventListener('click', async () => {
      const parts = [];
      const showWazuh = document.getElementById('show-wazuh')?.checked ?? true;
      const showSplunk = document.getElementById('show-splunk')?.checked ?? true;
      const showSentinel = document.getElementById('show-sentinel')?.checked ?? true;
      const showQradar = document.getElementById('show-qradar')?.checked ?? true;

      if (showWazuh) {
        const val = document.getElementById('output_wazuh')?.value;
        if (val) parts.push(`--- WAZUH ---\n${val}`);
      }
      if (showSplunk) {
        const val = document.getElementById('output_splunk')?.value;
        if (val) parts.push(`--- SPLUNK ---\n${val}`);
      }
      if (showSentinel) {
        const val = document.getElementById('output_sentinel')?.value;
        if (val) parts.push(`--- MS SENTINEL ---\n${val}`);
      }
      if (showQradar) {
        const val = document.getElementById('output_qradar')?.value;
        if (val) parts.push(`--- QRADAR ---\n${val}`);
      }
      for (const [id, label] of [['elastic', 'ELASTIC'], ['chronicle', 'CHRONICLE'], ['logscale', 'LOGSCALE']]) {
        if (document.getElementById(`show-${id}`)?.checked) {
          const val = document.getElementById(`output_${id}`)?.value;
          if (val) parts.push(`--- ${label} ---\n${val}`);
        }
      }

      const copyStr = parts.join('\n\n');
      if (!copyStr) return;

      try {
        await navigator.clipboard.writeText(copyStr);
        if (inputValue.value.trim()) addToHistory(inputValue.value, selectField.value);
        copyAllBtn.classList.add('success');
        const span = copyAllBtn.querySelector('span');
        if (span) span.textContent = t('copied');
        setTimeout(() => {
          copyAllBtn.classList.remove('success');
          if (span) span.textContent = t('copyAll');
        }, 1500);
      } catch (err) {
        console.error('Failed to copy all queries:', err);
      }
    });
  }

  // History variables & functions
  const MAX_HISTORY = 20;
  let queryHistory = [];

  async function loadHistory() {
    try {
      const data = await chrome.storage.local.get('queryHistory');
      if (Array.isArray(data.queryHistory)) {
        queryHistory = data.queryHistory;
      }
      renderHistoryDropdown();
    } catch (err) {
      console.error('Failed to load query history:', err);
    }
  }

  async function addToHistory(value, field) {
    const val = value.trim();
    if (!val) return;
    
    // Find index of existing item
    const idx = queryHistory.findIndex(item => item.value === val);
    if (idx !== -1) {
      queryHistory.splice(idx, 1);
    }
    
    // Add to top
    queryHistory.unshift({
      value: val,
      field: field,
      timestamp: Date.now()
    });
    
    if (queryHistory.length > MAX_HISTORY) {
      queryHistory.pop();
    }
    
    try {
      await chrome.storage.local.set({ queryHistory });
      renderHistoryDropdown();
    } catch (err) {
      console.error('Failed to save query history:', err);
    }
  }

  async function deleteHistoryItem(value, e) {
    if (e) e.stopPropagation();
    queryHistory = queryHistory.filter(item => item.value !== value);
    try {
      await chrome.storage.local.set({ queryHistory });
      renderHistoryDropdown();
    } catch (err) {
      console.error('Failed to delete history item:', err);
    }
  }

  function renderHistoryDropdown() {
    const dropdown = document.getElementById('history-dropdown');
    if (!dropdown) return;
    
    if (queryHistory.length === 0) {
      dropdown.innerHTML = `<div class="history-empty">${t('historyEmpty')}</div>`;
      return;
    }
    
    dropdown.innerHTML = '';
    queryHistory.forEach(item => {
      const itemFieldLabel = fieldLabel(item.field);
      
      const itemEl = document.createElement('div');
      itemEl.className = 'history-item';
      
      const contentEl = document.createElement('div');
      contentEl.className = 'history-item-content';
      
      const valEl = document.createElement('span');
      valEl.className = 'history-item-value';
      valEl.textContent = item.value;
      valEl.title = item.value;
      
      const metaEl = document.createElement('span');
      metaEl.className = 'history-item-meta';
      metaEl.textContent = itemFieldLabel;
      
      contentEl.appendChild(valEl);
      contentEl.appendChild(metaEl);
      
      const deleteBtn = document.createElement('button');
      deleteBtn.className = 'history-item-delete';
      deleteBtn.innerHTML = '&times;';
      deleteBtn.title = t('removeHistory');
      
      deleteBtn.addEventListener('click', (e) => {
        deleteHistoryItem(item.value, e);
      });
      
      itemEl.appendChild(contentEl);
      itemEl.appendChild(deleteBtn);
      
      itemEl.addEventListener('click', () => {
        inputValue.value = item.value;
        selectField.value = item.field;
        userHasSelectedField = true;
        updateOutputs();
        dropdown.classList.add('hidden');
        
        const checkBtn = document.getElementById('reputation-check-btn');
        const container = document.getElementById('reputation-trigger-container');
        if (container && !container.classList.contains('hidden') && checkBtn) {
          checkBtn.click();
        }
      });
      
      dropdown.appendChild(itemEl);
    });
  }

  // Bind History toggle
  const historyBtn = document.getElementById('history-btn');
  const historyDropdown = document.getElementById('history-dropdown');
  if (historyBtn && historyDropdown) {
    historyBtn.addEventListener('click', (e) => {
      e.stopPropagation();
      historyDropdown.classList.toggle('hidden');
    });
    
    // Close history on click outside
    document.addEventListener('click', (e) => {
      if (!historyDropdown.contains(e.target) && e.target !== historyBtn) {
        historyDropdown.classList.add('hidden');
      }
    });
  }

  // Load history initially
  await loadHistory();


  // Lote 4: extrair IOCs da aba atual + defang/refang do campo de valor.
  // A pagina so e lida no clique (scripting + activeTab); nada sai do
  // navegador, a extracao e local e o texto da pagina e dado externo (esc).
  const appToast = document.getElementById('app-toast');
  let appToastTimer = null;
  function showAppToast(message) {
    if (!appToast) return;
    appToast.textContent = message;
    appToast.classList.add('show');
    clearTimeout(appToastTimer);
    appToastTimer = setTimeout(() => appToast.classList.remove('show'), 2500);
  }

  const defangBtn = document.getElementById('defang-btn');
  if (defangBtn) {
    defangBtn.addEventListener('click', async () => {
      const safe = defangIndicator(inputValue.value);
      if (!safe) {
        showAppToast(t('defangNotApplicable'));
        return;
      }
      try {
        await navigator.clipboard.writeText(safe);
        showAppToast(t('defangedCopied').replace('{value}', safe));
      } catch (err) {
        console.warn('Defang copy failed:', err);
        showAppToast(t('copyFailed'));
      }
    });
  }

  const refangBtn = document.getElementById('refang-btn');
  if (refangBtn) {
    refangBtn.addEventListener('click', () => {
      const refanged = refangIndicator(inputValue.value);
      if (!refanged || refanged === inputValue.value.trim()) {
        showAppToast(t('refangNothing'));
        return;
      }
      inputValue.value = refanged;
      inputValue.dispatchEvent(new Event('input', { bubbles: true }));
      showAppToast(t('refanged'));
    });
  }

  const extractIocsBtn = document.getElementById('extract-iocs-btn');
  const iocPanel = document.getElementById('ioc-panel');
  const iocPanelTitle = document.getElementById('ioc-panel-title');
  const iocPanelBody = document.getElementById('ioc-panel-body');
  const iocCopyDefangedBtn = document.getElementById('ioc-copy-defanged-btn');
  const iocCloseBtn = document.getElementById('ioc-close-btn');
  const iocCheckAllBtn = document.getElementById('ioc-check-all-btn');
  const iocBatchCancelBtn = document.getElementById('ioc-batch-cancel-btn');
  const iocCopySummaryBtn = document.getElementById('ioc-copy-summary-btn');
  const iocBatchProgress = document.getElementById('ioc-batch-progress');
  const iocBatchNotice = document.getElementById('ioc-batch-notice');
  let lastExtractedIocs = null;
  // Lote 6: estado do lote sobrevive a re-render da lista e a consulta
  // individual; nova extracao limpa vereditos do lote anterior.
  let iocBatchPlan = null;
  let iocBatchResults = {};
  let iocBatchRunning = false;
  let iocBatchCancelRequested = false;
  let iocExtractRunning = false;
  const IOC_FIELD_BY_TYPE = {
    ipv4: 'source_ip', ipv6: 'source_ip', domain: 'domain_name',
    url: 'domain_name', hash: 'file_hash', email: 'user_name'
  };

  function batchBadgeHtml(result) {
    if (!result) return '';
    const label = t(BATCH_LEVEL_LABEL_KEYS[result.level] || 'batchNotChecked');
    const extras = [];
    if (result.source) extras.push(result.source);
    if (result.fromCache) extras.push(t('batchCacheWord'));
    if (result.partial) extras.push(t('batchPartialWord'));
    const text = label + (extras.length ? ' · ' + extras.join(' · ') : '');
    const cacheClass = result.fromCache ? ' ioc-verdict-cache' : '';
    return `<span class="ioc-verdict-badge ioc-verdict-${esc(result.level)}${cacheClass}">${esc(text)}</span>`;
  }

  function setBatchProgress(text) {
    if (!iocBatchProgress) return;
    iocBatchProgress.textContent = text || '';
    iocBatchProgress.classList.toggle('hidden', !text);
  }

  function setBatchNotice(text) {
    if (!iocBatchNotice) return;
    iocBatchNotice.textContent = text || '';
    iocBatchNotice.classList.toggle('hidden', !text);
  }

  function updateBatchButtons() {
    const hasConsultable = lastExtractedIocs && IOC_GROUP_ORDER.some(type =>
      type !== 'email' && (lastExtractedIocs.groups[type] || []).length > 0);
    if (iocCheckAllBtn) {
      iocCheckAllBtn.classList.toggle('hidden', !hasConsultable || iocBatchRunning);
      iocCheckAllBtn.disabled = iocBatchRunning;
    }
    if (iocBatchCancelBtn) iocBatchCancelBtn.classList.toggle('hidden', !iocBatchRunning);
    if (iocCopySummaryBtn) {
      iocCopySummaryBtn.classList.toggle('hidden', !iocBatchPlan || iocBatchRunning);
    }
    if (extractIocsBtn) extractIocsBtn.disabled = iocBatchRunning;
  }

  function clearBatchState() {
    iocBatchPlan = null;
    iocBatchResults = {};
    setBatchProgress(null);
    setBatchNotice(null);
  }

  function renderIocPanel(result, opts = {}) {
    if (!iocPanel || !iocPanelBody || !iocPanelTitle) return;
    lastExtractedIocs = result;
    if (!opts.keepBatch) clearBatchState();
    const shown = Object.values(result.groups).reduce((sum, list) => sum + list.length, 0);
    iocPanelTitle.textContent = t('iocPanelTitle').replace('{n}', shown);
    if (iocCopyDefangedBtn) iocCopyDefangedBtn.classList.toggle('hidden', shown === 0);
    if (shown === 0) {
      iocPanelBody.innerHTML = `<div class="ioc-empty">${esc(t('iocNone'))}</div>`;
    } else {
      let html = '';
      for (const type of IOC_GROUP_ORDER) {
        const list = result.groups[type] || [];
        if (!list.length) continue;
        html += `<div class="ioc-group-title">${esc(t(IOC_LABEL_KEY_BY_TYPE[type]))} (${list.length})</div>`;
        for (const value of list) {
          const verdict = iocBatchResults[type + ':' + String(value).toLowerCase()];
          const detail = verdict ? batchDetailText(verdict, t) : '';
          const title = detail ? value + ' — ' + detail : value;
          html += `<button type="button" class="ioc-item" data-ioc-type="${esc(type)}" data-ioc-value="${esc(value)}" title="${esc(title)}"><span class="ioc-item-value">${esc(value)}</span>${batchBadgeHtml(verdict)}</button>`;
        }
      }
      if (result.truncated) {
        html += `<div class="ioc-empty">${esc(t('iocTruncated').replace('{n}', result.total))}</div>`;
      }
      iocPanelBody.innerHTML = html;
    }
    // Re-render do lote nao reabre painel que o usuario fechou no meio.
    if (!(opts.keepBatch && iocPanel.classList.contains('hidden'))) {
      iocPanel.classList.remove('hidden');
    }
    updateBatchButtons();
  }

  if (iocPanelBody) {
    iocPanelBody.addEventListener('click', (e) => {
      const item = e.target.closest('.ioc-item');
      if (!item || iocBatchRunning) return;
      if (reputationRunning) { showAppToast(t('batchBusy')); return; }
      inputValue.value = item.dataset.iocValue || '';
      const field = IOC_FIELD_BY_TYPE[item.dataset.iocType];
      if (field) selectField.value = field;
      userHasSelectedField = true;
      inputValue.dispatchEvent(new Event('input', { bubbles: true }));
      inputValue.focus();
      // Clique abre o detalhe completo; com cache valido abre na hora.
      // E-mail nao tem fonte de reputacao: so preenche o campo.
      if (item.dataset.iocType !== 'email' && reputationCheckBtn) {
        reputationCheckBtn.click();
      }
    });
  }

  if (iocCheckAllBtn) {
    iocCheckAllBtn.addEventListener('click', () => { runIocBatch(); });
  }

  if (iocBatchCancelBtn) {
    iocBatchCancelBtn.addEventListener('click', () => {
      iocBatchCancelRequested = true;
      iocBatchCancelBtn.disabled = true;
    });
  }

  if (iocCopySummaryBtn) {
    iocCopySummaryBtn.addEventListener('click', async () => {
      if (!iocBatchPlan) return;
      try {
        await navigator.clipboard.writeText(buildIocBatchSummary(iocBatchPlan, iocBatchResults, t));
        showAppToast(t('batchSummaryCopied'));
      } catch (err) {
        console.warn('IOC batch summary copy failed:', err);
        showAppToast(t('copyFailed'));
      }
    });
  }

  if (iocCopyDefangedBtn) {
    iocCopyDefangedBtn.addEventListener('click', async () => {
      if (!lastExtractedIocs) return;
      const lines = [];
      for (const type of Object.keys(lastExtractedIocs.groups)) {
        const list = lastExtractedIocs.groups[type];
        if (!list.length) continue;
        lines.push(t(IOC_LABEL_KEY_BY_TYPE[type]) + ':');
        for (const value of list) lines.push(defangIndicator(value) || value);
      }
      try {
        await navigator.clipboard.writeText(lines.join('\n'));
        showAppToast(t('defangedListCopied'));
      } catch (err) {
        console.warn('IOC list copy failed:', err);
        showAppToast(t('copyFailed'));
      }
    });
  }

  if (iocCloseBtn && iocPanel) {
    iocCloseBtn.addEventListener('click', () => iocPanel.classList.add('hidden'));
  }

  if (extractIocsBtn) {
    extractIocsBtn.addEventListener('click', async () => {
      if (iocBatchRunning || iocExtractRunning) return;
      iocExtractRunning = true;
      extractIocsBtn.disabled = true;
      const originalText = extractIocsBtn.textContent;
      extractIocsBtn.textContent = t('iocExtracting');
      try {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab || !tab.id) throw new Error('no active tab');
        const readPageText = () => chrome.scripting.executeScript({
          target: { tabId: tab.id },
          func: () => (document.body ? document.body.innerText : '').slice(0, 2000000)
        });
        let results;
        try {
          results = await readPageText();
        } catch (firstErr) {
          // Painel lateral nao recebe activeTab da aba trocada: pede permissao
          // opcional so para a origem desta aba, no clique do usuario.
          let origin = null;
          try { origin = tab.url ? new URL(tab.url).origin + '/*' : null; } catch (e) { origin = null; }
          // Sem tab.url (sem activeTab nesta aba) nao ha como escopar o pedido:
          // nunca pedir todos os sites; cai no erro honesto que orienta clicar
          // no icone da extensao naquela aba.
          if (!origin || !/^https?:/.test(origin)) throw firstErr;
          const origins = [origin];
          const granted = chrome.permissions && chrome.permissions.request
            ? await chrome.permissions.request({ origins }) : false;
          if (!granted) throw firstErr;
          results = await readPageText();
        }
        const pageText = results && results[0] ? results[0].result : '';
        renderIocPanel(extractIocs(typeof pageText === 'string' ? pageText : ''));
      } catch (err) {
        console.warn('IOC extraction failed:', err);
        if (iocPanel && iocPanelBody && iocPanelTitle) {
          lastExtractedIocs = null;
          clearBatchState();
          iocPanelTitle.textContent = t('iocPanelTitle').replace('{n}', 0);
          if (iocCopyDefangedBtn) iocCopyDefangedBtn.classList.add('hidden');
          updateBatchButtons();
          iocPanelBody.innerHTML = `<div class="ioc-empty">${esc(t('iocExtractError'))}</div>`;
          iocPanel.classList.remove('hidden');
        }
      } finally {
        iocExtractRunning = false;
        extractIocsBtn.disabled = iocBatchRunning;
        extractIocsBtn.textContent = originalText;
      }
    });
  }

  // IP publico: nada e consultado ao abrir. O clique consulta (opt-in) ou copia.
  const userIpLabel = document.getElementById('user-ip-label');
  const userIpContainer = document.getElementById('user-ip-container');
  if (userIpLabel && userIpContainer) {
    chrome.storage.local.get(['cachedPublicIp', 'lastIpFetchTime'], (data) => {
      const fresh = data.cachedPublicIp && (Date.now() - (data.lastIpFetchTime || 0)) <= 60 * 60 * 1000;
      userIpLabel.textContent = fresh ? `IP: ${data.cachedPublicIp}` : 'IP: consultar';
    });

    userIpContainer.addEventListener('click', async () => {
      let ipVal = userIpLabel.textContent.startsWith('IP: ') ? userIpLabel.textContent.substring(4) : '';
      if (!ipVal || ipVal === 'consultar' || ipVal === '...' || ipVal === 'Desconhecido') {
        userIpLabel.textContent = 'IP: ...';
        ipVal = await getOrFetchPublicIp();
        userIpLabel.textContent = `IP: ${ipVal}`;
        if (ipVal === 'Desconhecido') return;
      }
      await navigator.clipboard.writeText(ipVal);
      userIpLabel.textContent = 'Copiado!';
      userIpContainer.style.borderColor = 'var(--neon-green)';
      userIpContainer.style.color = 'var(--neon-green)';
      inputValue.value = ipVal;
      const detected = autoDetectField(ipVal);
      if (detected) {
        selectField.value = detected;
      }
      updateOutputs();
      setTimeout(() => {
        userIpLabel.textContent = `IP: ${ipVal}`;
        userIpContainer.style.borderColor = '';
        userIpContainer.style.color = '';
      }, 1500);
    });
  }

  // Versao Blue: uma unica vista
  function switchTab() {
    const viewBlue = document.getElementById('view-blue');
    if (viewBlue) viewBlue.classList.remove('hidden');
  }

  // Botao da vista Blue
  const btnTabBlue = document.getElementById('btn-tab-blue');
  // Load and apply initial active tab based on defaultTab settings
  chrome.storage.local.get('defaultTab', (data) => {
    defaultTab = data.defaultTab || 'blue';
    switchTab(defaultTab);
  });

  // Settings Panel State Variables
  let defaultTab = 'blue';
  let vtEnabled = false;
  let vtApiKeys = [];
  let mbEnabled = false;
  let mbApiKeys = [];
  let abuseipdbEnabled = false;
  let abuseipdbApiKeys = [];
  
  let lastCymruReport = null;
  let lastThreatMinerReport = null;
  let lastCirclReport = null;
  let lastVtReport = null;
  let lastMbReport = null;
  let lastIpgeoReport = null;
  let lastAbuseipdbReport = null;
  let lastWhoisReport = null;
  let lastUrlscanReport = null;
  let lastQueriedHash = '';
  let lastQueriedIp = '';
  let lastQueriedDomain = '';
  let lastCacheInfo = null; // { cachedAt } quando o resultado exibido veio do cache

  const languageSelect = document.getElementById('language-select');
  if (languageSelect) {
    languageSelect.addEventListener('change', () => {
      const pref = languageSelect.value;
      if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
        chrome.storage.local.set({ uiLanguage: pref });
      }
      currentLang = resolveLang(pref);
      applyI18n();
      if (lastExtractedIocs) renderIocPanel(lastExtractedIocs, { keepBatch: true });
      renderHistoryDropdown();
      toggleReputationTriggerButtonVisibility();
      if (typeof populateFields === 'function') populateFields();
      updateOutputs();
    });
  }
  const settingsBtn = document.getElementById('settings-btn');
  const closeSettingsBtn = document.getElementById('close-settings-btn');
  const settingsPanel = document.getElementById('settings-panel');
  const saveSettingsBtn = document.getElementById('save-settings-btn');

  // VirusTotal settings elements
  const vtEnableCheckbox = document.getElementById('vt-enable');
  const vtApiKeysTextarea = document.getElementById('vt-api-keys');
  const vtConfigGroup = document.getElementById('vt-config-group');

  // MalwareBazaar settings elements
  const mbEnableCheckbox = document.getElementById('mb-enable');
  const mbApiKeysTextarea = document.getElementById('mb-api-keys');
  const mbConfigGroup = document.getElementById('mb-config-group');

  // AbuseIPDB settings elements
  const abuseipdbEnableCheckbox = document.getElementById('abuseipdb-enable');
  const abuseipdbApiKeysTextarea = document.getElementById('abuseipdb-api-keys');
  const abuseipdbConfigGroup = document.getElementById('abuseipdb-config-group');

  // Unified Reputation UI Elements
  const reputationTriggerContainer = document.getElementById('reputation-trigger-container');
  const reputationCheckBtn = document.getElementById('reputation-check-btn');
  const reputationResultContainer = document.getElementById('reputation-result-container');
  const reputationResultBody = document.getElementById('reputation-result-body');
  const reputationExportTxtBtn = document.getElementById('reputation-export-txt');
  const reputationExportPdfBtn = document.getElementById('reputation-export-pdf');
  const reputationToggleCollapseBtn = document.getElementById('reputation-toggle-collapse');
  const reputationCloseBtn = document.getElementById('reputation-close');
  const reputationError = document.getElementById('reputation-error');
  const reputationBtnText = document.getElementById('reputation-btn-text');
  const reputationTitleText = document.getElementById('reputation-title-text');
  const reputationCacheBadge = document.getElementById('reputation-cache-badge');
  const reputationRefreshBtn = document.getElementById('reputation-refresh-btn');

  const REP_TABS_BY_TYPE = {
    ip: ['ipgeo', 'abuseipdb', 'vt'],
    domain: ['whois', 'urlscan', 'vt'],
    hash: ['cymru', 'threatminer', 'circl', 'vt', 'mb']
  };
  // Assinatura do contexto: idioma e fontes configuradas. Mudou, cache nao vale
  // (HTML guardado esta no idioma antigo; fonte recem-configurada nao pode
  // ficar escondida atras de um "desativado" cacheado).
  function repCacheSignature() {
    return [currentLang, vtEnabled ? vtApiKeys.length : 0, mbEnabled ? mbApiKeys.length : 0,
      abuseipdbEnabled ? abuseipdbApiKeys.length : 0].join('|');
  }
  function formatCacheTime(cachedAt) {
    return new Date(cachedAt).toLocaleTimeString(currentLang === 'pt' ? 'pt-BR' : 'en-US',
      { hour: '2-digit', minute: '2-digit' });
  }
  function updateCacheBadge() {
    if (reputationCacheBadge) {
      if (lastCacheInfo) {
        reputationCacheBadge.textContent = t('cachedAt').replace('{time}', formatCacheTime(lastCacheInfo.cachedAt));
        reputationCacheBadge.classList.remove('hidden');
      } else {
        reputationCacheBadge.classList.add('hidden');
      }
    }
    if (reputationRefreshBtn) {
      reputationRefreshBtn.classList.toggle('hidden', !lastCacheInfo);
    }
  }
  function cacheTxtLines() {
    return lastCacheInfo ? [`${t('cacheSource').replace('{time}', new Date(lastCacheInfo.cachedAt).toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US'))}`] : [];
  }
  function cacheMetaHtml() {
    return lastCacheInfo
      ? `<div class="meta-item"><span class="meta-label">${t('sourceWord')}</span><span class="meta-value">${esc(t('cacheSource').replace('{time}', new Date(lastCacheInfo.cachedAt).toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US')))}</span></div>`
      : '';
  }
  async function readRepCacheEntry(type, indicator) {
    try {
      const data = await chrome.storage.local.get('reputationCache');
      const entry = getValidRepCacheEntry(data.reputationCache, type, indicator, Date.now(), repCacheSignature());
      if (!entry) {
        // aproveita para podar expirados
        const pruned = pruneRepCache(data.reputationCache);
        if (JSON.stringify(pruned) !== JSON.stringify(data.reputationCache || {})) {
          await chrome.storage.local.set({ reputationCache: pruned });
        }
      }
      return entry;
    } catch (err) {
      console.warn('Reputation cache read failed:', err);
      return null;
    }
  }
  function applyRepCacheEntry(type, entry) {
    const r = entry.reports || {};
    lastCymruReport = r.cymru || null;
    lastThreatMinerReport = r.threatminer || null;
    lastCirclReport = r.circl || null;
    lastVtReport = r.vt || null;
    lastMbReport = r.mb || null;
    lastIpgeoReport = r.ipgeo || null;
    lastAbuseipdbReport = r.abuseipdb || null;
    lastWhoisReport = r.whois || null;
    lastUrlscanReport = r.urlscan || null;
    for (const tab of REP_TABS_BY_TYPE[type]) {
      const div = document.getElementById('tab-content-' + tab);
      if (div && typeof entry.tabsHtml[tab] === 'string') div.innerHTML = entry.tabsHtml[tab];
    }
    if (reputationResultContainer) {
      reputationResultContainer.style.borderColor = entry.borderColor || 'var(--border-color)';
      reputationResultContainer.style.boxShadow = entry.boxShadow || '0 0 10px rgba(0, 242, 254, 0.1)';
    }
    lastCacheInfo = { cachedAt: entry.cachedAt };
    updateCacheBadge();
  }
  async function storeRepCacheEntry(type, indicator) {
    const tabsHtml = {};
    for (const tab of REP_TABS_BY_TYPE[type]) {
      const div = document.getElementById('tab-content-' + tab);
      tabsHtml[tab] = div ? div.innerHTML : '';
    }
    if (!shouldCacheRepResult(Object.values(tabsHtml))) return false;
    try {
      const data = await chrome.storage.local.get('reputationCache');
      const cache = pruneRepCache(data.reputationCache);
      cache[repCacheKey(type, indicator)] = {
        type, indicator, cachedAt: Date.now(), signature: repCacheSignature(),
        reports: {
          cymru: lastCymruReport, threatminer: lastThreatMinerReport, circl: lastCirclReport,
          vt: lastVtReport, mb: lastMbReport, ipgeo: lastIpgeoReport,
          abuseipdb: lastAbuseipdbReport, whois: lastWhoisReport, urlscan: lastUrlscanReport
        },
        tabsHtml,
        borderColor: reputationResultContainer ? reputationResultContainer.style.borderColor : '',
        boxShadow: reputationResultContainer ? reputationResultContainer.style.boxShadow : ''
      };
      await chrome.storage.local.set({ reputationCache: pruneRepCache(cache) });
      return true;
    } catch (err) {
      console.warn('Reputation cache write failed:', err);
      return false;
    }
  }

  // Estado de reputacao: limpar tudo entre consultas para nao exportar dado velho
  function resetQueriedState() {
    lastQueriedIp = '';
    lastQueriedDomain = '';
    lastQueriedHash = '';
    lastCymruReport = null;
    lastThreatMinerReport = null;
    lastCirclReport = null;
    lastVtReport = null;
    lastMbReport = null;
    lastIpgeoReport = null;
    lastAbuseipdbReport = null;
    lastWhoisReport = null;
    lastUrlscanReport = null;
    lastCacheInfo = null;
    updateCacheBadge();
  }

  // Erro de validacao numa div propria: nunca apaga as abas de resultado
  function showReputationError(title, detail) {
    if (reputationTriggerContainer) reputationTriggerContainer.classList.add('hidden');
    if (reputationResultContainer) {
      reputationResultContainer.classList.remove('hidden');
      reputationResultContainer.classList.remove('collapsed');
      reputationResultContainer.style.borderColor = 'var(--neon-pink)';
      reputationResultContainer.style.boxShadow = '0 0 12px var(--neon-pink-glow)';
    }
    const tabsBar = document.getElementById('reputation-tabs-bar');
    if (tabsBar) tabsBar.classList.add('hidden');
    if (reputationResultBody) reputationResultBody.classList.add('hidden');
    if (reputationError) {
      reputationError.classList.remove('hidden');
      reputationError.innerHTML = `
        <div class="vt-error" style="text-align:center; padding:15px 10px;">
          ${esc(title)}
          <p style="font-size:11px; color:var(--text-muted); margin-top:8px; line-height:1.4; font-weight:normal;">${esc(detail)}</p>
        </div>`;
    }
  }

  function showReputationResults() {
    if (reputationError) reputationError.classList.add('hidden');
    if (reputationResultBody) reputationResultBody.classList.remove('hidden');
  }

  // Load configuration from local storage
  async function loadSettings() {
    try {
      const data = await chrome.storage.local.get([
        'defaultTab', 'uiLanguage', 'timeRange', 'excludeMode',
        'vtEnabled', 'vtApiKeys', 
        'mbEnabled', 'mbApiKey', 'mbApiKeys',
        'abuseipdbEnabled', 'abuseipdbApiKey', 'abuseipdbApiKeys'
      ]);
      defaultTab = data.defaultTab || 'blue';
      if (selectTime && ['none', '24h', '7d', '30d'].includes(data.timeRange)) selectTime.value = data.timeRange;
      const excludeCheckbox = document.getElementById('exclude-mode');
      if (excludeCheckbox && typeof data.excludeMode === 'boolean') excludeCheckbox.checked = data.excludeMode;
      updateOutputs();
      if (languageSelect) languageSelect.value = data.uiLanguage || 'auto';
      currentLang = resolveLang(data.uiLanguage || 'auto');
      applyI18n();
      if (typeof populateFields === 'function') populateFields();
      renderHistoryDropdown();
      vtEnabled = !!data.vtEnabled;
      vtApiKeys = data.vtApiKeys || [];
      mbEnabled = !!data.mbEnabled;
      
      // Migrate / fallback MalwareBazaar keys
      if (Array.isArray(data.mbApiKeys)) {
        mbApiKeys = data.mbApiKeys;
      } else if (typeof data.mbApiKey === 'string' && data.mbApiKey) {
        mbApiKeys = [data.mbApiKey];
      } else {
        mbApiKeys = [];
      }

      abuseipdbEnabled = !!data.abuseipdbEnabled;
      
      // Migrate / fallback AbuseIPDB keys
      if (Array.isArray(data.abuseipdbApiKeys)) {
        abuseipdbApiKeys = data.abuseipdbApiKeys;
      } else if (typeof data.abuseipdbApiKey === 'string' && data.abuseipdbApiKey) {
        abuseipdbApiKeys = [data.abuseipdbApiKey];
      } else {
        abuseipdbApiKeys = [];
      }
      
      if (vtEnableCheckbox) {
        vtEnableCheckbox.checked = vtEnabled;
      }
      if (vtApiKeysTextarea) {
        vtApiKeysTextarea.value = vtApiKeys.join('\n');
      }
      if (mbEnableCheckbox) {
        mbEnableCheckbox.checked = mbEnabled;
      }
      if (mbApiKeysTextarea) {
        mbApiKeysTextarea.value = mbApiKeys.join('\n');
      }
      if (abuseipdbEnableCheckbox) {
        abuseipdbEnableCheckbox.checked = abuseipdbEnabled;
      }
      if (abuseipdbApiKeysTextarea) {
        abuseipdbApiKeysTextarea.value = abuseipdbApiKeys.join('\n');
      }
      const defaultTabSelect = document.getElementById('default-tab-select');
      if (defaultTabSelect) {
        defaultTabSelect.value = defaultTab;
      }
      updateVtConfigGroupState();
      updateMbConfigGroupState();
      updateAbuseipdbConfigGroupState();
      toggleReputationTriggerButtonVisibility();
    } catch (err) {
      console.warn('Failed to load settings:', err);
    }
  }

  function updateVtConfigGroupState() {
    if (vtConfigGroup) {
      if (vtEnabled) {
        vtConfigGroup.classList.remove('disabled');
      } else {
        vtConfigGroup.classList.add('disabled');
      }
    }
  }

  function updateMbConfigGroupState() {
    if (mbConfigGroup) {
      if (mbEnabled) {
        mbConfigGroup.classList.remove('disabled');
      } else {
        mbConfigGroup.classList.add('disabled');
      }
    }
  }

  function updateAbuseipdbConfigGroupState() {
    if (abuseipdbConfigGroup) {
      if (abuseipdbEnabled) {
        abuseipdbConfigGroup.classList.remove('disabled');
      } else {
        abuseipdbConfigGroup.classList.add('disabled');
      }
    }
  }

  // Save configurations
  if (saveSettingsBtn) {
    saveSettingsBtn.addEventListener('click', async () => {
      vtEnabled = vtEnableCheckbox ? vtEnableCheckbox.checked : false;
      const keysText = vtApiKeysTextarea ? vtApiKeysTextarea.value : '';
      vtApiKeys = keysText.split('\n').map(key => key.trim()).filter(key => key.length > 0);

      mbEnabled = mbEnableCheckbox ? mbEnableCheckbox.checked : false;
      const mbKeysText = mbApiKeysTextarea ? mbApiKeysTextarea.value : '';
      mbApiKeys = mbKeysText.split('\n').map(key => key.trim()).filter(key => key.length > 0);

      abuseipdbEnabled = abuseipdbEnableCheckbox ? abuseipdbEnableCheckbox.checked : false;
      const abuseKeysText = abuseipdbApiKeysTextarea ? abuseipdbApiKeysTextarea.value : '';
      abuseipdbApiKeys = abuseKeysText.split('\n').map(key => key.trim()).filter(key => key.length > 0);

      const defaultTabSelect = document.getElementById('default-tab-select');
      defaultTab = defaultTabSelect ? defaultTabSelect.value : 'blue';

      try {
        await chrome.storage.local.set({ 
          vtEnabled, vtApiKeys, 
          mbEnabled, mbApiKeys, 
          abuseipdbEnabled, abuseipdbApiKeys,
          defaultTab
        });
        if (settingsPanel) {
          settingsPanel.classList.add('hidden');
        }
        switchTab(defaultTab);
        toggleReputationTriggerButtonVisibility();
      } catch (err) {
        console.error('Failed to save settings:', err);
      }
    });
  }

  if (vtEnableCheckbox) {
    vtEnableCheckbox.addEventListener('change', () => {
      vtEnabled = vtEnableCheckbox.checked;
      updateVtConfigGroupState();
    });
  }

  if (mbEnableCheckbox) {
    mbEnableCheckbox.addEventListener('change', () => {
      mbEnabled = mbEnableCheckbox.checked;
      updateMbConfigGroupState();
    });
  }

  if (abuseipdbEnableCheckbox) {
    abuseipdbEnableCheckbox.addEventListener('change', () => {
      abuseipdbEnabled = abuseipdbEnableCheckbox.checked;
      updateAbuseipdbConfigGroupState();
    });
  }

  // Toggle settings overlay
  if (settingsBtn && settingsPanel) {
    settingsBtn.addEventListener('click', () => {
      settingsPanel.classList.remove('hidden');
    });
  }
  if (closeSettingsBtn && settingsPanel) {
    closeSettingsBtn.addEventListener('click', () => {
      settingsPanel.classList.add('hidden');
    });
  }


  // ---- Lote 7: onboarding (overlay dispensavel, nunca bloqueia o painel) ----
  const onboardingPanel = document.getElementById('onboarding-panel');
  const onboardingSteps = onboardingPanel
    ? [...onboardingPanel.querySelectorAll('.onboarding-step')] : [];
  const onboardingProgress = document.getElementById('onboarding-progress');
  const onboardingSkipBtn = document.getElementById('onboarding-skip-btn');
  const onboardingNextBtn = document.getElementById('onboarding-next-btn');
  const onboardingFinishBtn = document.getElementById('onboarding-finish-btn');
  const onboardingCloseBtn = document.getElementById('onboarding-close-btn');
  const showIntroBtn = document.getElementById('show-intro-btn');
  let onboardingStep = 0;

  function renderOnboardingStep() {
    onboardingStep = clampOnboardingStep(onboardingStep);
    onboardingSteps.forEach((el, i) => el.classList.toggle('hidden', i !== onboardingStep));
    if (onboardingProgress) {
      onboardingProgress.textContent = (onboardingStep + 1) + ' / ' + ONBOARDING_STEP_COUNT;
    }
    const last = onboardingStep === ONBOARDING_STEP_COUNT - 1;
    if (onboardingNextBtn) onboardingNextBtn.classList.toggle('hidden', last);
    if (onboardingFinishBtn) onboardingFinishBtn.classList.toggle('hidden', !last);
  }

  function openOnboarding() {
    if (!onboardingPanel) return;
    onboardingStep = 0;
    renderOnboardingStep();
    onboardingPanel.classList.remove('hidden');
    const focusTarget = onboardingNextBtn && !onboardingNextBtn.classList.contains('hidden')
      ? onboardingNextBtn : onboardingSkipBtn;
    if (focusTarget) focusTarget.focus();
  }

  function closeOnboarding() {
    if (onboardingPanel) onboardingPanel.classList.add('hidden');
    // Fechar/pular/concluir marca como visto; reabrir pelas configuracoes
    // nao apaga a flag (ela so volta a ser gravada como true).
    try {
      if (typeof chrome !== 'undefined' && chrome.storage && chrome.storage.local) {
        chrome.storage.local.set({ onboardingDone: true });
      }
    } catch (err) {
      console.warn('Failed to save onboarding flag:', err);
    }
    if (inputValue) inputValue.focus();
  }

  if (onboardingNextBtn) {
    onboardingNextBtn.addEventListener('click', () => {
      onboardingStep = clampOnboardingStep(onboardingStep + 1);
      renderOnboardingStep();
      const focusTarget = onboardingStep === ONBOARDING_STEP_COUNT - 1
        ? onboardingFinishBtn : onboardingNextBtn;
      if (focusTarget) focusTarget.focus();
    });
  }
  [onboardingSkipBtn, onboardingFinishBtn, onboardingCloseBtn].forEach((btn) => {
    if (btn) btn.addEventListener('click', closeOnboarding);
  });
  document.addEventListener('keydown', (e) => {
    if (e.key === 'Escape' && onboardingPanel && !onboardingPanel.classList.contains('hidden')) {
      closeOnboarding();
    }
  });
  if (showIntroBtn) {
    showIntroBtn.addEventListener('click', () => {
      if (settingsPanel) settingsPanel.classList.add('hidden');
      openOnboarding();
    });
  }

  async function maybeShowOnboarding() {
    try {
      if (typeof chrome === 'undefined' || !chrome.storage || !chrome.storage.local) return;
      const data = await chrome.storage.local.get(['onboardingDone', ...ONBOARDING_EXISTING_KEYS]);
      if (shouldShowOnboarding(data)) {
        openOnboarding();
      } else if (!data.onboardingDone) {
        // Instalacao existente: marca como visto sem mostrar nada.
        await chrome.storage.local.set({ onboardingDone: true });
      }
    } catch (err) {
      // Onboarding nunca pode travar o painel.
      console.warn('Onboarding check failed:', err);
    }
  }

  const showApiKeysCheckbox = document.getElementById('show-api-keys');
  if (showApiKeysCheckbox) {
    showApiKeysCheckbox.addEventListener('change', () => {
      document.body.classList.toggle('show-secrets', showApiKeysCheckbox.checked);
    });
  }

  const clearHistoryBtn = document.getElementById('clear-history-btn');
  if (clearHistoryBtn) {
    clearHistoryBtn.addEventListener('click', async () => {
      if (!confirm(t('clearHistoryConfirm'))) return;
      queryHistory = [];
      try {
        await chrome.storage.local.remove('queryHistory');
        renderHistoryDropdown();
      } catch (err) {
        console.error('Failed to clear history:', err);
      }
    });
  }

  const clearKeysBtn = document.getElementById('clear-keys-btn');
  if (clearKeysBtn) {
    clearKeysBtn.addEventListener('click', async () => {
      if (!confirm(t('clearKeysConfirm'))) return;
      vtApiKeys = [];
      mbApiKeys = [];
      abuseipdbApiKeys = [];
      vtEnabled = false;
      mbEnabled = false;
      abuseipdbEnabled = false;
      if (vtApiKeysTextarea) vtApiKeysTextarea.value = '';
      if (mbApiKeysTextarea) mbApiKeysTextarea.value = '';
      if (abuseipdbApiKeysTextarea) abuseipdbApiKeysTextarea.value = '';
      if (vtEnableCheckbox) vtEnableCheckbox.checked = false;
      if (mbEnableCheckbox) mbEnableCheckbox.checked = false;
      if (abuseipdbEnableCheckbox) abuseipdbEnableCheckbox.checked = false;
      updateVtConfigGroupState();
      updateMbConfigGroupState();
      updateAbuseipdbConfigGroupState();
      try {
        await chrome.storage.local.remove([
          'vtApiKeys', 'mbApiKeys', 'mbApiKey', 'abuseipdbApiKeys', 'abuseipdbApiKey'
        ]);
        await chrome.storage.local.set({ vtEnabled, mbEnabled, abuseipdbEnabled });
      } catch (err) {
        console.error('Failed to clear API keys:', err);
      }
    });
  }

  // Lote 5: limpar cache de reputacao (historico nao apaga cache e vice-versa)
  const clearRepCacheBtn = document.getElementById('clear-rep-cache-btn');
  if (clearRepCacheBtn) {
    clearRepCacheBtn.addEventListener('click', async () => {
      if (!confirm(t('clearRepCacheConfirm'))) return;
      try {
        await chrome.storage.local.remove('reputationCache');
        lastCacheInfo = null;
        updateCacheBadge();
        showAppToast(t('repCacheCleared'));
      } catch (err) {
        console.warn('Failed to clear reputation cache:', err);
      }
    });
  }

  // Lote 5: exportar/importar configuracoes. Historico e cache nunca entram
  // no arquivo; chaves so com o botao proprio + confirmacao de segredo.
  function collectSettingsForExport() {
    const defaultTabSelect = document.getElementById('default-tab-select');
    const excludeCheckbox = document.getElementById('exclude-mode');
    return {
      uiLanguage: languageSelect ? languageSelect.value : 'auto',
      siemVisibility: { ...siemVisibility },
      cardCollapseStates: { ...cardCollapseStates },
      defaultTab: defaultTabSelect ? defaultTabSelect.value : 'blue',
      timeRange: selectTime ? selectTime.value : 'none',
      excludeMode: excludeCheckbox ? excludeCheckbox.checked : false,
      vtEnabled: vtEnableCheckbox ? vtEnableCheckbox.checked : vtEnabled,
      mbEnabled: mbEnableCheckbox ? mbEnableCheckbox.checked : mbEnabled,
      abuseipdbEnabled: abuseipdbEnableCheckbox ? abuseipdbEnableCheckbox.checked : abuseipdbEnabled
    };
  }
  function collectKeysForExport() {
    const parse = (ta) => (ta ? ta.value.split('\n').map(k => k.trim()).filter(k => k.length > 0) : []);
    return { vt: parse(vtApiKeysTextarea), mb: parse(mbApiKeysTextarea), abuseipdb: parse(abuseipdbApiKeysTextarea) };
  }
  function downloadConfig(includeKeys) {
    const payload = buildConfigExport(
      collectSettingsForExport(),
      includeKeys ? collectKeysForExport() : null,
      includeKeys
    );
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'siemtool-config.json';
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
    showAppToast(t(includeKeys ? 'settingsExportedWithKeys' : 'settingsExported'));
  }
  const exportSettingsBtn = document.getElementById('export-settings-btn');
  if (exportSettingsBtn) {
    exportSettingsBtn.addEventListener('click', () => downloadConfig(false));
  }
  const exportSettingsKeysBtn = document.getElementById('export-settings-keys-btn');
  if (exportSettingsKeysBtn) {
    exportSettingsKeysBtn.addEventListener('click', () => {
      if (!confirm(t('exportKeysConfirm'))) return;
      downloadConfig(true);
    });
  }

  const importSettingsBtn = document.getElementById('import-settings-btn');
  const importSettingsFile = document.getElementById('import-settings-file');
  if (importSettingsBtn && importSettingsFile) {
    importSettingsBtn.addEventListener('click', () => importSettingsFile.click());
    importSettingsFile.addEventListener('change', async () => {
      const file = importSettingsFile.files && importSettingsFile.files[0];
      importSettingsFile.value = '';
      if (!file) return;
      let parsed;
      try {
        parsed = JSON.parse(await file.text());
      } catch (err) {
        showAppToast(t('importInvalid'));
        return;
      }
      const validated = validateConfigImport(parsed);
      if (!validated.ok) {
        showAppToast(t('importInvalid'));
        return;
      }
      const hasKeys = validated.apiKeys && Object.keys(validated.apiKeys).length > 0;
      if (!confirm(t(hasKeys ? 'importConfirmWithKeys' : 'importConfirm'))) return;
      try {
        const s = validated.settings;
        const toStore = {};
        if (s.uiLanguage !== undefined) toStore.uiLanguage = s.uiLanguage;
        if (s.siemVisibility !== undefined) toStore.siemVisibility = { ...siemVisibility, ...s.siemVisibility };
        if (s.cardCollapseStates !== undefined) toStore.cardCollapseStates = { ...cardCollapseStates, ...s.cardCollapseStates };
        if (s.defaultTab !== undefined) {
          // Na Blue nao existe aba Red: importa como blue.
          toStore.defaultTab = document.getElementById('default-tab-select') ? s.defaultTab : 'blue';
        }
        if (s.timeRange !== undefined) toStore.timeRange = s.timeRange;
        if (s.excludeMode !== undefined) toStore.excludeMode = s.excludeMode;
        if (s.vtEnabled !== undefined) toStore.vtEnabled = s.vtEnabled;
        if (s.mbEnabled !== undefined) toStore.mbEnabled = s.mbEnabled;
        if (s.abuseipdbEnabled !== undefined) toStore.abuseipdbEnabled = s.abuseipdbEnabled;
        if (validated.apiKeys) {
          if (validated.apiKeys.vt !== undefined) toStore.vtApiKeys = validated.apiKeys.vt;
          if (validated.apiKeys.mb !== undefined) toStore.mbApiKeys = validated.apiKeys.mb;
          if (validated.apiKeys.abuseipdb !== undefined) toStore.abuseipdbApiKeys = validated.apiKeys.abuseipdb;
        }
        await chrome.storage.local.set(toStore);
        // Aplica sem fechar o painel: visibilidade/colapso dos cards na hora,
        // resto via loadSettings (idioma, chaves mascaradas, periodo, negacao).
        if (toStore.siemVisibility) {
          siemVisibility = toStore.siemVisibility;
          for (const siem of siems) {
            const checkbox = document.getElementById('show-' + siem);
            const card = document.getElementById('card-' + siem);
            if (checkbox) checkbox.checked = !!siemVisibility[siem];
            if (card) card.style.display = siemVisibility[siem] ? '' : 'none';
          }
        }
        if (toStore.cardCollapseStates) {
          cardCollapseStates = toStore.cardCollapseStates;
          document.querySelectorAll('.card').forEach(card => {
            card.classList.toggle('collapsed', !!cardCollapseStates[card.getAttribute('data-siem')]);
          });
        }
        if (showApiKeysCheckbox) {
          showApiKeysCheckbox.checked = false;
          document.body.classList.remove('show-secrets');
        }
        await loadSettings();
        switchTab(defaultTab);
        updateOutputs();
        showAppToast(t('settingsImported'));
      } catch (err) {
        console.warn('Settings import failed:', err);
        showAppToast(t('importFailed'));
      }
    });
  }

  // Helper to check if reputation check button should be displayed
  function toggleReputationTriggerButtonVisibility() {
    if (!reputationTriggerContainer) return;
    const value = inputValue.value.trim();
    const field = selectField.value;

    const singleVal = value.split(',')[0].trim();
    const isHashField = field === 'file_hash';
    const isIpField = field === 'source_ip' || field === 'destination_ip';
    const isDomainField = field === 'domain_name';

    if (singleVal && (isHashField || isIpField || isDomainField)) {
      reputationTriggerContainer.classList.remove('hidden');
      if (reputationBtnText) {
        if (isHashField) {
          reputationBtnText.textContent = t('checkHash');
        } else if (isIpField) {
          reputationBtnText.textContent = t('checkIp');
        } else {
          reputationBtnText.textContent = t('checkDomain');
        }
      }
    } else {
      reputationTriggerContainer.classList.add('hidden');
      if (reputationResultContainer) {
        reputationResultContainer.classList.add('hidden');
      }
    }
  }

  // Hook into fields changes
  inputValue.addEventListener('input', toggleReputationTriggerButtonVisibility);
  selectField.addEventListener('change', toggleReputationTriggerButtonVisibility);

  // Close reputation result block
  if (reputationCloseBtn && reputationResultContainer) {
    reputationCloseBtn.addEventListener('click', () => {
      reputationResultContainer.classList.add('hidden');
      if (reputationTriggerContainer) reputationTriggerContainer.classList.remove('hidden');
    });
  }

  // Toggle reputation result collapse state
  if (reputationToggleCollapseBtn && reputationResultContainer) {
    reputationToggleCollapseBtn.addEventListener('click', () => {
      reputationResultContainer.classList.toggle('collapsed');
    });
  }

  // Helper size formatter
  function formatBytes(bytes) {
    if (bytes === undefined || bytes === null || isNaN(bytes)) return t('unknown');
    if (bytes === 0) return '0 Bytes';
    const k = 1024;
    const sizes = ['Bytes', 'KB', 'MB', 'GB'];
    const i = Math.floor(Math.log(bytes) / Math.log(k));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(2)) + ' ' + sizes[i];
  }

  // Bind Tabs Click Navigation
  document.querySelectorAll('.hash-tab').forEach(tabBtn => {
    tabBtn.addEventListener('click', () => {
      document.querySelectorAll('.hash-tab').forEach(btn => btn.classList.remove('active'));
      tabBtn.classList.add('active');

      const targetTab = tabBtn.getAttribute('data-hash-tab');
      document.querySelectorAll('.tab-content').forEach(content => content.classList.add('hidden'));
      const activeContent = document.getElementById(`tab-content-${targetTab}`);
      if (activeContent) {
        activeContent.classList.remove('hidden');
      }
    });
  });

  // Export TXT handler
  if (reputationExportTxtBtn) {
    reputationExportTxtBtn.addEventListener('click', () => {
      if (lastQueriedIp) {
        const lines = [
          "==================================================",
          t('txtIpTitle'),
          "==================================================",
          `${t('generatedAt')}: ${new Date().toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US')}`,
          ...cacheTxtLines(),
          `${t('analyzedIp')}: ${lastQueriedIp}`,
          ""
        ];

        // 1. Geolocalização
        lines.push("--------------------------------------------------");
        lines.push(t('geoSectionTxt'));
        if (lastIpgeoReport) {
          lines.push(`  ${t('country')}: ${lastIpgeoReport.countryName || t('unknown')} (${lastIpgeoReport.countryCode || ''})`);
          lines.push(`  ${t('region')}: ${lastIpgeoReport.regionName || t('unknown')}`);
          lines.push(`  ${t('city')}: ${lastIpgeoReport.cityName || t('unknown')}`);
          lines.push(`  ${t('isp')}: ${lastIpgeoReport.asnOrganization || t('unknown')}`);
          lines.push(`  ASN: AS${lastIpgeoReport.asn || 'N/A'}`);
          lines.push(`  ${t('proxyDetected')}: ${lastIpgeoReport.isProxy == null ? t('proxyUnknown') : (lastIpgeoReport.isProxy ? t('yes') : t('no'))}`);
        } else {
          lines.push('  ' + t('noDataNotChecked'));
        }

        // 2. AbuseIPDB
        lines.push("");
        lines.push("--------------------------------------------------");
        lines.push("2. ABUSEIPDB:");
        if (lastAbuseipdbReport && lastAbuseipdbReport.data) {
          const info = lastAbuseipdbReport.data;
          lines.push(`  ${t('abuseScore')}: ${info.abuseConfidenceScore}%`);
          lines.push(`  ${t('totalReports')}: ${info.totalReports || 0}`);
          lines.push(`  ${t('lastReportLower')}: ${info.lastReportedAt ? new Date(info.lastReportedAt).toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US') : t('never')}`);
          lines.push(`  ${t('usageCategory')}: ${info.usageType || 'N/A'}`);
        } else {
          lines.push('  ' + t('noDataDisabled'));
        }

        // 3. VirusTotal
        lines.push("");
        lines.push("--------------------------------------------------");
        lines.push(t('vtIpSectionTxt'));
        if (lastVtReport) {
          const attr = lastVtReport.attributes || {};
          const stats = attr.last_analysis_stats || {};
          lines.push(`  ${t('verdict')}: ${t('maliciousPl')}: ${stats.malicious || 0} | ${t('suspiciousPl')}: ${stats.suspicious || 0} | ${t('harmlessPl')}: ${stats.harmless || 0}`);
          lines.push(`  AS Owner: ${attr.as_owner || 'N/A'}`);
          lines.push(`  ASN: AS${attr.asn || 'N/A'}`);
        } else {
          lines.push('  ' + t('noDataDisabled'));
        }
        lines.push("==================================================");

        const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `${t('reportFile')}_IP_${lastQueriedIp}.txt`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
      }
      else if (lastQueriedDomain) {
        const lines = [
          "==================================================",
          t('txtDomainTitle'),
          "==================================================",
          `${t('generatedAt')}: ${new Date().toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US')}`,
          ...cacheTxtLines(),
          `${t('analyzedDomain')}: ${lastQueriedDomain}`,
          ""
        ];

        // 1. WHOIS/RDAP
        lines.push("--------------------------------------------------");
        lines.push("1. WHOIS / RDAP (Who-Dat):");
        if (lastWhoisReport) {
          if (!lastWhoisReport.isRegistered) {
            lines.push('  Status: ' + t('notRegisteredStatus'));
          } else {
            lines.push(`  ${t('domainAge')}: ${lastWhoisReport.dates?.created ? calculateDomainAge(lastWhoisReport.dates.created) : 'N/A'}`);
            lines.push(`  ${t('registrar')}: ${lastWhoisReport.registrar?.name || t('unknown')}`);
            lines.push(`  ${t('creation')}: ${lastWhoisReport.dates?.created ? new Date(lastWhoisReport.dates.created).toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US') : 'N/A'}`);
            lines.push(`  ${t('expiration')}: ${lastWhoisReport.dates?.expires ? new Date(lastWhoisReport.dates.expires).toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US') : 'N/A'}`);
            lines.push(`  ${t('dnsServers')}: ${lastWhoisReport.nameservers ? lastWhoisReport.nameservers.map(ns => ns.name).join(', ') : 'N/A'}`);
          }
        } else {
          lines.push('  ' + t('noDataNotChecked'));
        }

        // 2. urlscan.io
        lines.push("");
        lines.push("--------------------------------------------------");
        lines.push("2. URLSCAN.IO:");
        if (lastUrlscanReport) {
          const task = lastUrlscanReport.task || {};
          const page = lastUrlscanReport.page || {};
          const stats = lastUrlscanReport.stats || {};
          lines.push(`  ${t('pageTitle')}: ${page.title || t('noTitle')}`);
          lines.push(`  ${t('serverIp')}: ${page.ip || 'N/A'}`);
          lines.push(`  ASN: ${page.asnname || 'N/A'} (AS${page.asn || 'N/A'})`);
          lines.push(`  ${t('webServer')}: ${page.server || 'N/A'}`);
          lines.push(`  ${t('country')}: ${page.country || 'N/A'}`);
          lines.push(`  ${t('totalRequests')}: ${stats.requests || 0}`);
          lines.push(`  ${t('reportLink')}: https://urlscan.io/result/${task.uuid}/`);
        } else {
          lines.push('  ' + t('noDataNotFound'));
        }

        // 3. VirusTotal
        lines.push("");
        lines.push("--------------------------------------------------");
        lines.push(t('vtDomainSectionTxt'));
        if (lastVtReport) {
          const attr = lastVtReport.attributes || {};
          const stats = attr.last_analysis_stats || {};
          lines.push(`  ${t('verdict')}: ${t('maliciousPl')}: ${stats.malicious || 0} | ${t('suspiciousPl')}: ${stats.suspicious || 0} | ${t('harmlessPl')}: ${stats.harmless || 0}`);
          lines.push(`  ${t('registrar')}: ${attr.registrar || 'N/A'}`);
          lines.push(`  ${t('reputationVotes')}: ${attr.reputation || 0}`);
        } else {
          lines.push('  ' + t('noDataDisabled'));
        }
        lines.push("================================================--");

        const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `${t('reportFile')}_${t('domainFile')}_${lastQueriedDomain}.txt`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
      }
      else if (lastQueriedHash) {
        const lines = [
          "==================================================",
          t('txtHashTitle'),
          "==================================================",
          `${t('generatedAt')}: ${new Date().toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US')}`,
          ...cacheTxtLines(),
          `${t('analyzedHash')}: ${lastQueriedHash}`,
          ""
        ];

        // 1. Team Cymru MHR
        lines.push("--------------------------------------------------");
        lines.push("1. TEAM CYMRU MHR:");
        if (lastCymruReport) {
          const answers = lastCymruReport.Answer;
          if (!answers || answers.length === 0) {
            lines.push('  Status: ' + t('notListedBase'));
          } else {
            let txtRecord = answers[0].data;
            if (txtRecord.startsWith('"') && txtRecord.endsWith('"')) {
              txtRecord = txtRecord.slice(1, -1);
            }
            const parts = txtRecord.split(' ');
            const timestamp = parts[0] ? parseInt(parts[0], 10) : null;
            const pct = parts[1] ? parseInt(parts[1], 10) : 0;
            const timeStr = timestamp ? new Date(timestamp * 1000).toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US') : 'N/A';
            lines.push(`  Status: ${t('malicious')} (${pct}% ${t('detectionWord')})`);
            lines.push(`  ${t('lastUpdate')}: ${timeStr}`);
          }
        } else {
          lines.push('  ' + t('noDataNotChecked'));
        }

        // 2. ThreatMiner
        lines.push("");
        lines.push("--------------------------------------------------");
        lines.push("2. THREATMINER METADATA:");
        if (lastThreatMinerReport && lastThreatMinerReport.status_code === "200" && lastThreatMinerReport.results?.length > 0) {
          const info = lastThreatMinerReport.results[0];
          lines.push(`  ${t('fileWord')}: ${info.filename || t('unknown')}`);
          lines.push(`  ${t('size')}: ${info.file_size ? formatBytes(parseInt(info.file_size, 10)) : t('unknown')}`);
          lines.push(`  ${t('typeWord')}: ${info.file_type || t('unknown')}`);
          lines.push(`  ${t('firstSeen')}: ${info.first_seen || 'N/A'}`);
          lines.push(`  ${t('lastSeen')}: ${info.last_seen || 'N/A'}`);
        } else {
          lines.push('  ' + t('noDataNotFound'));
        }

        // 3. CIRCL Hashlookup
        lines.push("");
        lines.push("--------------------------------------------------");
        lines.push("3. CIRCL HASHLOOKUP:");
        if (lastCirclReport) {
          const trust = lastCirclReport['hashlookup:trust'] !== undefined ? lastCirclReport['hashlookup:trust'] : 'N/A';
          const malicious = lastCirclReport['KnownMalicious'] || t('noWord');
          lines.push(`  ${t('trustLevel')}: ${trust}%`);
          lines.push(`  ${t('knownMalicious')}: ${malicious}`);
        } else {
          lines.push('  ' + t('noDataNotFound'));
        }

        // 4. VirusTotal
        lines.push("");
        lines.push("--------------------------------------------------");
        lines.push("4. VIRUSTOTAL:");
        if (lastVtReport) {
          const attr = lastVtReport.attributes || {};
          const stats = attr.last_analysis_stats || {};
          const meaningfulName = attr.meaningful_name || attr.names?.[0] || t('unknown');
          lines.push(`  ${t('fileWord')}: ${meaningfulName}`);
          lines.push(`  ${t('size')}: ${formatBytes(attr.size)}`);
          lines.push(`  ${t('verdict')}: ${t('maliciousPl')}: ${stats.malicious || 0} | ${t('suspiciousPl')}: ${stats.suspicious || 0} | ${t('harmlessPl')}: ${stats.harmless || 0}`);
          lines.push(`  ${t('reputationVotes')}: ${attr.reputation || 0}`);
        } else {
          lines.push('  ' + t('noDataDisabled'));
        }

        // 5. MalwareBazaar
        lines.push("");
        lines.push("--------------------------------------------------");
        lines.push("5. MALWAREBAZAAR (ABUSE.CH):");
        if (lastMbReport && lastMbReport.query_status === 'ok' && lastMbReport.data?.length > 0) {
          const info = lastMbReport.data[0];
          lines.push(`  ${t('signature')}: ${info.signature || 'N/A'}`);
          lines.push(`  ${t('fileWord')}: ${info.file_name || t('unknown')}`);
          lines.push(`  ${t('size')}: ${info.file_size ? formatBytes(info.file_size) : t('unknown')}`);
          lines.push(`  ${t('typeWord')}: ${info.file_type || t('unknown')}`);
          lines.push(`  ${t('originCountry')}: ${info.origin_country || t('unknown')}`);
          lines.push(`  Tags: ${info.tags ? info.tags.join(', ') : 'N/A'}`);
        } else {
          lines.push('  ' + t('noDataDisabled'));
        }

        lines.push("==================================================");

        const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = `${t('reportFile')}_${t('reputationFile')}_${lastQueriedHash.substring(0, 8)}.txt`;
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
      }
    });
  }

  // Export PDF handler using window.print()
  if (reputationExportPdfBtn) {
    reputationExportPdfBtn.addEventListener('click', () => {
      if (lastQueriedIp) {
        const printWindow = window.open('', '_blank');
        if (!printWindow) {
          alert(t('popupBlocked'));
          return;
        }

        // Geolocation Section
        let geoHtml = `<p style="color:#8b899c; font-style:italic;">${t('noDataNotChecked')}</p>`;
        if (lastIpgeoReport) {
          geoHtml = `
            <div class="meta-item"><span class="meta-label">${t('country')}</span><span class="meta-value">${esc(lastIpgeoReport.countryName || t('unknown'))} (${esc(lastIpgeoReport.countryCode || '')})</span></div>
            <div class="meta-item"><span class="meta-label">${t('regionState')}</span><span class="meta-value">${esc(lastIpgeoReport.regionName || t('unknown'))}</span></div>
            <div class="meta-item"><span class="meta-label">${t('city')}</span><span class="meta-value">${esc(lastIpgeoReport.cityName || t('unknown'))}</span></div>
            <div class="meta-item"><span class="meta-label">${t('isp')}</span><span class="meta-value">${esc(lastIpgeoReport.asnOrganization || t('unknown'))}</span></div>
            <div class="meta-item"><span class="meta-label">ASN</span><span class="meta-value">AS${esc(lastIpgeoReport.asn || 'N/A')}</span></div>
            <div class="meta-item"><span class="meta-label">${t('proxyDetected')}</span><span class="meta-value" style="color:${lastIpgeoReport.isProxy == null ? '#8b899c' : (lastIpgeoReport.isProxy ? '#ff007f' : '#39ff14')}; font-weight:bold;">${lastIpgeoReport.isProxy == null ? t('proxyUnknown') : (lastIpgeoReport.isProxy ? t('yes') : t('no'))}</span></div>
          `;
        }

        // AbuseIPDB Section
        let abuseHtml = `<p style="color:#8b899c; font-style:italic;">${t('noDataDisabled')}</p>`;
        if (lastAbuseipdbReport && lastAbuseipdbReport.data) {
          const info = lastAbuseipdbReport.data;
          abuseHtml = `
            <p><strong style="color:${info.abuseConfidenceScore >= 50 ? '#ff007f' : '#39ff14'};">${t('abuseScore')}: ${esc(info.abuseConfidenceScore)}%</strong></p>
            <div class="meta-item"><span class="meta-label">${t('totalReports')}</span><span class="meta-value">${esc(info.totalReports || 0)}</span></div>
            <div class="meta-item"><span class="meta-label">${t('lastReport')}</span><span class="meta-value">${info.lastReportedAt ? new Date(info.lastReportedAt).toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US') : t('never')}</span></div>
            <div class="meta-item"><span class="meta-label">${t('usageCategory')}</span><span class="meta-value">${esc(info.usageType || 'N/A')}</span></div>
          `;
        }

        // VirusTotal IP Section
        let vtHtml = `<p style="color:#8b899c; font-style:italic;">${t('noDataDisabled')}</p>`;
        if (lastVtReport) {
          const attr = lastVtReport.attributes || {};
          const stats = attr.last_analysis_stats || {};
          const totalAnalyses = (stats.malicious || 0) + (stats.suspicious || 0) + (stats.harmless || 0) + (stats.undetected || 0);
          vtHtml = `
            <p><strong style="color:${stats.malicious > 0 ? '#ff007f' : '#39ff14'};">${stats.malicious > 0 ? t('malicious') : t('noDetection')}</strong> (${esc(stats.malicious || 0)}/${esc(totalAnalyses)} engines)</p>
            <div class="meta-item"><span class="meta-label">AS Owner</span><span class="meta-value">${esc(attr.as_owner || 'N/A')}</span></div>
            <div class="meta-item"><span class="meta-label">ASN</span><span class="meta-value">AS${esc(attr.asn || 'N/A')}</span></div>
            <div class="meta-item"><span class="meta-label">${t('registrationCountry')}</span><span class="meta-value">${esc(attr.country || 'N/A')}</span></div>
          `;
        }

        printWindow.document.write(`
          <!DOCTYPE html>
          <html>
          <head>
            <title>${t('ipReportTitle')}</title>
            <style>
              body {
                background-color: #0b0712;
                color: #e2e1e9;
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
                padding: 24px;
                margin: 0;
              }
              .container {
                border: 1px solid rgba(0, 242, 254, 0.2);
                border-radius: 8px;
                padding: 24px;
                background: rgba(22, 17, 34, 0.75);
                box-shadow: 0 0 20px rgba(0, 242, 254, 0.15);
                max-width: 650px;
                margin: 0 auto;
              }
              h1 { font-size: 20px; color: #00f2fe; margin-top: 0; border-bottom: 1px solid rgba(0, 242, 254, 0.2); padding-bottom: 12px; text-transform: uppercase; letter-spacing: 0.5px; }
              h2 { font-size: 13px; color: #ff007f; margin: 18px 0 8px 0; border-bottom: 1px solid rgba(255, 0, 127, 0.2); padding-bottom: 4px; text-transform: uppercase; letter-spacing: 0.5px; }
              .meta-item { display: flex; justify-content: space-between; font-size: 11px; padding: 4px 0; border-bottom: 1px solid rgba(255,255,255,0.03); }
              .meta-label { color: #8b899c; font-weight: bold; }
              .meta-value { font-family: monospace; }
              @media print {
                body { background-color: #fff; color: #000; }
                .container { border: 1px solid #ccc; box-shadow: none; background: none; max-width: 100%; }
                h1 { color: #000; border-bottom: 1px solid #000; }
                h2 { color: #000; border-bottom: 1px solid #000; }
                .meta-item { border-bottom: 1px solid #ddd; }
                .meta-label { color: #555; }
              }
            </style>
          </head>
          <body>
            <div class="container">
              <h1>${t('ipReportTitle')}</h1>
              <div class="meta-item"><span class="meta-label">${t('queryDate')}</span><span class="meta-value">${new Date().toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US')}</span></div>${cacheMetaHtml()}
              <div class="meta-item"><span class="meta-label">${t('analyzedIp')}</span><span class="meta-value">${esc(lastQueriedIp)}</span></div>
              
              <h2>${t('geoSection')}</h2>
              ${geoHtml}
              
              <h2>${t('abuseSection')}</h2>
              ${abuseHtml}
              
              <h2>${t('vtVerdictsSection')}</h2>
              ${vtHtml}
            </div>
          </body>
          </html>
        `);
        printWindow.document.close();
        setTimeout(() => {
          printWindow.print();
          printWindow.close();
        }, 300);
      }
      else if (lastQueriedDomain) {
        const printWindow = window.open('', '_blank');
        if (!printWindow) {
          alert(t('popupBlocked'));
          return;
        }

        // WHOIS Section
        let whoisHtml = `<p style="color:#8b899c; font-style:italic;">${t('noDataNotChecked')}</p>`;
        if (lastWhoisReport) {
          if (!lastWhoisReport.isRegistered) {
            whoisHtml = `<p><strong style="color:#00f2fe;">${t('notRegistered')}</strong></p>`;
          } else {
            const isNew = lastWhoisReport.dates?.created && (new Date() - new Date(lastWhoisReport.dates.created)) < (30 * 24 * 60 * 60 * 1000);
            whoisHtml = `
              <p><strong style="color:${isNew ? '#ffc107' : '#39ff14'};">${t('domainAge')}: ${lastWhoisReport.dates?.created ? calculateDomainAge(lastWhoisReport.dates.created) : 'N/A'}</strong></p>
              <div class="meta-item"><span class="meta-label">${t('registrar')}</span><span class="meta-value">${esc(lastWhoisReport.registrar?.name || t('unknown'))}</span></div>
              <div class="meta-item"><span class="meta-label">${t('creation')}</span><span class="meta-value">${lastWhoisReport.dates?.created ? new Date(lastWhoisReport.dates.created).toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US') : 'N/A'}</span></div>
              <div class="meta-item"><span class="meta-label">${t('expiration')}</span><span class="meta-value">${lastWhoisReport.dates?.expires ? new Date(lastWhoisReport.dates.expires).toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US') : 'N/A'}</span></div>
              <div class="meta-item"><span class="meta-label">DNS Servers</span><span class="meta-value">${esc(lastWhoisReport.nameservers ? lastWhoisReport.nameservers.map(ns => ns.name).join(', ') : 'N/A')}</span></div>
            `;
          }
        }

        // urlscan.io Section
        let urlscanHtml = `<p style="color:#8b899c; font-style:italic;">${t('noDataNotChecked')}</p>`;
        if (lastUrlscanReport) {
          const task = lastUrlscanReport.task || {};
          const page = lastUrlscanReport.page || {};
          const stats = lastUrlscanReport.stats || {};
          const screenshotUrl = /^https:\/\/urlscan\.io\//.test(lastUrlscanReport.screenshot || '') ? lastUrlscanReport.screenshot : '';
          urlscanHtml = `
            <div class="meta-item"><span class="meta-label">${t('pageTitle')}</span><span class="meta-value">${esc(page.title || t('noTitle'))}</span></div>
            <div class="meta-item"><span class="meta-label">${t('serverIp')}</span><span class="meta-value">${esc(page.ip || 'N/A')}</span></div>
            <div class="meta-item"><span class="meta-label">${t('providerAsn')}</span><span class="meta-value">${esc(page.asnname || 'N/A')}</span></div>
            <div class="meta-item"><span class="meta-label">${t('webServer')}</span><span class="meta-value">${esc(page.server || 'N/A')}</span></div>
            <div class="meta-item"><span class="meta-label">${t('country')}</span><span class="meta-value">${esc(page.country || 'N/A')}</span></div>
            <div class="meta-item"><span class="meta-label">${t('requests')}</span><span class="meta-value">${esc(stats.requests || 0)}</span></div>
            <div class="meta-item"><span class="meta-label">${t('reportLink')}</span><span class="meta-value"><a href="https://urlscan.io/result/${encodeURIComponent(task.uuid || '')}/" target="_blank" rel="noopener noreferrer" style="color:#00f2fe; text-decoration:none;">https://urlscan.io/result/${esc(task.uuid)}/</a></span></div>
            ${screenshotUrl ? `
              <div style="margin-top:12px; border:1px solid rgba(255,255,255,0.1); border-radius:6px; overflow:hidden; background:#000; text-align:center; max-height:220px;">
                <img src="${esc(screenshotUrl)}" alt="Preview" style="max-width:100%; height:auto; max-height:220px; object-fit:contain;">
              </div>
            ` : ''}
          `;
        }

        // VirusTotal Domain Section
        let vtHtml = `<p style="color:#8b899c; font-style:italic;">${t('noDataDisabled')}</p>`;
        if (lastVtReport) {
          const attr = lastVtReport.attributes || {};
          const stats = attr.last_analysis_stats || {};
          const totalAnalyses = (stats.malicious || 0) + (stats.suspicious || 0) + (stats.harmless || 0) + (stats.undetected || 0);
          vtHtml = `
            <p><strong style="color:${stats.malicious > 0 ? '#ff007f' : '#39ff14'};">${stats.malicious > 0 ? t('malicious') : t('noDetection')}</strong> (${esc(stats.malicious || 0)}/${esc(totalAnalyses)} engines)</p>
            <div class="meta-item"><span class="meta-label">Registrar</span><span class="meta-value">${esc(attr.registrar || 'N/A')}</span></div>
            <div class="meta-item"><span class="meta-label">${t('reputationVotes')}</span><span class="meta-value">${esc(attr.reputation || 0)}</span></div>
          `;
        }

        printWindow.document.write(`
          <!DOCTYPE html>
          <html>
          <head>
            <title>${t('domainReportTitle')}</title>
            <style>
              body {
                background-color: #0b0712;
                color: #e2e1e9;
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
                padding: 24px;
                margin: 0;
              }
              .container {
                border: 1px solid rgba(0, 242, 254, 0.2);
                border-radius: 8px;
                padding: 24px;
                background: rgba(22, 17, 34, 0.75);
                box-shadow: 0 0 20px rgba(0, 242, 254, 0.15);
                max-width: 650px;
                margin: 0 auto;
              }
              h1 { font-size: 20px; color: #00f2fe; margin-top: 0; border-bottom: 1px solid rgba(0, 242, 254, 0.2); padding-bottom: 12px; text-transform: uppercase; letter-spacing: 0.5px; }
              h2 { font-size: 13px; color: #ff007f; margin: 18px 0 8px 0; border-bottom: 1px solid rgba(255, 0, 127, 0.2); padding-bottom: 4px; text-transform: uppercase; letter-spacing: 0.5px; }
              .meta-item { display: flex; justify-content: space-between; font-size: 11px; padding: 4px 0; border-bottom: 1px solid rgba(255,255,255,0.03); }
              .meta-label { color: #8b899c; font-weight: bold; }
              .meta-value { font-family: monospace; }
              @media print {
                body { background-color: #fff; color: #000; }
                .container { border: 1px solid #ccc; box-shadow: none; background: none; max-width: 100%; }
                h1 { color: #000; border-bottom: 1px solid #000; }
                h2 { color: #000; border-bottom: 1px solid #000; }
                .meta-item { border-bottom: 1px solid #ddd; }
                .meta-label { color: #555; }
              }
            </style>
          </head>
          <body>
            <div class="container">
              <h1>${t('domainReportTitle')}</h1>
              <div class="meta-item"><span class="meta-label">${t('queryDate')}</span><span class="meta-value">${new Date().toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US')}</span></div>${cacheMetaHtml()}
              <div class="meta-item"><span class="meta-label">${t('analyzedDomain')}</span><span class="meta-value">${esc(lastQueriedDomain)}</span></div>
              
              <h2>${t('whoisSection')}</h2>
              ${whoisHtml}
              
              <h2>${t('urlscanSection')}</h2>
              ${urlscanHtml}
              
              <h2>${t('vtVerdictsSection')}</h2>
              ${vtHtml}
            </div>
          </body>
          </html>
        `);
        printWindow.document.close();
        setTimeout(() => {
          printWindow.print();
          printWindow.close();
        }, 300);
      }
      else if (lastQueriedHash) {
        const printWindow = window.open('', '_blank');
        if (!printWindow) {
          alert(t('popupBlocked'));
          return;
        }

        // Cymru Section
        let cymruHtml = `<p style="color:#8b899c; font-style:italic;">${t('noDataNotChecked')}</p>`;
        if (lastCymruReport) {
          const answers = lastCymruReport.Answer;
          if (!answers || answers.length === 0) {
            cymruHtml = `<p><strong style="color:#39ff14;">${t('notListedBase')}</strong> (Status NXDOMAIN)</p>`;
          } else {
            let txtRecord = answers[0].data;
            if (txtRecord.startsWith('"') && txtRecord.endsWith('"')) {
              txtRecord = txtRecord.slice(1, -1);
            }
            const parts = txtRecord.split(' ');
            const timestamp = parts[0] ? parseInt(parts[0], 10) : null;
            const pct = parts[1] ? parseInt(parts[1], 10) : 0;
            const timeStr = timestamp ? new Date(timestamp * 1000).toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US') : 'N/A';
            cymruHtml = `
              <p><strong style="color:${pct > 0 ? '#ff007f' : '#39ff14'};">${pct > 0 ? t('malicious') : t('noDetection')}</strong> (${esc(pct)}% ${t('detectionPct')})</p>
              <div class="meta-item"><span class="meta-label">${t('lastDetection')}</span><span class="meta-value">${esc(timeStr)}</span></div>
            `;
          }
        }

        // ThreatMiner Section
        let threatMinerHtml = `<p style="color:#8b899c; font-style:italic;">${t('noDataNotFound')}</p>`;
        if (lastThreatMinerReport && lastThreatMinerReport.status_code === "200" && lastThreatMinerReport.results?.length > 0) {
          const info = lastThreatMinerReport.results[0];
          threatMinerHtml = `
            <div class="meta-item"><span class="meta-label">${t('fileWord')}</span><span class="meta-value">${esc(info.filename || t('unknown'))}</span></div>
            <div class="meta-item"><span class="meta-label">${t('size')}</span><span class="meta-value">${info.file_size ? formatBytes(parseInt(info.file_size, 10)) : t('unknown')}</span></div>
            <div class="meta-item"><span class="meta-label">${t('typeWord')}</span><span class="meta-value">${esc(info.file_type || t('unknown'))}</span></div>
            <div class="meta-item"><span class="meta-label">${t('firstSeen')}</span><span class="meta-value">${esc(info.first_seen || 'N/A')}</span></div>
            <div class="meta-item"><span class="meta-label">${t('lastSeen')}</span><span class="meta-value">${esc(info.last_seen || 'N/A')}</span></div>
          `;
        }

        // CIRCL Section
        let circlHtml = `<p style="color:#8b899c; font-style:italic;">${t('noDataNotFound')}</p>`;
        if (lastCirclReport) {
          const trust = lastCirclReport['hashlookup:trust'] !== undefined ? lastCirclReport['hashlookup:trust'] : 'N/A';
          const malicious = lastCirclReport['KnownMalicious'] || t('noWord');
          circlHtml = `
            <div class="meta-item"><span class="meta-label">${t('trustLevel')}</span><span class="meta-value">${esc(trust)}%</span></div>
            <div class="meta-item"><span class="meta-label">${t('knownMalicious')}</span><span class="meta-value" style="color:${malicious !== t('noWord') ? '#ff007f' : 'inherit'};">${esc(malicious)}</span></div>
            <div class="meta-item"><span class="meta-label">MD5</span><span class="meta-value">${esc(lastCirclReport['MD5'] || 'N/A')}</span></div>
            <div class="meta-item"><span class="meta-label">SHA-1</span><span class="meta-value">${esc(lastCirclReport['SHA-1'] || 'N/A')}</span></div>
          `;
        }

        // VirusTotal Section
        let vtHtml = `<p style="color:#8b899c; font-style:italic;">${t('noDataDisabled')}</p>`;
        if (lastVtReport) {
          const attr = lastVtReport.attributes || {};
          const stats = attr.last_analysis_stats || {};
          const meaningfulName = attr.meaningful_name || attr.names?.[0] || t('unknown');
          const totalAnalyses = (stats.malicious || 0) + (stats.suspicious || 0) + (stats.harmless || 0) + (stats.undetected || 0);
          vtHtml = `
            <p><strong style="color:${stats.malicious > 0 ? '#ff007f' : '#39ff14'};">${stats.malicious > 0 ? t('malicious') : t('noDetection')}</strong> (${esc(stats.malicious || 0)}/${esc(totalAnalyses)} engines)</p>
            <div class="meta-item"><span class="meta-label">${t('fileWord')}</span><span class="meta-value">${esc(meaningfulName)}</span></div>
            <div class="meta-item"><span class="meta-label">${t('size')}</span><span class="meta-value">${formatBytes(attr.size)}</span></div>
            <div class="meta-item"><span class="meta-label">${t('typeWord')}</span><span class="meta-value">${esc(attr.type_description || 'N/A')}</span></div>
            <div class="meta-item"><span class="meta-label">${t('positiveVotes')}</span><span class="meta-value">${esc(stats.malicious || 0)}</span></div>
            <div class="meta-item"><span class="meta-label">${t('negativeVotes')}</span><span class="meta-value">${esc(stats.harmless || 0)}</span></div>
            <div class="meta-item"><span class="meta-label">${t('reputationWord')}</span><span class="meta-value">${esc(attr.reputation || 0)}</span></div>
          `;
        }

        // MalwareBazaar Section
        let mbHtml = `<p style="color:#8b899c; font-style:italic;">${t('noDataDisabled')}</p>`;
        if (lastMbReport && lastMbReport.query_status === 'ok' && lastMbReport.data?.length > 0) {
          const info = lastMbReport.data[0];
          mbHtml = `
            <p><strong style="color:#ff007f;">${t('sampleFound')}</strong> (${esc(info.signature || t('unknownSignature'))})</p>
            <div class="meta-item"><span class="meta-label">${t('fileWord')}</span><span class="meta-value">${esc(info.file_name || t('unknown'))}</span></div>
            <div class="meta-item"><span class="meta-label">${t('size')}</span><span class="meta-value">${info.file_size ? formatBytes(info.file_size) : t('unknown')}</span></div>
            <div class="meta-item"><span class="meta-label">${t('typeWord')}</span><span class="meta-value">${esc(info.file_type || t('unknown'))}</span></div>
            <div class="meta-item"><span class="meta-label">Tags</span><span class="meta-value">${esc(info.tags ? info.tags.join(', ') : 'N/A')}</span></div>
            <div class="meta-item"><span class="meta-label">${t('origin')}</span><span class="meta-value">${esc(info.origin_country || t('unknown'))}</span></div>
            <div class="meta-item"><span class="meta-label">${t('firstSeenShort')}</span><span class="meta-value">${esc(info.first_seen || 'N/A')}</span></div>
          `;
        }

        printWindow.document.write(`
          <!DOCTYPE html>
          <html>
          <head>
            <title>${t('hashReportTitle')}</title>
            <style>
              body {
                background-color: #0b0712;
                color: #e2e1e9;
                font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
                padding: 24px;
                margin: 0;
              }
              .container {
                border: 1px solid rgba(0, 242, 254, 0.2);
                border-radius: 8px;
                padding: 24px;
                background: rgba(22, 17, 34, 0.75);
                box-shadow: 0 0 20px rgba(0, 242, 254, 0.15);
                max-width: 650px;
                margin: 0 auto;
              }
              h1 { font-size: 20px; color: #00f2fe; margin-top: 0; border-bottom: 1px solid rgba(0, 242, 254, 0.2); padding-bottom: 12px; text-transform: uppercase; letter-spacing: 0.5px; }
              h2 { font-size: 13px; color: #ff007f; margin: 18px 0 8px 0; border-bottom: 1px solid rgba(255, 0, 127, 0.2); padding-bottom: 4px; text-transform: uppercase; letter-spacing: 0.5px; }
              .meta-item { display: flex; justify-content: space-between; font-size: 11px; padding: 4px 0; border-bottom: 1px solid rgba(255,255,255,0.03); }
              .meta-label { color: #8b899c; font-weight: bold; }
              .meta-value { font-family: monospace; }
              @media print {
                body { background-color: #fff; color: #000; }
                .container { border: 1px solid #ccc; box-shadow: none; background: none; max-width: 100%; }
                h1 { color: #000; border-bottom: 1px solid #000; }
                h2 { color: #000; border-bottom: 1px solid #000; }
                .meta-item { border-bottom: 1px solid #ddd; }
                .meta-label { color: #555; }
              }
            </style>
          </head>
          <body>
            <div class="container">
              <h1>${t('hashReportTitle')}</h1>
              <div class="meta-item"><span class="meta-label">${t('queryDate')}</span><span class="meta-value">${new Date().toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US')}</span></div>${cacheMetaHtml()}
              <div class="meta-item"><span class="meta-label">${t('analyzedHash')}</span><span class="meta-value">${esc(lastQueriedHash)}</span></div>
              
              <h2>1. Team Cymru MHR</h2>
              ${cymruHtml}
              
              <h2>2. ThreatMiner Metadata</h2>
              ${threatMinerHtml}
              
              <h2>3. CIRCL Hashlookup</h2>
              ${circlHtml}
              
              <h2>4. VirusTotal</h2>
              ${vtHtml}
              
              <h2>5. MalwareBazaar (Abuse.ch)</h2>
              ${mbHtml}
            </div>
          </body>
          </html>
        `);
        printWindow.document.close();
        setTimeout(() => {
          printWindow.print();
          printWindow.close();
        }, 300);
      }
    });
  }

  // Linha discreta de origem quando quem respondeu foi o fallback.
  function fallbackSourceHtml(sourceName) {
    if (!sourceName) return '';
    return `<p style="font-size:10px; color:var(--text-muted); margin-top:8px; font-style:italic;">${esc(t('fallbackSource').replace('{name}', sourceName))}</p>`;
  }
  function allSourcesFailedHtml(primary, fallback) {
    return `<div class="vt-error">${esc(t('allSourcesFailed').replace('{primary}', primary).replace('{fallback}', fallback))}</div>`;
  }

  // --- API lookup functions ---

  // 1. Cymru MHR
  async function checkCymruMhr(hash) {
    const contentDiv = document.getElementById('tab-content-cymru');
    if (!contentDiv) return;
    contentDiv.innerHTML = `<div class="vt-loading">${t('checking').replace('{name}', 'Team Cymru MHR')}</div>`;
    lastCymruReport = null;

    try {
      let queryName = `${hash}.malware.hash.cymru.com`;
      if (hash.length === 64) {
        // SHA-256 exceeds the DNS label length limit of 63 characters, split it into two 32-character labels
        queryName = `${hash.substring(0, 32)}.${hash.substring(32)}.malware.hash.cymru.com`;
      }

      const result = await fetchJsonWithFallback([
        { name: 'Cloudflare DoH', url: `https://cloudflare-dns.com/dns-query?name=${encodeURIComponent(queryName)}&type=TXT`, options: { headers: { 'Accept': 'application/dns-json' } } },
        { name: 'Google DoH', url: `https://dns.google/resolve?name=${encodeURIComponent(queryName)}&type=TXT`, options: { headers: { 'Accept': 'application/dns-json' } } }
      ], { retry429: true });

      if (result.status === 200) {
        lastCymruReport = result.value;
        renderCymruReport(result.value, hash, result.usedFallback ? result.source : null);
      } else {
        contentDiv.innerHTML = `<div class="vt-error">${t('queryErrorCode').replace('{n}', result.status)}</div>`;
      }
    } catch (err) {
      console.warn('Cymru MHR fetch failed (Cloudflare and Google DoH):', err);
      contentDiv.innerHTML = allSourcesFailedHtml('Cloudflare DoH', 'Google DoH');
    }
  }

  function renderCymruReport(report, hash, fallbackSource = null) {
    const contentDiv = document.getElementById('tab-content-cymru');
    if (!contentDiv) return;

    const answers = report.Answer;
    if (!answers || answers.length === 0) {
      const footnote = hash.length === 64 ? `<br><span style="font-size:10px; color:rgba(139,137,156,0.75); display:block; margin-top:4px;">${t('cymruNote')}</span>` : '';
      contentDiv.innerHTML = `
        <div style="text-align:center; padding:10px 0;">
          <span class="vt-clean-badge">${t('notInBase')}</span>
          <p style="font-size:11px; color:var(--text-muted); margin-top:8px; line-height:1.4;">
            ${t('hashNotInCymru1')}<br>
            ${t('hashNotInCymru2')}
            ${footnote}
          </p>
          ${fallbackSourceHtml(fallbackSource)}
        </div>
      `;
      return;
    }

    // TXT pode vir entre aspas (Cloudflare/Google) e em segmentos: remove todas.
    const txtRecord = String(answers[0].data || '').replace(/"/g, '').trim();
    const parts = txtRecord.split(' ');
    const timestamp = parts[0] ? parseInt(parts[0], 10) : null;
    const detectionPercent = parts[1] ? parseInt(parts[1], 10) : 0;

    let timeString = 'N/A';
    if (timestamp) {
      timeString = new Date(timestamp * 1000).toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US');
    }

    let badgeHtml = '';
    if (detectionPercent > 0) {
      badgeHtml = `<span class="vt-malicious-badge">${t('malicious')} (${esc(detectionPercent)}% ${t('detectionPct')})</span>`;
    } else {
      badgeHtml = `<span class="vt-clean-badge">${t('noKnownDetection')}</span>`;
    }

    contentDiv.innerHTML = `
      <div style="margin-bottom:12px; display:flex; justify-content:space-between; align-items:center;">
        <span style="font-size:11px; font-weight:700; color:var(--text-muted); text-transform:uppercase;">${t('verdict')}</span>
        ${badgeHtml}
      </div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('lastDetection')}</span><span class="vt-meta-val">${esc(timeString)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('sourceWord')}</span><span class="vt-meta-val">Team Cymru MHR (via ${fallbackSource ? esc(fallbackSource) : 'Cloudflare DoH'})</span></div>
      ${fallbackSourceHtml(fallbackSource)}
      <p style="font-size:10px; color:var(--text-muted); margin-top:10px; line-height:1.4; font-style:italic;">
        ${t('cymruAbout')}
      </p>
    `;
  }

  // 2. ThreatMiner
  async function checkThreatMiner(hash) {
    const contentDiv = document.getElementById('tab-content-threatminer');
    if (!contentDiv) return;
    contentDiv.innerHTML = `<div class="vt-loading">${t('checking').replace('{name}', 'ThreatMiner')}</div>`;
    lastThreatMinerReport = null;

    try {
      const res = await fetchWithRetry(`https://api.threatminer.org/v2/sample.php?q=${encodeURIComponent(hash)}&rt=1`, {}, { retry429: true });

      if (res.status === 200) {
        const json = await res.json();
        lastThreatMinerReport = json;
        renderThreatMinerReport(json, hash);
      } else if (res.status === 500 || res.status === 502 || res.status === 503 || res.status === 504) {
        contentDiv.innerHTML = `
          <div class="vt-error" style="font-size:11px; padding:10px 0; line-height:1.4;">
            ${t('serviceUnavailable').replace('{n}', res.status)}
            <p style="font-size:10px; font-weight:normal; color:var(--text-muted); margin-top:4px;">
              ${t('threatMinerDown')}
            </p>
          </div>
        `;
      } else {
        contentDiv.innerHTML = `<div class="vt-error">${t('queryErrorCode').replace('{n}', res.status)}</div>`;
      }
    } catch (err) {
      console.warn('ThreatMiner fetch failed:', err);
      contentDiv.innerHTML = `<div class="vt-error">${t('netFail').replace('{name}', 'ThreatMiner')}</div>`;
    }
  }

  function renderThreatMinerReport(report, hash) {
    const contentDiv = document.getElementById('tab-content-threatminer');
    if (!contentDiv) return;

    if (report.status_code !== "200" || !report.results || report.results.length === 0) {
      contentDiv.innerHTML = `
        <div style="text-align:center; padding:10px 0;">
          <span class="vt-clean-badge" style="background:rgba(0, 242, 254, 0.1); color:var(--neon-cyan); border-color:var(--neon-cyan);">${t('notFound')}</span>
          <p style="font-size:11px; color:var(--text-muted); margin-top:8px; line-height:1.4;">
            ${t('hashNotInThreatMiner')}
          </p>
        </div>
      `;
      return;
    }

    const info = report.results[0];
    const fileName = info.filename || t('unknown');
    const fileSize = info.file_size ? formatBytes(parseInt(info.file_size, 10)) : t('unknown');
    const fileType = info.file_type || t('unknown');
    const sha1 = info.sha1 || 'N/A';
    const sha256 = info.sha256 || 'N/A';
    const md5 = info.md5 || 'N/A';
    const firstSeen = info.first_seen || 'N/A';
    const lastSeen = info.last_seen || 'N/A';

    contentDiv.innerHTML = `
      <div class="vt-meta-row"><span class="vt-meta-label">${t('fileWord')}</span><span class="vt-meta-val" title="${esc(fileName)}">${esc(fileName)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('size')}</span><span class="vt-meta-val">${esc(fileSize)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('typeWord')}</span><span class="vt-meta-val" title="${esc(fileType)}">${esc(fileType)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('firstSeenCap')}</span><span class="vt-meta-val">${esc(firstSeen)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('lastSeenCap')}</span><span class="vt-meta-val">${esc(lastSeen)}</span></div>
      
      <div style="margin-top:8px; border-top:1px solid rgba(255, 255, 255, 0.05); padding-top:6px;">
        <div class="vt-meta-row"><span class="vt-meta-label">MD5</span><span class="vt-meta-val" title="${esc(md5)}">${esc(md5)}</span></div>
        <div class="vt-meta-row"><span class="vt-meta-label">SHA-1</span><span class="vt-meta-val" title="${esc(sha1)}">${esc(sha1)}</span></div>
        <div class="vt-meta-row"><span class="vt-meta-label">SHA-256</span><span class="vt-meta-val" title="${esc(sha256)}">${esc(sha256)}</span></div>
      </div>
    `;
  }

  // 3. CIRCL Hashlookup
  async function checkCirclHashlookup(hash) {
    const contentDiv = document.getElementById('tab-content-circl');
    if (!contentDiv) return;
    contentDiv.innerHTML = `<div class="vt-loading">${t('checking').replace('{name}', 'CIRCL Hashlookup')}</div>`;
    lastCirclReport = null;

    let hashType = '';
    if (hash.length === 32) hashType = 'md5';
    else if (hash.length === 40) hashType = 'sha1';
    else if (hash.length === 64) hashType = 'sha256';

    if (!hashType) {
      contentDiv.innerHTML = `<div class="vt-error">${t('circlUnsupported')}</div>`;
      return;
    }

    try {
      const res = await fetchWithRetry(`https://hashlookup.circl.lu/lookup/${encodeURIComponent(hashType)}/${encodeURIComponent(hash)}`, {
        headers: { 'Accept': 'application/json' }
      }, { retry429: true });

      if (res.status === 200) {
        const json = await res.json();
        lastCirclReport = json;
        renderCirclReport(json, hash);
      } else if (res.status === 404) {
        contentDiv.innerHTML = `
          <div style="text-align:center; padding:10px 0;">
            <span class="vt-clean-badge" style="background:rgba(0, 242, 254, 0.1); color:var(--neon-cyan); border-color:var(--neon-cyan);">${t('notFound404')}</span>
            <p style="font-size:11px; color:var(--text-muted); margin-top:8px; line-height:1.4;">
              ${t('hashNotInCircl')}
            </p>
          </div>
        `;
      } else {
        contentDiv.innerHTML = `<div class="vt-error">${t('queryErrorCode').replace('{n}', res.status)}</div>`;
      }
    } catch (err) {
      console.warn('CIRCL Hashlookup fetch failed:', err);
      contentDiv.innerHTML = `<div class="vt-error">${t('netFail').replace('{name}', 'CIRCL Hashlookup')}</div>`;
    }
  }

  function renderCirclReport(report, hash) {
    const contentDiv = document.getElementById('tab-content-circl');
    if (!contentDiv) return;

    const trust = report['hashlookup:trust'] !== undefined ? report['hashlookup:trust'] : null;
    const knownMalicious = report['KnownMalicious'] || null;

    let badgeHtml = '';
    if (knownMalicious) {
      badgeHtml = `<span class="vt-malicious-badge" style="background:rgba(255,0,127,0.15); border-color:var(--neon-pink); color:var(--neon-pink);">${t('knownMalicious')}</span>`;
    } else if (trust !== null) {
      const trustClass = trust >= 50 ? 'trust-badge-high' : 'trust-badge-low';
      badgeHtml = `<span class="vt-clean-badge ${trustClass}">${t('trustLevel')}: ${esc(trust)}%</span>`;
    } else {
      badgeHtml = `<span class="vt-clean-badge">${t('foundInBase')}</span>`;
    }

    const md5 = report['MD5'] || 'N/A';
    const sha1 = report['SHA-1'] || 'N/A';
    const sha256 = report['SHA-256'] || 'N/A';

    contentDiv.innerHTML = `
      <div style="margin-bottom:12px; display:flex; justify-content:space-between; align-items:center;">
        <span style="font-size:11px; font-weight:700; color:var(--text-muted); text-transform:uppercase;">${t('verdict')}</span>
        ${badgeHtml}
      </div>
      ${knownMalicious ? `<div class="vt-meta-row"><span class="vt-meta-label">${t('threatSource')}</span><span class="vt-meta-val" style="color:var(--neon-pink); font-weight:bold;">${esc(knownMalicious)}</span></div>` : ''}
      <div class="vt-meta-row"><span class="vt-meta-label">${t('baseTrust')}</span><span class="vt-meta-val">${esc(trust !== null ? trust + '%' : 'N/A')}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">MD5</span><span class="vt-meta-val" title="${esc(md5)}">${esc(md5)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">SHA-1</span><span class="vt-meta-val" title="${esc(sha1)}">${esc(sha1)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">SHA-256</span><span class="vt-meta-val" title="${esc(sha256)}">${esc(sha256)}</span></div>
    `;
  }

  // 4. VirusTotal File Reputation
  async function checkVirusTotal(hash) {
    const contentDiv = document.getElementById('tab-content-vt');
    if (!contentDiv) return;
    contentDiv.innerHTML = `<div class="vt-loading">${t('checking').replace('{name}', 'VirusTotal')}</div>`;
    lastVtReport = null;

    if (!vtEnabled || vtApiKeys.length === 0) {
      contentDiv.innerHTML = `
        <div style="text-align:center; padding:15px 10px;">
          <span class="vt-suspicious-badge" style="background:rgba(202, 103, 2, 0.1); color:#ca6702; border-color:#ca6702; border-radius:4px; padding:2px 6px;">${t('disabled')}</span>
          <p style="font-size:11px; color:var(--text-muted); margin-top:8px; line-height:1.4;">
            ${t('disabledVt')}<br>
            ${t('clickGear')}
          </p>
        </div>
      `;
      return;
    }

    let success = false;
    let errorMsg = t('unknownError');

    for (let i = 0; i < vtApiKeys.length; i++) {
      const apiKey = vtApiKeys[i];
      try {
        const res = await fetchWithRetry(`https://www.virustotal.com/api/v3/files/${encodeURIComponent(hash)}`, {
          headers: { 'x-apikey': apiKey }
        });

        if (res.status === 200) {
          const resultData = await res.json();
          lastVtReport = resultData.data || null;
          if (lastVtReport) {
            renderVtReport(lastVtReport);
            success = true;
            break;
          }
        } else if (res.status === 404) {
          contentDiv.innerHTML = `
            <div style="text-align:center; padding:10px 0;">
              <span class="vt-clean-badge" style="background:rgba(0, 242, 254, 0.1); color:var(--neon-cyan); border-color:var(--neon-cyan);">${t('notFound404')}</span>
              <p style="font-size:11px; color:var(--text-muted); margin-top:8px; line-height:1.4;">
                ${t('hashNotInVt')}<br>
                ${t('absenceNote')}
              </p>
            </div>
          `;
          success = true;
          lastVtReport = null;
          break;
        } else if (res.status === 429) {
          console.warn(`Chave de API #${i+1} retornou 429 (Rate Limit). Rotacionando para próxima chave.`);
          errorMsg = t('rateLimit');
        } else if (res.status === 401 || res.status === 403) {
          console.warn(`Chave de API #${i+1} é inválida (401/403). Rotacionando para próxima chave.`);
          errorMsg = t('invalidCreds');
        } else {
          errorMsg = t('apiErrorCode').replace('{n}', res.status);
        }
      } catch (fetchErr) {
        console.warn(`Erro de conexão ao testar chave #${i+1}:`, fetchErr);
        errorMsg = t('netFailVt');
      }
    }

    if (!success) {
      contentDiv.innerHTML = `<div class="vt-error">${esc(errorMsg)}</div>`;
    }
  }

  function renderVtReport(report) {
    const contentDiv = document.getElementById('tab-content-vt');
    if (!contentDiv) return;
    const attributes = report.attributes || {};
    const stats = attributes.last_analysis_stats || {};
    const results = attributes.last_analysis_results || {};

    const maliciousCount = stats.malicious || 0;
    const suspiciousCount = stats.suspicious || 0;
    const totalAnalyses = maliciousCount + suspiciousCount + (stats.harmless || 0) + (stats.undetected || 0);
    const meaningfulName = attributes.meaningful_name || attributes.names?.[0] || lastQueriedHash;

    if (reputationResultContainer) {
      reputationResultContainer.style.borderColor = maliciousCount > 0 ? 'var(--neon-pink)' : (suspiciousCount > 0 ? '#ca6702' : 'var(--neon-green)');
      reputationResultContainer.style.boxShadow = maliciousCount > 0 ? '0 0 12px var(--neon-pink-glow)' : (suspiciousCount > 0 ? '0 0 8px rgba(202, 103, 2, 0.2)' : '0 0 8px var(--neon-green-glow)');
    }

    let badgeHtml = '';
    if (maliciousCount > 0) {
      badgeHtml = `<span class="vt-malicious-badge">${t('malicious')} (${esc(maliciousCount)}/${esc(totalAnalyses)})</span>`;
    } else if (suspiciousCount > 0) {
      badgeHtml = `<span class="vt-suspicious-badge">${t('suspicious')} (${esc(suspiciousCount)}/${esc(totalAnalyses)})</span>`;
    } else {
      badgeHtml = `<span class="vt-clean-badge">${t('noDetection')} (${esc(totalAnalyses)} engines)</span>`;
    }

    let enginesHtml = '';
    const targetEngines = ['Microsoft', 'Kaspersky', 'Symantec', 'CrowdStrike', 'Palo Alto Networks', 'Sophos'];
    targetEngines.forEach(engine => {
      if (results[engine]) {
        const cat = results[engine].category;
        const res = results[engine].result || t('noDetection');
        const classColor = cat === 'malicious' ? 'malicious' : (cat === 'suspicious' ? 'suspicious' : 'clean');
        enginesHtml += `
          <div class="vt-engine-row">
            <span class="vt-engine-name">${esc(engine)}</span>
            <span class="vt-engine-result ${classColor}">${esc(res)}</span>
          </div>
        `;
      }
    });

    contentDiv.innerHTML = `
      <div style="margin-bottom:12px; display:flex; justify-content:space-between; align-items:center;">
        <span style="font-size:11px; font-weight:700; color:var(--text-muted); text-transform:uppercase;">${t('verdict')}</span>
        ${badgeHtml}
      </div>
      
      <div class="vt-stats-grid">
        <div class="vt-stat-box">
          <div class="vt-stat-val malicious">${esc(maliciousCount)}</div>
          <div class="vt-stat-label">${t('maliciousPl')}</div>
        </div>
        <div class="vt-stat-box">
          <div class="vt-stat-val suspicious">${esc(suspiciousCount)}</div>
          <div class="vt-stat-label">${t('suspiciousPl')}</div>
        </div>
        <div class="vt-stat-box">
          <div class="vt-stat-val clean">${esc(stats.harmless || 0)}</div>
          <div class="vt-stat-label">${t('harmlessPl')}</div>
        </div>
      </div>

      <div class="vt-meta-row"><span class="vt-meta-label">${t('fileWord')}</span><span class="vt-meta-val" title="${esc(meaningfulName)}">${esc(meaningfulName)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('size')}</span><span class="vt-meta-val">${formatBytes(attributes.size)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('typeWord')}</span><span class="vt-meta-val">${esc(attributes.type_description || 'N/A')}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('reputationWord')}</span><span class="vt-meta-val">${esc(attributes.reputation || 0)} (${t('votesWord')})</span></div>

      ${enginesHtml ? `
        <div class="vt-engines-list">
          <div class="vt-engines-title">${t('selectedEngines')}</div>
          ${enginesHtml}
        </div>
      ` : ''}
    `;
  }

  // 5. MalwareBazaar
  async function checkMalwareBazaar(hash) {
    const contentDiv = document.getElementById('tab-content-mb');
    if (!contentDiv) return;
    contentDiv.innerHTML = `<div class="vt-loading">${t('checking').replace('{name}', 'MalwareBazaar')}</div>`;
    lastMbReport = null;

    if (!mbEnabled || mbApiKeys.length === 0) {
      contentDiv.innerHTML = `
        <div style="text-align:center; padding:15px 10px;">
          <span class="vt-suspicious-badge" style="background:rgba(202, 103, 2, 0.1); color:#ca6702; border-color:#ca6702; border-radius:4px; padding:2px 6px;">${t('disabled')}</span>
          <p style="font-size:11px; color:var(--text-muted); margin-top:8px; line-height:1.4;">
            ${t('disabledMb')}<br>
            ${t('clickGear')}
          </p>
        </div>
      `;
      return;
    }

    let success = false;
    let errorMsg = t('unknownError');

    for (let i = 0; i < mbApiKeys.length; i++) {
      const apiKey = mbApiKeys[i];
      try {
        const res = await fetchWithRetry(`https://mb-api.abuse.ch/api/v1/`, {
          method: 'POST',
          headers: {
            'Auth-Key': apiKey,
            'Content-Type': 'application/x-www-form-urlencoded'
          },
          body: `query=get_info&hash=${encodeURIComponent(hash)}`
        });

        if (res.status === 200) {
          const json = await res.json();
          lastMbReport = json;
          renderMbReport(json, hash);
          success = true;
          break;
        } else if (res.status === 401 || res.status === 403) {
          console.warn(`Chave de API do MalwareBazaar #${i+1} é inválida (401/403). Rotacionando.`);
          errorMsg = t('invalidCreds');
        } else if (res.status === 429) {
          console.warn(`Chave de API do MalwareBazaar #${i+1} excedeu limite (429). Rotacionando.`);
          errorMsg = t('rateLimit');
        } else {
          errorMsg = t('apiErrorCode').replace('{n}', res.status);
        }
      } catch (err) {
        console.warn(`Erro de conexão ao testar chave MalwareBazaar #${i+1}:`, err);
        errorMsg = t('netFail').replace('{name}', 'MalwareBazaar');
      }
    }

    if (!success) {
      contentDiv.innerHTML = `<div class="vt-error">${esc(errorMsg)}</div>`;
    }
  }

  function renderMbReport(report, hash) {
    const contentDiv = document.getElementById('tab-content-mb');
    if (!contentDiv) return;

    if (report.query_status === 'hash_not_found') {
      contentDiv.innerHTML = `
        <div style="text-align:center; padding:10px 0;">
          <span class="vt-clean-badge" style="background:rgba(0, 242, 254, 0.1); color:var(--neon-cyan); border-color:var(--neon-cyan);">${t('notFound')}</span>
          <p style="font-size:11px; color:var(--text-muted); margin-top:8px; line-height:1.4;">
            ${t('hashNotInMb')}
          </p>
        </div>
      `;
      return;
    }

    if (report.query_status !== 'ok' || !report.data || report.data.length === 0) {
      contentDiv.innerHTML = `<div class="vt-error">MalwareBazaar: ${esc(report.query_status || t('unknownErrorShort'))}</div>`;
      return;
    }

    const info = report.data[0];
    const signature = info.signature || 'N/A';
    const fileName = info.file_name || t('unknown');
    const fileSize = info.file_size ? formatBytes(info.file_size) : t('unknown');
    const fileType = info.file_type || t('unknown');
    const origin = info.origin_country || t('unknown');
    const firstSeen = info.first_seen || 'N/A';
    const tags = info.tags ? info.tags.join(', ') : 'N/A';
    
    let clamav = 'N/A';
    if (info.intelligence && info.intelligence.clamav && info.intelligence.clamav.length > 0) {
      clamav = info.intelligence.clamav[0];
    }

    let badgeHtml = '';
    if (signature !== 'N/A') {
      badgeHtml = `<span class="vt-malicious-badge">${esc(signature)}</span>`;
    } else {
      badgeHtml = `<span class="vt-malicious-badge" style="background:rgba(202, 103, 2, 0.15); color:#ca6702; border-color:#ca6702;">${t('knownSample')}</span>`;
    }

    contentDiv.innerHTML = `
      <div style="margin-bottom:12px; display:flex; justify-content:space-between; align-items:center;">
        <span style="font-size:11px; font-weight:700; color:var(--text-muted); text-transform:uppercase;">${t('signature')}</span>
        ${badgeHtml}
      </div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('fileWord')}</span><span class="vt-meta-val" title="${esc(fileName)}">${esc(fileName)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('size')}</span><span class="vt-meta-val">${esc(fileSize)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('typeWord')}</span><span class="vt-meta-val" title="${esc(fileType)}">${esc(fileType)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('origin')}</span><span class="vt-meta-val">${esc(origin)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">Tags</span><span class="vt-meta-val" title="${esc(tags)}">${esc(tags)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('firstSeenShort')}</span><span class="vt-meta-val">${esc(firstSeen)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">ClamAV</span><span class="vt-meta-val" title="${esc(clamav)}">${esc(clamav)}</span></div>
    `;
  }

  // --- IP Address Lookup functions ---

  // 1. Free Geolocalização
  async function checkFreeIpgeo(ip) {
    const contentDiv = document.getElementById('tab-content-ipgeo');
    if (!contentDiv) return;
    contentDiv.innerHTML = `<div class="vt-loading">${t('checking').replace('{name}', t('geolocation'))}</div>`;
    lastIpgeoReport = null;

    try {
      const result = await fetchJsonWithFallback([
        { name: 'FreeIPAPI', url: `https://freeipapi.com/api/json/${encodeURIComponent(ip)}` },
        { name: 'ipwho.is', url: `https://ipwho.is/${encodeURIComponent(ip)}`, transform: (json) => normalizeIpwhois(json) }
      ], { retry429: true });

      if (result.status === 200) {
        lastIpgeoReport = result.value;
        renderIpgeoReport(result.value, ip, result.usedFallback ? result.source : null);
      } else {
        contentDiv.innerHTML = `<div class="vt-error">${t('queryErrorCode').replace('{n}', result.status)}</div>`;
      }
    } catch (err) {
      console.warn('Geolocation fetch failed (FreeIPAPI and ipwho.is):', err);
      contentDiv.innerHTML = allSourcesFailedHtml('FreeIPAPI', 'ipwho.is');
    }
  }

  function renderIpgeoReport(report, ip, fallbackSource = null) {
    const contentDiv = document.getElementById('tab-content-ipgeo');
    if (!contentDiv) return;

    const country = report.countryName || t('unknown');
    const countryCode = report.countryCode || '';
    const region = report.regionName || t('unknown');
    const city = report.cityName || t('unknown');
    const zip = report.zipCode || 'N/A';
    const isp = report.asnOrganization || t('unknown');
    const asn = report.asn || 'N/A';
    const isProxy = report.isProxy;

    if (reputationResultContainer) {
      reputationResultContainer.style.borderColor = isProxy ? '#ca6702' : (isProxy === false ? 'var(--neon-green)' : 'var(--neon-cyan)');
      reputationResultContainer.style.boxShadow = isProxy ? '0 0 8px rgba(202, 103, 2, 0.2)' : (isProxy === false ? '0 0 8px var(--neon-green-glow)' : '0 0 8px rgba(0, 242, 254, 0.2)');
    }

    let badgeHtml = '';
    if (isProxy) {
      badgeHtml = `<span class="vt-suspicious-badge">${t('proxyDetected')}</span>`;
    } else if (isProxy === false) {
      badgeHtml = `<span class="vt-clean-badge">${t('noProxy')}</span>`;
    } else {
      badgeHtml = `<span class="vt-clean-badge" style="background:rgba(0, 242, 254, 0.1); color:var(--neon-cyan); border-color:var(--neon-cyan);">${t('proxyUnknown')}</span>`;
    }

    contentDiv.innerHTML = `
      <div style="margin-bottom:12px; display:flex; justify-content:space-between; align-items:center;">
        <span style="font-size:11px; font-weight:700; color:var(--text-muted); text-transform:uppercase;">${t('connectionType')}</span>
        ${badgeHtml}
      </div>
      <div class="vt-meta-row"><span class="vt-meta-label">IP</span><span class="vt-meta-val">${esc(ip)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('country')}</span><span class="vt-meta-val">${esc(country)} (${esc(countryCode)})</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('regionState')}</span><span class="vt-meta-val">${esc(region)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('city')}</span><span class="vt-meta-val">${esc(city)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('zipCode')}</span><span class="vt-meta-val">${esc(zip)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('isp')}</span><span class="vt-meta-val" title="${esc(isp)}">${esc(isp)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">ASN</span><span class="vt-meta-val">AS${esc(asn)}</span></div>
      ${fallbackSourceHtml(fallbackSource)}
    `;
  }

  // 2. AbuseIPDB
  async function checkAbuseIpdb(ip) {
    const contentDiv = document.getElementById('tab-content-abuseipdb');
    if (!contentDiv) return;
    contentDiv.innerHTML = `<div class="vt-loading">${t('checking').replace('{name}', 'AbuseIPDB')}</div>`;
    lastAbuseipdbReport = null;

    if (!abuseipdbEnabled || abuseipdbApiKeys.length === 0) {
      contentDiv.innerHTML = `
        <div style="text-align:center; padding:15px 10px;">
          <span class="vt-suspicious-badge" style="background:rgba(202, 103, 2, 0.1); color:#ca6702; border-color:#ca6702; border-radius:4px; padding:2px 6px;">${t('disabled')}</span>
          <p style="font-size:11px; color:var(--text-muted); margin-top:8px; line-height:1.4;">
            ${t('disabledAbuse')}<br>
            ${t('clickGear')}
          </p>
        </div>
      `;
      return;
    }

    let success = false;
    let errorMsg = t('unknownError');

    for (let i = 0; i < abuseipdbApiKeys.length; i++) {
      const apiKey = abuseipdbApiKeys[i];
      try {
        const res = await fetchWithRetry(`https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(ip)}&maxAgeInDays=90`, {
          method: 'GET',
          headers: {
            'Key': apiKey,
            'Accept': 'application/json'
          }
        });

        if (res.status === 200) {
          const json = await res.json();
          lastAbuseipdbReport = json;
          renderAbuseipdbReport(json, ip);
          success = true;
          break;
        } else if (res.status === 401 || res.status === 403) {
          console.warn(`Chave de API do AbuseIPDB #${i+1} é inválida (401/403). Rotacionando.`);
          errorMsg = t('invalidCreds');
        } else if (res.status === 429) {
          console.warn(`Chave de API do AbuseIPDB #${i+1} excedeu limite (429). Rotacionando.`);
          errorMsg = t('rateLimit');
        } else {
          errorMsg = t('apiErrorCode').replace('{n}', res.status);
        }
      } catch (err) {
        console.warn(`Erro de conexão ao testar chave AbuseIPDB #${i+1}:`, err);
        errorMsg = t('netFail').replace('{name}', 'AbuseIPDB');
      }
    }

    if (!success) {
      contentDiv.innerHTML = `<div class="vt-error">${esc(errorMsg)}</div>`;
    }
  }

  function renderAbuseipdbReport(report, ip) {
    const contentDiv = document.getElementById('tab-content-abuseipdb');
    if (!contentDiv) return;

    const info = report.data || {};
    const score = info.abuseConfidenceScore !== undefined ? info.abuseConfidenceScore : 0;
    const totalReports = info.totalReports || 0;
    const usageType = info.usageType || 'N/A';
    const isp = info.isp || 'N/A';
    const domain = info.domain || 'N/A';
    const country = info.countryName || 'N/A';
    const lastReported = info.lastReportedAt ? new Date(info.lastReportedAt).toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US') : t('never');

    let badgeHtml = '';
    if (score >= 50) {
      badgeHtml = `<span class="vt-malicious-badge">${t('abuseConfidence')}: ${esc(score)}%</span>`;
    } else if (score > 0) {
      badgeHtml = `<span class="vt-suspicious-badge">${t('abuseConfidence')}: ${esc(score)}%</span>`;
    } else {
      badgeHtml = `<span class="vt-clean-badge">${t('noReports')}</span>`;
    }

    if (reputationResultContainer) {
      if (score >= 50) {
        reputationResultContainer.style.borderColor = 'var(--neon-pink)';
        reputationResultContainer.style.boxShadow = '0 0 12px var(--neon-pink-glow)';
      } else if (score > 0) {
        reputationResultContainer.style.borderColor = '#ca6702';
        reputationResultContainer.style.boxShadow = '0 0 8px rgba(202, 103, 2, 0.2)';
      }
    }

    contentDiv.innerHTML = `
      <div style="margin-bottom:12px; display:flex; justify-content:space-between; align-items:center;">
        <span style="font-size:11px; font-weight:700; color:var(--text-muted); text-transform:uppercase;">${t('verdict')}</span>
        ${badgeHtml}
      </div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('totalReportsAlt')}</span><span class="vt-meta-val" style="font-weight:bold; color:${totalReports > 0 ? 'var(--neon-pink)' : 'inherit'};">${esc(totalReports)} ${t('reportsWord')}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('lastReport')}</span><span class="vt-meta-val">${esc(lastReported)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('usageCategory')}</span><span class="vt-meta-val" title="${esc(usageType)}">${esc(usageType)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('isp')}</span><span class="vt-meta-val" title="${esc(isp)}">${esc(isp)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('domainWord')}</span><span class="vt-meta-val">${esc(domain)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('registrationCountry')}</span><span class="vt-meta-val">${esc(country)}</span></div>
    `;
  }

  // 3. VirusTotal IP Reputation
  async function checkVirusTotalIp(ip) {
    const contentDiv = document.getElementById('tab-content-vt');
    if (!contentDiv) return;
    contentDiv.innerHTML = `<div class="vt-loading">${t('checking').replace('{name}', 'VirusTotal')}</div>`;
    lastVtReport = null;

    if (!vtEnabled || vtApiKeys.length === 0) {
      contentDiv.innerHTML = `
        <div style="text-align:center; padding:15px 10px;">
          <span class="vt-suspicious-badge" style="background:rgba(202, 103, 2, 0.1); color:#ca6702; border-color:#ca6702; border-radius:4px; padding:2px 6px;">${t('disabled')}</span>
          <p style="font-size:11px; color:var(--text-muted); margin-top:8px; line-height:1.4;">
            ${t('disabledVt')}<br>
            ${t('clickGear')}
          </p>
        </div>
      `;
      return;
    }

    let success = false;
    let errorMsg = t('unknownError');

    for (let i = 0; i < vtApiKeys.length; i++) {
      const apiKey = vtApiKeys[i];
      try {
        const res = await fetchWithRetry(`https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(ip)}`, {
          headers: { 'x-apikey': apiKey }
        });

        if (res.status === 200) {
          const resultData = await res.json();
          lastVtReport = resultData.data || null;
          if (lastVtReport) {
            renderVtIpReport(lastVtReport, ip);
            success = true;
            break;
          }
        } else if (res.status === 404) {
          contentDiv.innerHTML = `
            <div style="text-align:center; padding:10px 0;">
              <span class="vt-clean-badge" style="background:rgba(0, 242, 254, 0.1); color:var(--neon-cyan); border-color:var(--neon-cyan);">${t('notFound404')}</span>
              <p style="font-size:11px; color:var(--text-muted); margin-top:8px; line-height:1.4;">
                ${t('ipNotInVt')}
              </p>
            </div>
          `;
          success = true;
          lastVtReport = null;
          break;
        } else if (res.status === 429) {
          console.warn(`Chave de API #${i+1} retornou 429 (Rate Limit). Rotacionando para próxima chave.`);
          errorMsg = t('rateLimit');
        } else if (res.status === 401 || res.status === 403) {
          console.warn(`Chave de API #${i+1} é inválida (401/403). Rotacionando para próxima chave.`);
          errorMsg = t('invalidCreds');
        } else {
          errorMsg = t('apiErrorCode').replace('{n}', res.status);
        }
      } catch (fetchErr) {
        console.warn(`Erro de conexão ao testar chave #${i+1}:`, fetchErr);
        errorMsg = t('netFailVt');
      }
    }

    if (!success) {
      contentDiv.innerHTML = `<div class="vt-error">${esc(errorMsg)}</div>`;
    }
  }

  function renderVtIpReport(report, ip) {
    const contentDiv = document.getElementById('tab-content-vt');
    if (!contentDiv) return;
    
    const attributes = report.attributes || {};
    const stats = attributes.last_analysis_stats || {};
    const results = attributes.last_analysis_results || {};

    const maliciousCount = stats.malicious || 0;
    const suspiciousCount = stats.suspicious || 0;
    const totalAnalyses = maliciousCount + suspiciousCount + (stats.harmless || 0) + (stats.undetected || 0);

    if (reputationResultContainer) {
      if (maliciousCount > 0) {
        reputationResultContainer.style.borderColor = 'var(--neon-pink)';
        reputationResultContainer.style.boxShadow = '0 0 12px var(--neon-pink-glow)';
      } else if (suspiciousCount > 0) {
        reputationResultContainer.style.borderColor = '#ca6702';
        reputationResultContainer.style.boxShadow = '0 0 8px rgba(202, 103, 2, 0.2)';
      }
    }

    let badgeHtml = '';
    if (maliciousCount > 0) {
      badgeHtml = `<span class="vt-malicious-badge">${t('malicious')} (${esc(maliciousCount)}/${esc(totalAnalyses)})</span>`;
    } else if (suspiciousCount > 0) {
      badgeHtml = `<span class="vt-suspicious-badge">${t('suspicious')} (${esc(suspiciousCount)}/${esc(totalAnalyses)})</span>`;
    } else {
      badgeHtml = `<span class="vt-clean-badge">${t('noDetection')} (${esc(totalAnalyses)} engines)</span>`;
    }

    let enginesHtml = '';
    const targetEngines = ['AbuseIPDB', 'AlienVault', 'Spamhaus', 'Sophos', 'BitDefender', 'Fortinet'];
    targetEngines.forEach(engine => {
      if (results[engine]) {
        const cat = results[engine].category;
        const res = results[engine].result || t('noDetection');
        const classColor = cat === 'malicious' ? 'malicious' : (cat === 'suspicious' ? 'suspicious' : 'clean');
        enginesHtml += `
          <div class="vt-engine-row">
            <span class="vt-engine-name">${esc(engine)}</span>
            <span class="vt-engine-result ${classColor}">${esc(res)}</span>
          </div>
        `;
      }
    });

    contentDiv.innerHTML = `
      <div style="margin-bottom:12px; display:flex; justify-content:space-between; align-items:center;">
        <span style="font-size:11px; font-weight:700; color:var(--text-muted); text-transform:uppercase;">${t('verdict')}</span>
        ${badgeHtml}
      </div>
      
      <div class="vt-stats-grid">
        <div class="vt-stat-box">
          <div class="vt-stat-val malicious">${esc(maliciousCount)}</div>
          <div class="vt-stat-label">${t('maliciousPl')}</div>
        </div>
        <div class="vt-stat-box">
          <div class="vt-stat-val suspicious">${esc(suspiciousCount)}</div>
          <div class="vt-stat-label">${t('suspiciousPl')}</div>
        </div>
        <div class="vt-stat-box">
          <div class="vt-stat-val clean">${esc(stats.harmless || 0)}</div>
          <div class="vt-stat-label">${t('harmlessPl')}</div>
        </div>
      </div>

      <div class="vt-meta-row"><span class="vt-meta-label">IP</span><span class="vt-meta-val">${esc(ip)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">AS Owner</span><span class="vt-meta-val">${esc(attributes.as_owner || 'N/A')}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">ASN</span><span class="vt-meta-val">AS${esc(attributes.asn || 'N/A')}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('country')}</span><span class="vt-meta-val">${esc(attributes.country || 'N/A')}</span></div>

      ${enginesHtml ? `
        <div class="vt-engines-list">
          <div class="vt-engines-title">${t('selectedEngines')}</div>
          ${enginesHtml}
        </div>
      ` : ''}
    `;
  }

  // --- Domain Lookup functions ---

  function calculateDomainAge(createdDateStr) {
    if (!createdDateStr) return t('unknownF');
    const created = new Date(createdDateStr);
    const now = new Date();
    const diffTime = Math.abs(now - created);
    const diffDays = Math.ceil(diffTime / (1000 * 60 * 60 * 24));
    if (diffDays < 30) {
      return `${diffDays} ${t('daysWord')} (⚠️ ${t('createdRecently')})`;
    }
    if (diffDays < 365) {
      return `${diffDays} ${t('daysWord')}`;
    }
    const years = Math.floor(diffDays / 365);
    const remainingDays = diffDays % 365;
    return `${years} ${t('yearsWord')} ${t('andWord')} ${remainingDays} ${t('daysWord')}`;
  }

  // 1. WHOIS/RDAP using Who-Dat API
  async function checkRdapWhois(domain) {
    const contentDiv = document.getElementById('tab-content-whois');
    if (!contentDiv) return;
    contentDiv.innerHTML = `<div class="vt-loading">${t('checking').replace('{name}', 'WHOIS/RDAP')}</div>`;
    lastWhoisReport = null;

    try {
      const result = await fetchJsonWithFallback([
        { name: 'Who-Dat', url: `https://who-dat.as93.net/${encodeURIComponent(domain)}` },
        { name: 'RDAP', url: `https://rdap.org/domain/${encodeURIComponent(domain)}`, acceptStatuses: [404], transform: (json, status) => normalizeRdapWhois(json, status) }
      ], { retry429: true });

      if (result.status === 200 || (result.status === 404 && result.usedFallback)) {
        lastWhoisReport = result.value;
        renderWhoisReport(result.value, domain, result.usedFallback ? result.source : null);
      } else {
        contentDiv.innerHTML = `<div class="vt-error">${t('queryErrorCode').replace('{n}', result.status)}</div>`;
      }
    } catch (err) {
      console.warn('WHOIS query failed (Who-Dat and RDAP):', err);
      contentDiv.innerHTML = allSourcesFailedHtml('Who-Dat', 'RDAP');
    }
  }

  function renderWhoisReport(report, domain, fallbackSource = null) {
    const contentDiv = document.getElementById('tab-content-whois');
    if (!contentDiv) return;

    if (!report.isRegistered) {
      contentDiv.innerHTML = `
        <div style="text-align:center; padding:15px 10px;">
          <span class="vt-clean-badge" style="background:rgba(0, 242, 254, 0.1); color:var(--neon-cyan); border-color:var(--neon-cyan); border-radius:4px; padding:2px 6px;">${t('notRegistered')}</span>
          <p style="font-size:11px; color:var(--text-muted); margin-top:8px; line-height:1.4;">
            ${t('theDomain')} <strong>${esc(domain)}</strong> ${t('domainAvailable')}
          </p>
          ${fallbackSourceHtml(fallbackSource)}
        </div>
      `;
      return;
    }

    const registrarName = report.registrar?.name || report.registrar?.reseller || report.registrar?.whoisServer || t('unknown');
    const dates = report.dates || {};
    const created = dates.created ? new Date(dates.created).toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US') : 'N/A';
    const expires = dates.expires ? new Date(dates.expires).toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US') : 'N/A';
    const updated = dates.updated ? new Date(dates.updated).toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US') : 'N/A';
    const domainAge = dates.created ? calculateDomainAge(dates.created) : 'N/A';
    const nameServers = report.nameservers ? report.nameservers.map(ns => ns.name).join(', ') : 'N/A';

    const createdDate = dates.created ? new Date(dates.created) : null;
    const now = new Date();
    const isNew = createdDate && (now - createdDate) < (30 * 24 * 60 * 60 * 1000);

    if (reputationResultContainer) {
      reputationResultContainer.style.borderColor = isNew ? '#ca6702' : 'var(--neon-green)';
      reputationResultContainer.style.boxShadow = isNew ? '0 0 8px rgba(202, 103, 2, 0.2)' : '0 0 8px var(--neon-green-glow)';
    }

    let badgeHtml = '';
    if (isNew) {
      badgeHtml = `<span class="vt-suspicious-badge">${t('newlyCreatedDomain')}</span>`;
    } else {
      badgeHtml = `<span class="vt-clean-badge">${t('oldDomain')}</span>`;
    }

    contentDiv.innerHTML = `
      <div style="margin-bottom:12px; display:flex; justify-content:space-between; align-items:center;">
        <span style="font-size:11px; font-weight:700; color:var(--text-muted); text-transform:uppercase;">${t('domainAge')}</span>
        ${badgeHtml}
      </div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('domainWord')}</span><span class="vt-meta-val">${esc(domain)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('age')}</span><span class="vt-meta-val" style="font-weight:${isNew ? 'bold' : 'normal'}; color:${isNew ? '#ffc107' : 'inherit'};">${esc(domainAge)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('registrar')}</span><span class="vt-meta-val" title="${esc(registrarName)}">${esc(registrarName)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('creation')}</span><span class="vt-meta-val">${esc(created)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('expiration')}</span><span class="vt-meta-val">${esc(expires)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('updated')}</span><span class="vt-meta-val">${esc(updated)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('dnsServersNs')}</span><span class="vt-meta-val" title="${esc(nameServers)}">${esc(nameServers)}</span></div>
      ${fallbackSourceHtml(fallbackSource)}
    `;
  }

  // 2. urlscan.io Search API (No key required)
  async function checkUrlscan(domain) {
    const contentDiv = document.getElementById('tab-content-urlscan');
    if (!contentDiv) return;
    contentDiv.innerHTML = `<div class="vt-loading">${t('checking').replace('{name}', 'urlscan.io')}</div>`;
    lastUrlscanReport = null;

    try {
      const res = await fetchWithRetry(`https://urlscan.io/api/v1/search/?q=${encodeURIComponent(`page.domain:${esc(domain)} OR task.domain:${esc(domain)}`)}&size=1`, {}, { retry429: true });
      if (res.status === 200) {
        const json = await res.json();
        if (json.results && json.results.length > 0) {
          lastUrlscanReport = json.results[0];
          renderUrlscanReport(lastUrlscanReport);
        } else {
          contentDiv.innerHTML = `
            <div style="text-align:center; padding:15px 10px;">
              <span class="vt-clean-badge" style="background:rgba(0, 242, 254, 0.1); color:var(--neon-cyan); border-color:var(--neon-cyan); border-radius:4px; padding:2px 6px;">${t('noHistory')}</span>
              <p style="font-size:11px; color:var(--text-muted); margin-top:8px; line-height:1.4;">
                ${t('noScan')}
              </p>
            </div>
          `;
        }
      } else {
        contentDiv.innerHTML = `<div class="vt-error">${t('queryErrorCode').replace('{n}', res.status)}</div>`;
      }
    } catch (err) {
      console.warn('urlscan.io query failed:', err);
      contentDiv.innerHTML = `<div class="vt-error">${t('netFail').replace('{name}', 'urlscan.io')}</div>`;
    }
  }

  function renderUrlscanReport(report) {
    const contentDiv = document.getElementById('tab-content-urlscan');
    if (!contentDiv) return;

    const task = report.task || {};
    const page = report.page || {};
    const stats = report.stats || {};
    const screenshotUrl = /^https:\/\/urlscan\.io\//.test(report.screenshot || '') ? report.screenshot : '';
    const reportLink = `https://urlscan.io/result/${esc(task.uuid)}/`;
    const scanTime = task.time ? new Date(task.time).toLocaleString(currentLang === 'pt' ? 'pt-BR' : 'en-US') : 'N/A';

    contentDiv.innerHTML = `
      <div style="margin-bottom:12px; display:flex; justify-content:space-between; align-items:center;">
        <span style="font-size:11px; font-weight:700; color:var(--text-muted); text-transform:uppercase;">${t('scanFound')}</span>
        <a href="${esc(reportLink)}" target="_blank" class="vt-clean-badge" style="background:rgba(0, 242, 254, 0.1); color:var(--neon-cyan); border-color:var(--neon-cyan); border-radius:4px; padding:2px 6px; text-decoration:none; font-size:10px;">${t('viewReport')}</a>
      </div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('pageTitle')}</span><span class="vt-meta-val" title="${esc(page.title || t('noTitle'))}">${esc(page.title || t('noTitle'))}</span></div>
      <div class="vt-meta-row">
        <span class="vt-meta-label">${t('serverIp')}</span>
        <span class="vt-meta-val">
          ${page.ip ? `<span class="pivot-ip-trigger" data-ip="${esc(page.ip)}" style="color: var(--neon-cyan); cursor: pointer; text-decoration: underline;" title="${t('clickToCheckIp')}">${esc(page.ip)} ↗</span>` : 'N/A'}
        </span>
      </div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('providerAsn')}</span><span class="vt-meta-val" title="${esc(page.asnname || 'N/A')}">${esc(page.asnname || 'N/A')}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('webServer')}</span><span class="vt-meta-val">${esc(page.server || 'N/A')}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('originCountry')}</span><span class="vt-meta-val">${esc(page.country || 'N/A')}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('totalRequests')}</span><span class="vt-meta-val">${esc(stats.requests || 0)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('scanDate')}</span><span class="vt-meta-val">${esc(scanTime)}</span></div>
      
      ${screenshotUrl ? `
        <a href="${esc(reportLink)}" target="_blank" style="display:block; margin-top: 10px; border: 1px solid var(--border-color); border-radius: 6px; overflow: hidden; background: #000; text-align:center; max-height: 140px;">
          <img src="${esc(screenshotUrl)}" alt="Website Preview" style="width: 100%; height: auto; object-fit: contain; max-height: 140px; border: 0;">
        </a>
      ` : ''}
    `;
  }

  // 3. VirusTotal Domain Reputation (using rotated keys)
  async function checkVirusTotalDomain(domain) {
    const contentDiv = document.getElementById('tab-content-vt');
    if (!contentDiv) return;
    contentDiv.innerHTML = `<div class="vt-loading">${t('checking').replace('{name}', 'VirusTotal')}</div>`;
    lastVtReport = null;

    if (!vtEnabled || vtApiKeys.length === 0) {
      contentDiv.innerHTML = `
        <div style="text-align:center; padding:15px 10px;">
          <span class="vt-suspicious-badge" style="background:rgba(202, 103, 2, 0.1); color:#ca6702; border-color:#ca6702; border-radius:4px; padding:2px 6px;">${t('disabled')}</span>
          <p style="font-size:11px; color:var(--text-muted); margin-top:8px; line-height:1.4;">
            ${t('disabledVt')}<br>
            ${t('clickGear')}
          </p>
        </div>
      `;
      return;
    }

    let success = false;
    let errorMsg = t('unknownError');

    for (let i = 0; i < vtApiKeys.length; i++) {
      const apiKey = vtApiKeys[i];
      try {
        const res = await fetchWithRetry(`https://www.virustotal.com/api/v3/domains/${encodeURIComponent(domain)}`, {
          headers: { 'x-apikey': apiKey }
        });

        if (res.status === 200) {
          const resultData = await res.json();
          lastVtReport = resultData.data || null;
          if (lastVtReport) {
            renderVtDomainReport(lastVtReport, domain);
            success = true;
            break;
          }
        } else if (res.status === 404) {
          contentDiv.innerHTML = `
            <div style="text-align:center; padding:10px 0;">
              <span class="vt-clean-badge" style="background:rgba(0, 242, 254, 0.1); color:var(--neon-cyan); border-color:var(--neon-cyan); border-radius:4px; padding:2px 6px;">${t('notFound404')}</span>
              <p style="font-size:11px; color:var(--text-muted); margin-top:8px; line-height:1.4;">
                ${t('domainNotInVt')}
              </p>
            </div>
          `;
          success = true;
          lastVtReport = null;
          break;
        } else if (res.status === 429) {
          console.warn(`Chave de API #${i+1} retornou 429 (Rate Limit). Rotacionando para próxima chave.`);
          errorMsg = t('rateLimit');
        } else if (res.status === 401 || res.status === 403) {
          console.warn(`Chave de API #${i+1} é inválida (401/403). Rotacionando para próxima chave.`);
          errorMsg = t('invalidCreds');
        } else {
          errorMsg = t('apiErrorCode').replace('{n}', res.status);
        }
      } catch (fetchErr) {
        console.warn(`Erro de conexão ao testar chave #${i+1}:`, fetchErr);
        errorMsg = t('netFailVt');
      }
    }

    if (!success) {
      contentDiv.innerHTML = `<div class="vt-error">${esc(errorMsg)}</div>`;
    }
  }

  function renderVtDomainReport(report, domain) {
    const contentDiv = document.getElementById('tab-content-vt');
    if (!contentDiv) return;

    const attributes = report.attributes || {};
    const stats = attributes.last_analysis_stats || {};
    const results = attributes.last_analysis_results || {};

    const maliciousCount = stats.malicious || 0;
    const suspiciousCount = stats.suspicious || 0;
    const totalAnalyses = maliciousCount + suspiciousCount + (stats.harmless || 0) + (stats.undetected || 0);

    if (reputationResultContainer) {
      if (maliciousCount > 0) {
        reputationResultContainer.style.borderColor = 'var(--neon-pink)';
        reputationResultContainer.style.boxShadow = '0 0 12px var(--neon-pink-glow)';
      } else if (suspiciousCount > 0) {
        reputationResultContainer.style.borderColor = '#ca6702';
        reputationResultContainer.style.boxShadow = '0 0 8px rgba(202, 103, 2, 0.2)';
      }
    }

    let badgeHtml = '';
    if (maliciousCount > 0) {
      badgeHtml = `<span class="vt-malicious-badge">${t('malicious')} (${esc(maliciousCount)}/${esc(totalAnalyses)})</span>`;
    } else if (suspiciousCount > 0) {
      badgeHtml = `<span class="vt-suspicious-badge">${t('suspicious')} (${esc(suspiciousCount)}/${esc(totalAnalyses)})</span>`;
    } else {
      badgeHtml = `<span class="vt-clean-badge">${t('noDetection')} (${esc(totalAnalyses)} engines)</span>`;
    }

    let enginesHtml = '';
    const targetEngines = ['Google Safe Browsing', 'Sophos', 'Forcepoint ThreatSeeker', 'Kaspersky', 'Symantec', 'Fortinet'];
    targetEngines.forEach(engine => {
      if (results[engine]) {
        const cat = results[engine].category;
        const res = results[engine].result || t('noDetection');
        const classColor = cat === 'malicious' ? 'malicious' : (cat === 'suspicious' ? 'suspicious' : 'clean');
        enginesHtml += `
          <div class="vt-engine-row">
            <span class="vt-engine-name">${esc(engine)}</span>
            <span class="vt-engine-result ${classColor}">${esc(res)}</span>
          </div>
        `;
      }
    });

    contentDiv.innerHTML = `
      <div style="margin-bottom:12px; display:flex; justify-content:space-between; align-items:center;">
        <span style="font-size:11px; font-weight:700; color:var(--text-muted); text-transform:uppercase;">${t('verdict')}</span>
        ${badgeHtml}
      </div>
      
      <div class="vt-stats-grid">
        <div class="vt-stat-box">
          <div class="vt-stat-val malicious">${esc(maliciousCount)}</div>
          <div class="vt-stat-label">${t('maliciousPl')}</div>
        </div>
        <div class="vt-stat-box">
          <div class="vt-stat-val suspicious">${esc(suspiciousCount)}</div>
          <div class="vt-stat-label">${t('suspiciousPl')}</div>
        </div>
        <div class="vt-stat-box">
          <div class="vt-stat-val clean">${esc(stats.harmless || 0)}</div>
          <div class="vt-stat-label">${t('harmlessPl')}</div>
        </div>
      </div>

      <div class="vt-meta-row"><span class="vt-meta-label">${t('domainWord')}</span><span class="vt-meta-val">${esc(domain)}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('registrar')}</span><span class="vt-meta-val">${esc(attributes.registrar || 'N/A')}</span></div>
      <div class="vt-meta-row"><span class="vt-meta-label">${t('reputationVotes')}</span><span class="vt-meta-val">${esc(attributes.reputation || 0)}</span></div>

      ${enginesHtml ? `
        <div class="vt-engines-list">
          <div class="vt-engines-title">${t('selectedEngines')}</div>
          ${enginesHtml}
        </div>
      ` : ''}
    `;
  }

  // Bind Unified Check reputation triggers
  let reputationRunning = false;
  async function runReputationCheck(opts = {}) {
      const rawVal = inputValue.value.trim();
      if (!rawVal) return;

      const field = selectField.value;
      const isHashField = field === 'file_hash';
      const isIpField = field === 'source_ip' || field === 'destination_ip';
      const isDomainField = field === 'domain_name';

      if (isIpField) {
        // Validate IP format
        const ip = rawVal.split(',')[0].trim();
        const ipv4Pattern = /^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
        if (!ipv4Pattern.test(ip) && !isValidIpv6(ip)) {
          if (reputationTriggerContainer) reputationTriggerContainer.classList.add('hidden');
          if (reputationResultContainer) {
            reputationResultContainer.classList.remove('hidden');
            reputationResultContainer.classList.remove('collapsed');
            const tabsBar = document.getElementById('reputation-tabs-bar');
            if (tabsBar) tabsBar.classList.add('hidden');
            reputationResultContainer.style.borderColor = 'var(--neon-pink)';
            reputationResultContainer.style.boxShadow = '0 0 12px var(--neon-pink-glow)';
          }
          showReputationError(t('invalidIpTitle'), t('invalidIpDetail'));
          return;
        }

        resetQueriedState();
        lastQueriedIp = ip;
        if (!opts.skipHistory) addToHistory(rawVal, field);

        if (reputationTriggerContainer) reputationTriggerContainer.classList.add('hidden');
        if (reputationResultContainer) {
          reputationResultContainer.classList.remove('hidden');
          reputationResultContainer.classList.remove('collapsed');
          const tabsBar = document.getElementById('reputation-tabs-bar');
          if (tabsBar) tabsBar.classList.remove('hidden');
          showReputationResults();
          if (reputationTitleText) reputationTitleText.textContent = t('repIp');
        }

        // Configure active tabs for IP
        const hashTabs = ['hash-tab-cymru', 'hash-tab-threatminer', 'hash-tab-circl', 'hash-tab-mb', 'hash-tab-whois', 'hash-tab-urlscan'];
        const ipTabs = ['hash-tab-ipgeo', 'hash-tab-abuseipdb', 'hash-tab-vt'];

        hashTabs.forEach(id => {
          const tab = document.getElementById(id);
          if (tab) tab.classList.add('hidden');
        });

        ipTabs.forEach(id => {
          const tab = document.getElementById(id);
          if (tab) tab.classList.remove('hidden');
        });

        let defaultTab = 'ipgeo';
        document.querySelectorAll('.hash-tab').forEach(btn => {
          if (btn.getAttribute('data-hash-tab') === defaultTab) {
            btn.classList.add('active');
          } else {
            btn.classList.remove('active');
          }
        });

        document.querySelectorAll('.tab-content').forEach(content => {
          if (content.id === `tab-content-${defaultTab}`) {
            content.classList.remove('hidden');
          } else {
            content.classList.add('hidden');
          }
        });

        if (reputationResultContainer) {
          reputationResultContainer.style.borderColor = 'var(--border-color)';
          reputationResultContainer.style.boxShadow = '0 0 10px rgba(0, 242, 254, 0.1)';
        }

        if (!opts.forceRefresh) {
          const cached = await readRepCacheEntry('ip', ip);
          if (cached) { applyRepCacheEntry('ip', cached); return; }
        }
        const queries = [
          checkFreeIpgeo(ip),
          checkAbuseIpdb(ip),
          checkVirusTotalIp(ip)
        ];

        await Promise.all(queries);
        await storeRepCacheEntry('ip', ip);
      }
      else if (isDomainField) {
        const domain = extractDomain(rawVal.split(',')[0].trim());
        const ipv4Pattern = /^((25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)\.){3}(25[0-5]|2[0-4][0-9]|[01]?[0-9][0-9]?)$/;
        if (!isValidDomain(domain) || ipv4Pattern.test(domain)) {
          if (reputationTriggerContainer) reputationTriggerContainer.classList.add('hidden');
          if (reputationResultContainer) {
            reputationResultContainer.classList.remove('hidden');
            reputationResultContainer.classList.remove('collapsed');
            const tabsBar = document.getElementById('reputation-tabs-bar');
            if (tabsBar) tabsBar.classList.add('hidden');
            reputationResultContainer.style.borderColor = 'var(--neon-pink)';
            reputationResultContainer.style.boxShadow = '0 0 12px var(--neon-pink-glow)';
          }
          showReputationError(t('invalidDomainTitle'), t('invalidDomainDetail'));
          return;
        }

        resetQueriedState();
        lastQueriedDomain = domain;
        if (!opts.skipHistory) addToHistory(rawVal, field);

        if (reputationTriggerContainer) reputationTriggerContainer.classList.add('hidden');
        if (reputationResultContainer) {
          reputationResultContainer.classList.remove('hidden');
          reputationResultContainer.classList.remove('collapsed');
          const tabsBar = document.getElementById('reputation-tabs-bar');
          if (tabsBar) tabsBar.classList.remove('hidden');
          showReputationResults();
          if (reputationTitleText) reputationTitleText.textContent = t('repDomain');
        }

        // Configure active tabs for Domain
        const otherTabs = ['hash-tab-cymru', 'hash-tab-threatminer', 'hash-tab-circl', 'hash-tab-mb', 'hash-tab-ipgeo', 'hash-tab-abuseipdb'];
        const domainTabs = ['hash-tab-whois', 'hash-tab-urlscan', 'hash-tab-vt'];

        otherTabs.forEach(id => {
          const tab = document.getElementById(id);
          if (tab) tab.classList.add('hidden');
        });

        domainTabs.forEach(id => {
          const tab = document.getElementById(id);
          if (tab) tab.classList.remove('hidden');
        });

        let defaultTab = 'whois';
        document.querySelectorAll('.hash-tab').forEach(btn => {
          if (btn.getAttribute('data-hash-tab') === defaultTab) {
            btn.classList.add('active');
          } else {
            btn.classList.remove('active');
          }
        });

        document.querySelectorAll('.tab-content').forEach(content => {
          if (content.id === `tab-content-${defaultTab}`) {
            content.classList.remove('hidden');
          } else {
            content.classList.add('hidden');
          }
        });

        if (reputationResultContainer) {
          reputationResultContainer.style.borderColor = 'var(--border-color)';
          reputationResultContainer.style.boxShadow = '0 0 10px rgba(0, 242, 254, 0.1)';
        }

        if (!opts.forceRefresh) {
          const cached = await readRepCacheEntry('domain', domain);
          if (cached) { applyRepCacheEntry('domain', cached); return; }
        }
        const queries = [
          checkRdapWhois(domain),
          checkUrlscan(domain),
          checkVirusTotalDomain(domain)
        ];

        await Promise.all(queries);
        await storeRepCacheEntry('domain', domain);
      }
      else if (isHashField) {
        const hash = rawVal.split(',')[0].trim().toLowerCase();
        const len = hash.length;
        if (!isValidHash(hash)) {
          if (reputationTriggerContainer) reputationTriggerContainer.classList.add('hidden');
          if (reputationResultContainer) {
            reputationResultContainer.classList.remove('hidden');
            reputationResultContainer.classList.remove('collapsed');
            const tabsBar = document.getElementById('reputation-tabs-bar');
            if (tabsBar) tabsBar.classList.add('hidden');
            reputationResultContainer.style.borderColor = 'var(--neon-pink)';
            reputationResultContainer.style.boxShadow = '0 0 12px var(--neon-pink-glow)';
          }
          showReputationError(t('invalidHashTitle').replace('{n}', len), t('invalidHashDetail'));
          return;
        }

        resetQueriedState();
        lastQueriedHash = hash;
        if (!opts.skipHistory) addToHistory(rawVal, field);

        if (reputationTriggerContainer) reputationTriggerContainer.classList.add('hidden');
        if (reputationResultContainer) {
          reputationResultContainer.classList.remove('hidden');
          reputationResultContainer.classList.remove('collapsed');
          const tabsBar = document.getElementById('reputation-tabs-bar');
          if (tabsBar) tabsBar.classList.remove('hidden');
          showReputationResults();
          if (reputationTitleText) reputationTitleText.textContent = t('repHash');
        }

        // Configure active tabs for Hash
        const hashTabs = ['hash-tab-cymru', 'hash-tab-threatminer', 'hash-tab-circl', 'hash-tab-vt', 'hash-tab-mb'];
        const ipTabs = ['hash-tab-ipgeo', 'hash-tab-abuseipdb', 'hash-tab-whois', 'hash-tab-urlscan'];

        ipTabs.forEach(id => {
          const tab = document.getElementById(id);
          if (tab) tab.classList.add('hidden');
        });

        hashTabs.forEach(id => {
          const tab = document.getElementById(id);
          if (tab) tab.classList.remove('hidden');
        });

        let defaultTab = 'cymru';
        document.querySelectorAll('.hash-tab').forEach(btn => {
          if (btn.getAttribute('data-hash-tab') === defaultTab) {
            btn.classList.add('active');
          } else {
            btn.classList.remove('active');
          }
        });

        document.querySelectorAll('.tab-content').forEach(content => {
          if (content.id === `tab-content-${defaultTab}`) {
            content.classList.remove('hidden');
          } else {
            content.classList.add('hidden');
          }
        });

        if (reputationResultContainer) {
          reputationResultContainer.style.borderColor = 'var(--border-color)';
          reputationResultContainer.style.boxShadow = '0 0 10px rgba(0, 242, 254, 0.1)';
        }

        if (!opts.forceRefresh) {
          const cached = await readRepCacheEntry('hash', hash);
          if (cached) { applyRepCacheEntry('hash', cached); return; }
        }
        const queries = [
          checkCymruMhr(hash),
          checkThreatMiner(hash),
          checkCirclHashlookup(hash),
          checkVirusTotal(hash),
          checkMalwareBazaar(hash)
        ];

        await Promise.all(queries);
        await storeRepCacheEntry('hash', hash);
      }
  }

  if (reputationRefreshBtn) {
    reputationRefreshBtn.addEventListener('click', async () => {
      if (reputationRunning) return;
      reputationRunning = true;
      try {
        await runReputationCheck({ forceRefresh: true });
        syncIndividualBatchVerdict();
      } finally {
        reputationRunning = false;
      }
    });
  }

  if (reputationCheckBtn) {
    reputationCheckBtn.addEventListener('click', async () => {
      if (reputationRunning) return;
      reputationRunning = true;
      try {
        await runReputationCheck();
        syncIndividualBatchVerdict();
      } finally {
        reputationRunning = false;
      }
    });
  }

  // ---- Lote 6: reputacao em lote da lista de IOCs ----
  // Estado por fonte a partir do HTML das abas (mesmo sinal que o cache usa:
  // vt-error = fonte em erro; 429 no texto = limite atingido).
  function deriveSourceStates(repType, tabsHtml, reports) {
    const states = {};
    for (const tab of REP_TABS_BY_TYPE[repType] || []) {
      const html = (tabsHtml && tabsHtml[tab]) || '';
      if (html.includes('vt-error')) {
        states[tab] = (html.includes('429') || html.includes(t('rateLimit'))) ? 'rate-limit' : 'error';
      } else if (html.includes('>' + t('disabled') + '<')) {
        states[tab] = 'disabled';
      } else if (tab === 'vt' && !reports.vt && html.includes(t('notFound404'))) {
        states[tab] = 'not-found';
      } else if (tab === 'circl' && !reports.circl && html.includes(t('notFound404'))) {
        states[tab] = 'not-found';
      } else {
        states[tab] = 'ok';
      }
    }
    return states;
  }

  function currentReports() {
    return {
      cymru: lastCymruReport, threatminer: lastThreatMinerReport, circl: lastCirclReport,
      vt: lastVtReport, mb: lastMbReport, ipgeo: lastIpgeoReport,
      abuseipdb: lastAbuseipdbReport, whois: lastWhoisReport, urlscan: lastUrlscanReport
    };
  }

  function captureBatchVerdict(repType) {
    const tabsHtml = {};
    for (const tab of REP_TABS_BY_TYPE[repType] || []) {
      const div = document.getElementById('tab-content-' + tab);
      tabsHtml[tab] = div ? div.innerHTML : '';
    }
    const reports = currentReports();
    const verdict = summarizeBatchVerdict(repType, reports, deriveSourceStates(repType, tabsHtml, reports));
    verdict.fromCache = Boolean(lastCacheInfo);
    return verdict;
  }

  // Consulta individual atualiza o selo do item correspondente na lista,
  // sem quebrar o resumo do lote.
  function syncIndividualBatchVerdict() {
    if (!lastExtractedIocs || !iocPanel || iocPanel.classList.contains('hidden')) return;
    if (reputationError && !reputationError.classList.contains('hidden')) return;
    let repType = null;
    let indicator = '';
    if (lastQueriedIp) { repType = 'ip'; indicator = lastQueriedIp.toLowerCase(); }
    else if (lastQueriedDomain) { repType = 'domain'; indicator = lastQueriedDomain.toLowerCase(); }
    else if (lastQueriedHash) { repType = 'hash'; indicator = lastQueriedHash.toLowerCase(); }
    if (!repType) return;
    const plan = planIocBatch(lastExtractedIocs.groups, { limit: Number.MAX_SAFE_INTEGER });
    const matches = plan.items.filter(item => item.queryKey === repType + ':' + indicator);
    if (!matches.length) return;
    const verdict = captureBatchVerdict(repType);
    for (const item of matches) iocBatchResults[item.key] = verdict;
    renderIocPanel(lastExtractedIocs, { keepBatch: true });
  }

  // Sequencial, um indicador por vez, reusando runReputationCheck (fallback,
  // retry e rotacao de chaves) e o cache do lote 5 (item em cache nao gasta
  // rede nem mexe no painel de detalhe). Decisao de cota: se uma fonte
  // sinalizar 429/limite, o lote para apos o indicador atual e marca os
  // restantes como nao consultados, em vez de martelar a fonte a cada item;
  // as outras fontes daquele indicador ja responderam em paralelo.
  // Cancelar vale entre indicadores: o atual termina, os demais ficam
  // marcados e os resultados obtidos sao mantidos.
  async function runIocBatch() {
    if (iocBatchRunning || iocExtractRunning || !lastExtractedIocs) return;
    if (reputationRunning) { showAppToast(t('batchBusy')); return; }
    iocBatchRunning = true;
    iocBatchCancelRequested = false;
    reputationRunning = true;
    if (iocBatchCancelBtn) iocBatchCancelBtn.disabled = false;
    updateBatchButtons();
    const notices = [];
    try {
      let cache = {};
      try {
        const data = await chrome.storage.local.get('reputationCache');
        cache = data.reputationCache || {};
      } catch (err) {
        console.warn('Reputation cache read failed:', err);
      }
      const preliminary = planIocBatch(lastExtractedIocs.groups);
      const cachedEntries = new Map();
      for (const item of preliminary.items) {
        if (item.action !== 'check' || cachedEntries.has(item.queryKey)) continue;
        const entry = getValidRepCacheEntry(cache, item.repType, item.indicator, Date.now(), repCacheSignature());
        if (entry) cachedEntries.set(item.queryKey, entry);
      }
      const plan = planIocBatch(lastExtractedIocs.groups, { cachedKeys: [...cachedEntries.keys()] });
      iocBatchPlan = plan;
      iocBatchResults = initialBatchResults(plan);
      if (plan.skipped > 0) {
        notices.push(t('batchLimitNotice').replace('{skipped}', plan.skipped).replace('{limit}', plan.limit));
      }
      setBatchNotice(notices.join(' ') || null);
      const toProcess = plan.items.filter(item => item.action === 'check' || item.action === 'cache');
      const queryResults = new Map();
      let done = 0;
      let stopped = false;
      renderIocPanel(lastExtractedIocs, { keepBatch: true });
      for (const item of toProcess) {
        if (iocBatchCancelRequested) {
          iocBatchResults = markBatchRemaining(plan, iocBatchResults, 'cancelled');
          notices.push(t('batchCancelledNotice'));
          stopped = true;
          break;
        }
        done++;
        setBatchProgress(t('batchProgress').replace('{done}', done).replace('{total}', toProcess.length));
        let verdict;
        if (queryResults.has(item.queryKey)) {
          verdict = queryResults.get(item.queryKey);
        } else if (item.action === 'cache') {
          const entry = cachedEntries.get(item.queryKey);
          verdict = summarizeBatchVerdict(item.repType, entry.reports,
            deriveSourceStates(item.repType, entry.tabsHtml, entry.reports));
          verdict.fromCache = true;
        } else {
          inputValue.value = item.value;
          const field = IOC_FIELD_BY_TYPE[item.type];
          if (field) selectField.value = field;
          userHasSelectedField = true;
          inputValue.dispatchEvent(new Event('input', { bubbles: true }));
          await runReputationCheck({ skipHistory: true });
          verdict = captureBatchVerdict(item.repType);
        }
        iocBatchResults[item.key] = verdict;
        queryResults.set(item.queryKey, verdict);
        renderIocPanel(lastExtractedIocs, { keepBatch: true });
        setBatchProgress(t('batchProgress').replace('{done}', done).replace('{total}', toProcess.length));
        if (verdict.rateLimited) {
          iocBatchResults = markBatchRemaining(plan, iocBatchResults, 'rate-limit');
          notices.push(t('batchRateLimitNotice'));
          stopped = true;
          break;
        }
      }
      setBatchNotice(notices.join(' ') || null);
      if (!stopped) {
        setBatchProgress(t('batchDone').replace('{done}', done).replace('{total}', toProcess.length));
      } else {
        setBatchProgress(t('batchProgress').replace('{done}', done).replace('{total}', toProcess.length));
      }
      renderIocPanel(lastExtractedIocs, { keepBatch: true });
    } finally {
      iocBatchRunning = false;
      reputationRunning = false;
      updateBatchButtons();
      if (lastExtractedIocs) renderIocPanel(lastExtractedIocs, { keepBatch: true });
    }
  }

  // Event delegation to pivot from domain IP to IP reputation lookup
  const urlscanContentDiv = document.getElementById('tab-content-urlscan');
  if (urlscanContentDiv) {
    urlscanContentDiv.addEventListener('click', (e) => {
      const trigger = e.target.closest('.pivot-ip-trigger');
      if (trigger) {
        const ip = trigger.getAttribute('data-ip');
        if (ip) {
          if (inputValue) inputValue.value = ip;
          if (selectField) selectField.value = 'source_ip';
          userHasSelectedField = true;
          updateOutputs();
          if (reputationCheckBtn) {
            reputationCheckBtn.click();
          }
        }
      }
    });
  }

  // Load VT Configurations initially
  await loadSettings();

  // Lote 7: introducao so na primeira abertura de instalacao nova.
  await maybeShowOnboarding();

  // Ensure the search input is focused on load and scroll to top
  if (inputValue && (!onboardingPanel || onboardingPanel.classList.contains('hidden'))) {
    inputValue.focus();
    window.scrollTo({ top: 0, left: 0, behavior: 'instant' });
  }
});
