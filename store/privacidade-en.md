# Privacy Policy — SiemTool

Last updated: December 21, 2026.

SiemTool is a browser extension that translates queries across SIEM platforms and checks indicator reputation (IP, domain and hash). This policy explains what data leaves your browser, when, and where it goes.

## What the extension does NOT do

- No telemetry, analytics or usage tracking.
- Nothing is queried automatically when the panel opens.
- It does not read the content of pages you visit, with one exception you trigger: when you click "Extract IOCs from page", the visible text of the active tab is read and scanned locally for indicators (IP, domain, URL, hash, email). Nothing from that read leaves your browser or is stored by itself; extracted indicators are only sent if you then trigger a check (single or batch, below). The context menu only uses the text you select and ask to translate.
- Your API keys, history and settings are never synced or sent to the developer.

## What stays in your browser

Stored locally (`chrome.storage.local`, never synced):

- SIEM display preferences.
- History of your last searches and checks (up to 20 indicators), erasable in settings.
- A local cache of reputation results for up to 6 hours (up to 50 indicators), so the same check is not repeated against the sources; erasable in settings under "Clear reputation cache". Clearing history does not clear the cache, and vice versa.
- If you export your settings, the generated file stays wherever you save it: it never includes history or cache, and only includes API keys if you use the specific button and confirm the secret warning. Importing a settings file only changes what is in it.
- API keys you enter yourself (VirusTotal, MalwareBazaar, AbuseIPDB), erasable in settings.
- A cache of your public IP for up to 1 hour, only if you click the "IP: consultar" badge.

## What is sent to third parties, and when

Only when you trigger a reputation check, the indicator (IP, domain or hash) is sent to that check's sources:

- Hash: Team Cymru (via Cloudflare DNS; if it fails, via Google DNS), ThreatMiner, CIRCL Hashlookup and, if configured, VirusTotal and MalwareBazaar.
- IP: geolocation service (FreeIPAPI; if it fails, ipwho.is) and, if configured, AbuseIPDB and VirusTotal.
- Domain: WHOIS/RDAP (who-dat; if it fails, official RDAP via rdap.org, which redirects to the domain's registry), urlscan.io and, if configured, VirusTotal.
- Public IP: api.ipify.org (if it fails, api64.ipify.org), only when you click its badge.
- Batch check: when you click "Check all" on the extracted IOC list, up to 25 indicators per run are checked one at a time against the same sources above (a URL checks its host; email is not sent to any source). An indicator with a valid result in the local cache is not checked again. If a source hits its rate limit, the batch is stopped.

Each service receives only the indicator and, when applicable, your API key for that service. Their handling follows their own privacy policies. Do not submit indicators you cannot share with these sources.

## Contact

Privacy questions: contato@perciocastelo.com.br
