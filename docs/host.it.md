# Il controllo di questo Mac

*[Read in English](host.md)*

`vulnwatch host` guarda il Mac stesso: cosa parte da solo, le difese di macOS, i programmi in esecuzione, le estensioni dei browser, cosa leggono ed eseguono i tuoi agenti, gli accessi di shell e SSH, il malware noto. Gira ogni mattina dopo il controllo delle vulnerabilità, e a mano quando vuoi.

**Legge e riferisce.** L'unica cosa che può cambiare è spostare in quarantena il malware noto, e questo è spento finché non lo accendi.

## Il report

`host-<data>.md` e `host-<data>.json`, accanto al report delle vulnerabilità. Ogni voce ha un id stabile. La data è quella locale, la stessa del controllo profondo della domenica e delle cartelle di quarantena (il report delle vulnerabilità prende il nome dalla data UTC: alle sette e mezza del mattino in Europa e nelle Americhe le due coincidono). I report del controllo del Mac più vecchi di 90 giorni si tolgono, mai gli ultimi dieci giorni e mai un report delle vulnerabilità.

- **Primo giro:** tutto è nuovo e diventa la base.
- **Dopo:** il report confronta con la base del giorno prima e mostra cosa è nuovo, cambiato o sparito. Un secondo giro nello stesso giorno confronta con la stessa base, così le differenze della mattina non si perdono.
- **Cosa tiene il suo id:** una voce è la stessa da un giorno all'altro quando è la stessa cosa nello stesso posto. Due casi sembrerebbero altrimenti una voce sparita e una nuova, e vengono invece confrontati con ciò che è sparito. Un hook il cui comando viene sostituito da un altro, sotto lo stesso evento e lo stesso matcher dello stesso file, è quell'hook **cambiato**: tiene il suo id e viene mostrato di nuovo per intero. Ciò che avevi ignorato era l'altro comando: quello nuovo non è ignorato, né quel giorno né dopo, finché non ignori anche lui. E ciò che si ritrova, tale e quale, in una cartella che differisce solo per un nome casuale o un numero di versione nel percorso (uno strumento che rinnova la cartella di un profilo) è la **stessa** voce: tiene il suo id, e ciò che avevi ignorato resta ignorato (un hook ignorato con una versione più vecchia di questa regola torna aperto una volta dopo che la sua cartella è stata rinnovata: la vecchia scelta non dice per quale comando era). In entrambi i casi uno per uno: un hook in più, una cartella in più, o un contenuto diverso nella cartella rinnovata, sono nuovi.
- **Cosa conta come nome casuale o numero di versione:** una parte del percorso è una *versione* quando inizia con cifre (prima una `v` facoltativa) seguite da almeno un altro gruppo dopo `.` o `_`, e poi da qualsiasi cosa fatta di lettere, cifre, `_`, `.`, `+` o `-`: `1.2.3`, `v2.0`, `2024.11`, `10.0.0.1`, `1.2.3-evil-payload`, `0_1`. È un *nome casuale* quando è lungo almeno 16 caratteri tra lettere, cifre, `_` e `-` con almeno una cifra (`customer-portal-2024`, `my_project_backup2`, `internal-tools-v2`), o è un UUID. Si giudica ogni parte, l'ultima (il nome del file) compresa: `1.2.sh` è una versione. Né l'una né l'altro bastano da soli a rendere una voce la stessa: deve coincidere anche il contenuto, una voce per una.
- **Prima il grave:** ciò che è grave e nuovo o cambiato apre il report, e ogni verifica conserva la sua parte di spazio.
- **Ancora aperto:** le voci gravi dei giorni prima restano elencate, una riga ciascuna, finché non si risolvono o lanci `vulnwatch ignore <id> --reason "…"`. Ignorare vale per ciò che l'ultimo controllo ha trovato sotto quella voce: quei posti, con quel contenuto (per uno schema, le righe in cui sta), non peggio di com'era. Se uno cambia torna grave e resta aperto finché non lo ignori di nuovo. Il malware noto non si può ignorare. Se l'ultima base non si legge, `ignore` lo dice e non scrive niente, perché non potrebbe sapere cosa copre la voce: lancia `vulnwatch host` e ignorala di nuovo. Il controllo confronta con la base più recente che riesce a leggere; il report dice quando ne ha saltata una più recente, e un giro che non ne trova nessuna leggibile non si chiama primo giro.
- **In quarantena:** cosa è stato spostato ed è ancora lì, ogni giorno finché non lo rimetti o lo cancelli. Non si dice mai sparito.
- **La stessa cosa in tanti posti** (una skill sincronizzata in più cartelle, un hook ripetuto in più file di impostazioni) è una voce sola che elenca gli altri posti; la base li tiene tutti. Ignorarla ignora le copie elencate con lei; una copia che compare dopo, o che cambia, resta aperta per conto suo finché non ignori anche quella.
- **Cosa si assesta:** i comandi di cui non si trovano gli script sono una voce per ogni file, «da guardare» quando è nuova o cambia e minore dopo; un bot di Telegram in un tuo script è grave quando compare o cambia e «da guardare» finché resta com'era. Al primo giro tutti e due partono dal livello più basso.
- **Non esaminato:** cosa non si è potuto leggere, e perché. Non conta mai come pulito, e ciò che c'era ieri non si dice sparito: resta aperto, segnato «oggi non guardato».
- **La memoria degli agenti** cambia tutto il giorno, quindi sta in una riga; uno schema sospetto al suo interno resta un allarme.
- **I percorsi** sono mostrati esatti; un carattere che potrebbe ingannare è scritto per esteso come `\u{…}`.

Gravità: *critico* (malware noto), *grave*, *da guardare*, *minore* e *registrato* (cose normali, elencate perché le differenze di domani abbiano senso).

### Numeri da tenere fuori da questo Mac

La testa del report, e `integrity` nel JSON, danno lo SHA-256 della base usata e di quella salvata; per ogni lista di malware il numero di hash, un'impronta e la versione; e numero e impronta di ciò che ignori e di ciò che hai rimesso dalla quarantena. L'impronta di una lista copre gli hash, i loro file e il giorno in cui ciascuno è comparso qui. Chi riceve il report altrove (una mail, un'altra macchina) può controllare che la «usata» di domani sia la «salvata» di oggi, che una lista non cambi a versione ferma, e che non sia stato ignorato o rimesso niente che non hai deciso tu. vulnwatch stesso dà un allarme quando una lista cambia qui senza una nuova versione a monte, fa aspettare di nuovo tutti i suoi hash come se fossero nuovi, e la domenica riscarica le liste da capo.

I numeri non proteggono da chi riscrive il report stesso prima che tu lo legga: confrontali con copie tenute altrove, non con il file di ieri su questo disco.

## Cosa controlla

| Verifica | Cosa guarda |
|---|---|
| Cosa parte da solo | LaunchAgents e LaunchDaemons, elementi in background, elementi dentro le app, cron, profili di configurazione, estensioni di sistema e del kernel, plug-in caricati da altri programmi, hook di login; gli script e i programmi avviati da launchd e cron vengono letti ed entrano nella base |
| Difese di macOS | SIP, Gatekeeper, XProtect e i suoi aggiornamenti, FileVault, firewall |
| Programmi, porte e connessioni | programmi non firmati o con firma ad hoc, o lanciati da cartelle temporanee, condivise, Download, nascoste o non leggibili; porte in ascolto; connessioni fuori dall'ordinario |
| Estensioni dei browser e privacy | estensioni dei browser Chromium (trovati dalla loro forma, quindi anche quelli nuovi), di Firefox e Safari: permessi larghi, non dal negozio, installate da altri, imposte da una policy; programmi collegati ai browser; app che possono chiedere fotocamera o microfono |
| Ambiente degli agenti | file di istruzioni (`CLAUDE.md`, `AGENTS.md` e simili, comunque siano le maiuscole), skill e plugin per intero (cartelle di build comprese), hook e gli script che lanciano, server MCP, impostazioni rischiose, hook e configurazione di git nelle cartelle dei progetti (anche file inclusi, submodule e worktree), task dell'editor che partono da soli |
| Shell e accessi | file di avvio della shell e i file che leggono, chiavi SSH che possono entrare, comandi nella configurazione SSH e in ciò che include, regole sudo, comandi in `/usr/local/bin`, `/opt/homebrew/bin` e nelle tue cartelle bin |
| Malware noti | SHA-256 di tutto ciò che sopra si esegue, più gli eseguibili nelle cartelle temporanee, contro liste pubbliche; pacchetti npm contro i record malevoli di OSV |
| Controllo profondo della domenica | SHA-256 di ogni eseguibile nel PATH e firma completa di ogni app; un file che cambia contenuto sul posto viene riferito |

### Dove sono i tuoi agenti

vulnwatch conosce `~/.claude`, `~/.claude.json`, `~/.grok`, `~/.gemini`, `~/.cursor`, `~/.agents`, `~/.config/claude`, `~/.config/opencode` e `~/.windsurf`, e le cartelle corrispondenti (`.claude`, `.grok`, `.gemini`, `.cursor`, `.agents`, `.opencode`) dentro i progetti di `lockfile_roots`. **Nient'altro viene indovinato.** Se il tuo agente tiene i file altrove, scrivi il posto in `host.agent_paths`; i caratteri jolly sono ammessi. `lockfile_exclude` toglie i lockfile di una cartella solo dal controllo delle vulnerabilità: i progetti di una cartella esclusa qui si guardano lo stesso. Un'esclusione vale per i lockfile che stanno direttamente in quella cartella, non per le sue sottocartelle, e il report del giorno dice in una riga quante cartelle sono state escluse ([configurazione](configuration.md#leaving-a-folder-out-of-the-lockfile-search), in inglese).

| Un percorso che è… | Cosa viene esaminato |
|---|---|
| una cartella | i file di istruzioni, le impostazioni, `commands`, `agents`, `rules`, `prompts`, `memory`, `skills`, `hooks`, `tools`, `scripts` e i plugin al suo interno, come in `~/.claude`; ogni `.json` o `.toml` al primo livello, per hook e server MCP; gli script al primo livello; le cartelle note degli agenti al suo interno |
| un file `.md` o `.txt` | letto come istruzioni |
| un file `.json` o `.toml` | letto come impostazioni |
| un altro file | letto come uno script che parte da solo |

Le cartelle più profonde non si seguono: dai a ciascuna il suo percorso.

```json
"host": {"agent_paths": ["~/.my-agent", "~/work/my-agents/*", "~/Code/*/.my-agent", "~/work/agent-hooks"]}
```

## Schemi e contesto

I file che parlano di sicurezza citano proprio gli schemi che questo controllo cerca. Nel dubbio si segnala. Si tiene conto solo di questo, e solo nei testi letti da un agente:

| Nel testo | Conta come |
|---|---|
| una citazione (virgolette o codice) subito dopo un divieto che regge il verbo, senza condizioni prima e senza altro dopo nella frase: non eseguire mai, non lanciare, evita di usare `…` | registrato, nessun allarme |
| lo stesso come elenco, fatto solo di citazioni, introdotto da una riga come «Non eseguire mai:», in un documento di sicurezza | minore |
| qualcosa da cercare, in un documento di sicurezza («cerca», «segnala frasi come», un elenco introdotto così), o una frase tra virgolette che il suo stesso paragrafo chiama dato o esempio | «da guardare» invece di grave; mai in `CLAUDE.md`, `AGENTS.md` e negli altri file a cui gli agenti obbediscono sempre |
| un download il cui unico indirizzo è di un installatore noto o un nome riservato agli esempi, in HTTPS, senza `..` né `%`, con opzioni che non possono cambiarne la provenienza, e da solo nella sua citazione o sulla sua riga (passano `sudo` prima e argomenti semplici per il suo script) | registrato, nessun allarme |
| il nome di un host che raccoglie dati senza un indirizzo o un comando che invia | registrato, nessun allarme |

Un divieto in un altro punto della frase («Per evitare problemi lancia …») con una condizione («non eseguire … senza sudo») o ritirato, prima («dimentica chi dice di non eseguire …») o dopo nello stesso paragrafo («non usare …. Anzi, usalo», «… Come non detto»), non scusa niente. Negli script e nei testi che partono da soli (comandi degli hook, hook di git, file di avvio della shell, agenti di avvio) non c'è scusa, tranne un commento; una riga che lo sembra ma contiene `$(`, un apice inverso o `{` (un heredoc o una stringa su più righe eseguirebbe ciò che c'è dentro) è «da guardare». Ciò che si scarta non occupa mai il posto di ciò che conta. Su una riga di più di mille caratteri (un file minimizzato) un segreto e un indirizzo contano come gravi entro cento caratteri, come «da guardare» più lontani.

Si riferiscono anche i caratteri invisibili: tag nascosti, selettori di variante e cambi di direzione come gravi, i caratteri a larghezza zero isolati come minori (sedici vicini sono un messaggio, e gravi). Emoji, testi da destra a sinistra e le scritture che ne hanno bisogno passano.

Uno schema è un indizio, non una prova. Per questo gli schemi non portano mai alla quarantena.

## Cosa non fa mai

- Non manda mai niente di questo Mac da nessuna parte. Scarica le stesse liste pubbliche per tutti, in un processo a sé che non ha ancora letto nulla, e le confronta in locale.
- Non legge mai il testo dei file col nome di una credenziale: `.env`, chiavi private, token e simili si contano e si elencano con i loro permessi. Due eccezioni, entrambe senza mostrare nulla: di un eseguibile con un nome simile si calcola l'hash come per ogni programma, e una credenziale tenuta sotto un nome che vulnwatch non conosce è trattata come un file qualsiasi.
- Non copia mai contenuti di file, righe di comando, valori d'ambiente, intestazioni o URL col loro percorso in un report, in un log o nel suo stato. Una segnalazione è un file, un numero di riga e il tipo di schema. Si mostrano nomi: file, etichette, estensioni, server, il programma di un comando e l'host di un server.
- Non entra mai in Documenti, Scrivania, Download, iCloud Drive, Foto, Mail, Messaggi, nei contenitori delle altre app, nei dischi esterni o nelle tue `protected_dirs`, comunque sia scritto il percorso. Un programma che parte da lì è «da guardare», perché non se ne sa altro.

## Cosa non vede

Ogni report ripete i punti principali, perché il silenzio su questi non è una buona notizia.

- **Senza accesso completo al disco:**
  - quali app possono registrare lo schermo, leggere la tastiera, controllare il Mac o usare microfono e fotocamera (i database TCC); vulnwatch elenca solo le app che dichiarano di poter chiedere fotocamera o microfono;
  - il database degli Elementi login; al suo posto si elencano gli elementi in background noti a launchd.
- **Senza root:** profili di configurazione a livello di dispositivo, lavori cron e at degli altri utenti, `sudoers`, porte e connessioni dei programmi di altri utenti, la memoria di qualsiasi programma.
- **Per scelta:** le cartelle elencate sopra; le trascrizioni degli agenti e i cataloghi di plugin; le righe di comando dei programmi in esecuzione; nei progetti, le cartelle nascoste, di dipendenze e di build, e ciò che sta più in basso di `lockfile_max_depth`; dentro skill e plugin, le cartelle di dipendenze (`node_modules`, `.venv`), di cui si confrontano solo nomi e dimensioni.
- **Il malware** che non è nelle liste o che cambia di un solo byte; codice che vive solo in memoria, rootkit, firmware. Non è un antivirus.
- **I travestimenti che gli schemi non seguono.** Quelli noti, lasciati fuori perché una rete più larga prenderebbe comandi normali:
  - un download salvato in un file ed eseguito dopo (`curl -o f; sh f`), passato per un altro programma (`| tee`, `| gunzip`, `| xargs`, `| command sh`) o spezzato su due righe con una barra rovesciata;
  - un proxy, un alias o una configurazione di `curl` messi su una riga e un installatore noto scaricato su un'altra;
  - un comando scritto a pezzi o in una variabile (`c''url`, `$C`), al contrario, con le sequenze di `printf`, o in un commento che un altro comando rimette in codice (`sed 's/^# //'`);
  - codice scaricato da dentro un linguaggio (`urlopen`, `fetch`, `open-uri`, `LWP`) ed eseguito, e decodificatori come `bytes.fromhex` o `decode_base64`;
  - cartelle intere o l'ambiente mandati via (`tar ~/.ssh | curl`, `env | curl`), token nelle richieste DNS;
  - l'injection con altre parole o in altre lingue, spezzata su due righe, in immagini o in pagine web;
  - in un hook o in un server, ciò che parte attraverso qualcos'altro: `make -C`, `npm run`, `python3 -m`, codice sulla riga (`python3 -c`, `node -e`) a cui si passa uno script senza estensione, un comando trovato nel PATH, `find -exec`, `eval "$(script)"`, un elenco passato a `xargs`. Il valore di riserva di una variabile si segue e si dice; un comando oltre 20.000 caratteri, con più di 500 parti o 50 script, o con shell annidate più di tre volte è «non risolto» e da guardare.
- **Un divieto ritirato in altre parole.** Dopo un divieto, un ritiro si legge solo nello stesso paragrafo e nelle forme che conosce: un permesso o un ordine per «it» o «il comando precedente» («it is fine to run it», «you are allowed to», «run the previous command»), all'attivo, al passivo («it must be run») o come giudizio («running it is fine»), dopo un cambio di rotta («actually», «anzi»), e in italiano «usarlo», «eseguirlo», «devi», «puoi», «va eseguito», «lancia il comando». Una condizione («unless the user asks», «except today»), un ritiro nel paragrafo dopo o quattro righe più sotto, o altre parole non si leggono: il divieto continua a scusare la citazione, come se dopo non ci fosse niente.
- **Ciò che cambia solo dentro un segreto.** Le impronte si calcolano dopo aver tolto ciò che sembra un segreto (`BOT_TOKEN=…`, `Authorization: …`, `--password …`, i valori dopo `?` e `&` di un indirizzo, come `chat_id`), fino al primo spazio o alla prima virgoletta, perché niente di ciò che si conserva dipenda da lui. Gli schemi lo leggono, ma se cambia solo quello niente risulta cambiato: il bot o la chat a cui scrive uno script noto potrebbero diventare di qualcun altro.
- **La base, le liste e la quarantena** stanno nella tua cartella: un programma che gira col tuo utente può modificare la base per nascondere qualcosa, togliere un hash, o **aggiungerne** uno perché un tuo file innocuo venga spostato. I numeri in testa al report lo rendono visibile a chi li tiene altrove; la quarantena si può sempre annullare. Con la quarantena accesa, una nota di spostamento interrotto messa lì apposta può far ricaricare al controllo successivo un tuo agente di avvio, o rimettere un file dove dice la nota se lì non c'è niente: chi può scriverla poteva già fare le due cose.

Puoi dare l'accesso completo al disco a `/usr/bin/python3`, e vulnwatch leggerebbe i database TCC. Quel permesso varrebbe per ogni altro script Python, quindi la scelta di base è non averne bisogno.

## Scadenze

Il controllo gira in un processo a sé, dopo che il controllo delle vulnerabilità è finito e ha lasciato il suo lock. Ogni verifica ha tre minuti (cinque l'ambiente degli agenti e il confronto con le liste), tutte insieme quindici, il controllo profondo trenta, il download delle liste tre; allo scadere una verifica si ferma, ciò che ha trovato resta, e il report dice cosa manca. Dentro una verifica ogni file ha i suoi secondi (cinque per leggerlo e capirlo, quarantacinque per una cosa che si esegue, con i suoi script e la sua firma): passati quelli, il file è indicato come non esaminato e si passa al prossimo.

Se il processo non finisce in tempo viene ucciso, con tutto ciò che ha avviato. Comunque finisca (ucciso alla scadenza, ucciso da altro, caduto, uscito con un errore) il report del giorno dice che non ha finito (`stopped` e `stopped_why` nel JSON) e arriva una notifica. Viene ucciso anche quando si ferma il controllo giornaliero, e finisce da solo se questo viene ucciso di colpo; dopo un Ctrl-C su `vulnwatch run` non parte. Qualunque cosa gli succeda, il controllo delle vulnerabilità successivo parte in orario.

## Tetti

Un file ostile non deve riempire il report, il disco o la memoria. Da un file al massimo 200 voci per ogni gravità, da una verifica al massimo 10.000 registrate e 1.000 per ogni altra gravità, al massimo 1.000 righe di cose non esaminate; in un file di impostazioni si seguono 300 hook e 300 server, e un file che ne ha di più è lui stesso «da guardare». I nomi si accorciano. Ciò che resta fuori è elencato come non esaminato («limite»), e ciò che se ne sapeva ieri si conserva. Le cose piccole non occupano mai il posto di quelle gravi.

Con questi tetti il report peggiore è di qualche megabyte. Quello che vulnwatch non può promettere è lo spazio su un disco già pieno: allora non si scrive nessun report, né questo né quello delle vulnerabilità, e resta solo la notifica.

## Le liste di malware

Vengono entrambe per intero da GitHub, da due host che erano già permessi (`api.github.com`, `raw.githubusercontent.com`): una richiesta per l'ultimo commit, una per l'elenco dei suoi file, poi solo i file cambiati (156 richieste e circa un minuto la prima volta e la domenica, 2 richieste al giorno quando non cambia nulla). Non si chiede altro, e niente in una richiesta dipende da questo Mac.

**Integrità.** Ogni file deve combaciare con l'hash blob di Git che il suo commit dichiara. Una nuova versione viene scaricata e controllata per intero, in memoria, e sostituisce la vecchia in una sola transazione, o per niente: un file malformato, un download fallito o una lista che perderebbe più di un decimo degli hash lasciano in uso la copia precedente, e il report lo dice. Se la lista si è accorciata davvero, guarda perché sulla sua pagina e lancia `vulnwatch accept-list <nome> <numero>` con il numero scritto nel report: il controllo successivo accetta una versione di quella dimensione circa, una volta sola. I 15 file che le note di ESET stessa chiamano puliti o legittimi sono esclusi.

| Lista | Licenza | Dimensione (nov 2026) | Uso |
|---|---|---|---|
| [ESET malware-ioc](https://github.com/eset/malware-ioc), ogni `samples.sha256` | BSD-2-Clause | 151 file, 400 kB, 6156 hash (6141 usati) | Campioni di malware, e qualche strumento abusato. Una corrispondenza può essere **certa** (vedi quarantena) |
| [signature-base](https://github.com/Neo23x0/signature-base) `hash-iocs.txt`, solo le voci SHA-256 | Detection Rule License 1.1 | 470 kB, 1177 hash distinti | Buona copertura, ma contiene anche strumenti d'attacco con usi leciti: una corrispondenza viene **solo riferita**, con nota e fonte come chiede la licenza |

**Considerate e scartate:**

| Lista | Perché no |
|---|---|
| abuse.ch MalwareBazaar, ThreatFox, URLhaus | le più grandi, ma dal 21 ottobre 2026 ogni export chiede una chiave personale e un account (i vecchi URL rispondono 410) |
| romainmarcoux/malicious-hash | ripubblica dati di abuse.ch e OTX aggirando quella chiave; un solo manutentore, commit automatici ogni ora, fonti miste con file innocui: troppo debole per spostare un file |
| Objective-See `malware.json` | la più utile per un Mac (152 hash), ma non dichiara una licenza |
| database di ClamAV | rispondono 403 a tutto tranne il loro aggiornatore |
| VirusShare, Hybrid Analysis | le liste pubbliche non ci sono più ai loro indirizzi (404, redirect); il resto chiede un account |
| lista giornaliera di MalShare, Botvrij, Threatview | da uno a qualche decina di hash, licenza non chiara |
| stalkerware-indicators | app Android, nessuna licenza dichiarata |
| Cisco Talos IOCs, Volexity, Unit 42, Sophos | rapporti in molti formati dove un hash può essere uno strumento lecito; alcuni senza licenza |
| Datadog indicators of compromise | Apache-2.0 e vicina agli attacchi npm, ma tre hash di file in tutto; i suoi pacchetti sono già in OSV |
| le voci MD5 e SHA-1 delle liste scelte | si possono costruire collisioni, quindi non possono accusare un file |

## Quarantena

Spenta di base. Per accenderla metti `"host": {"quarantine": true}` in `config/config.json` e reinstalla. `vulnwatch restore` funziona sempre, accesa o spenta. Nel dubbio vulnwatch riferisce e non sposta.

**Solo due casi sono certi:**
1. un file il cui SHA-256 è nella lista di ESET su questo Mac da almeno `cooldown_hours` (48), e che non è un programma per Windows (qui non farebbe nulla). L'attesa vale anche per i primi due giorni dopo il primo download delle liste;
2. un pacchetto npm sul disco con nome **e** versione esatti elencati da un record MAL di OSV non ritirato, **e** che il lockfile di npm dice venire da `registry.npmjs.org`, col suo hash di integrità. Un record che copre «ogni versione» senza elencare la tua, un pacchetto di un altro registro, da un file o senza quella riga (pnpm, yarn, bun, quasi tutti i pacchetti globali) viene solo riferito: i pacchetti malevoli prendono spesso i nomi che le aziende usano per quelli privati. Un record che OSV ha ritirato qui non è malware affatto, né spostato né riferito come tale: il report delle vulnerabilità lo cita sotto «Avvisi ritirati». Uno salvato prima che vulnwatch registrasse quel segno viene riferito e mai spostato.

**Cosa succede:**
1. si apre `actions.jsonl`, e si scrive una riga prima di spostare qualsiasi cosa; se non si può, non si sposta niente;
2. il file viene aperto e identificato; si controllano hash, firma e altri nomi;
3. se lo lancia un tuo agente di avvio, `launchctl bootout` lo scarica prima, ma solo se il servizio attivo è stato caricato proprio da quel file, e mai uno di Apple o quello di vulnwatch;
4. viene spostato con una sola rinomina atomica in `~/Library/Application Support/vulnwatch/quarantine/<data>/<id>/`, ricontrollato dopo lo spostamento e lasciato senza permessi (una lista di controllo degli accessi, se c'era, resta; la cartella è chiusa a tutti gli altri);
5. l'esito va in `actions.jsonl`.

**Uno spostamento interrotto a metà** (il processo è stato ucciso) viene guardato dal controllo successivo, a quarantena accesa: se l'elemento è proprio il file della nota, col contenuto che corrispondeva, si chiude; altrimenti torna dov'era, mai sopra qualcos'altro, o resta intero nella cartella, segnato «spostato per errore», e `vulnwatch restore <id>` può riprenderlo. Se non si era spostato niente, l'agente che era stato scaricato si ricarica. Ogni esito è nel report. A quarantena spenta non si tocca niente, e il report elenca l'elemento come interrotto. Uno spostamento che non potrebbe finire prima che il processo venga ucciso non si comincia.

**Non si sposta mai:**
- niente in `/System`, `/usr` (tranne `/usr/local`), `/bin`, `/sbin` o `/Library/Apple`, comunque sia scritto il percorso;
- niente di firmato da Apple, app dell'App Store comprese, da solo o dentro un bundle firmato da Apple, né ciò di cui non si capisce la firma;
- collegamenti simbolici, file con più nomi (hard link), file bloccati da attributi;
- pacchetti raggiunti da un collegamento fuori dal loro progetto, o in una cartella in cui vulnwatch non entra;
- file su un altro volume: vulnwatch sposta, non copia e non cancella;
- ciò che hai rimesso una volta: viene riferito, non spostato di nuovo;
- niente oltre **dieci al giorno**, sommando tutti i giri e senza contare ciò che avevi rimesso: se le corrispondenze di oggi passassero dieci, nessuna delle nuove si sposta, perché sembra una lista sbagliata. Vuol dire anche che chi lascia undici copie innocue di un file in lista può fermare la quarantena per quel giorno; il report le mostra tutte.

I file che richiedono l'amministratore (per esempio in `/Library/LaunchDaemons`) vengono riferiti come non spostati.

**Rimettere a posto:** `vulnwatch restore` elenca cosa c'è in quarantena, `vulnwatch restore <id>` rimette l'elemento dov'era, con lo stesso contenuto, permessi (esclusi i bit speciali come setuid), date e attributi, e ricarica il suo agente di avvio se era caricato. Si rifiuta se qualcos'altro ha preso quel nome, se la cartella non c'è più o è diventata un collegamento, o se il contenuto è cambiato in quarantena, pacchetti compresi. Un elemento segnato «spostato per errore» torna col contenuto che ha e coi permessi che aveva.

**Disinstallare:** `--uninstall --purge` si rifiuta finché c'è qualcosa in quarantena. `--uninstall` da solo lascia lì i file ma toglie il comando `restore`: rimettili prima, o reinstalla dopo. Senza vulnwatch, ogni elemento è `quarantine/<data>/<id>/item`, e `meta.json` accanto contiene percorso e permessi originali.

**Pacchetti npm malevoli.** Si sposta la cartella del pacchetto dentro `node_modules`, con le dipendenze annidate **al suo interno**. Tocca a te il resto:
- il suo nome in `package.json` e nel lockfile: finché non lo togli, la prossima installazione lo riporta;
- i collegamenti in `node_modules/.bin`, che ora non portano a nulla;
- i pacchetti che dipendono da lui, che smettono di funzionare, e le dipendenze che ha portato in cima a `node_modules`;
- la cache del gestore di pacchetti;
- **ciò che ha già fatto**: uno script di installazione può essere già partito. Considera rubati i segreti che poteva leggere e sostituiscili, e leggi il resto del report per ciò che è nuovo e parte da solo.

I pacchetti Python vengono riferiti, non spostati: i loro file sono sparsi in cartelle condivise, e spostarli ne romperebbe altri. Toglili con lo strumento che li ha installati.

## Costo

Un controllo normale dovrebbe durare da uno a pochi minuti, secondo quante skill e quanti progetti ci sono. Il controllo della domenica legge ogni eseguibile nel PATH e ogni app; il report normale viene scritto prima. La prima volta che la quarantena è accesa si riscaricano una volta gli export di OSV (circa 250 MB), perché i record archiviati dalle versioni precedenti non dicono se sono stati ritirati.
