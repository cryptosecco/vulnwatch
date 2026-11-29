"""Fixed texts for the codes the checks produce, in English and Italian. No external text here."""
from typing import Dict, List, Tuple

from ..i18n import t

KINDS: Dict[str, Tuple[str, str]] = {
    "launch_agent": ("launch agent", "agente di avvio"),
    "launch_daemon": ("launch daemon", "demone di avvio"),
    "background_item": ("background item", "elemento in background"),
    "embedded_item": ("background item inside an app", "elemento in background dentro un'app"),
    "cron": ("cron line", "riga di cron"),
    "cron_file": ("scheduled-jobs file", "file di lavori pianificati"),
    "profile": ("configuration profile", "profilo di configurazione"),
    "mdm": ("device management (MDM)", "gestione remota del dispositivo (MDM)"),
    "managed_preference": ("managed preference", "preferenza gestita"),
    "system_extension": ("system extension", "estensione di sistema"),
    "kernel_extension": ("kernel extension", "estensione del kernel"),
    "plugin": ("plug-in loaded by other programs", "plug-in caricato da altri programmi"),
    "helper": ("privileged helper", "helper con privilegi"),
    "login_hook": ("login hook", "hook di login"),
    "defense": ("macOS defence", "difesa di macOS"),
    "process": ("running program", "programma in esecuzione"),
    "listener": ("listening port", "porta in ascolto"),
    "connection": ("network connection", "connessione di rete"),
    "extension": ("browser extension", "estensione del browser"),
    "native_host": ("browser native host", "programma collegato al browser"),
    "privacy_grant": ("privacy permission", "permesso di privacy"),
    "privacy_declared": ("app that can ask for a privacy permission", "app che può chiedere un permesso di privacy"),
    "instructions": ("instructions read by agents", "istruzioni lette dagli agenti"),
    "agent_memory": ("agents' memory", "memoria degli agenti"),
    "text_pattern": ("suspicious pattern in a file", "schema sospetto in un file"),
    "skill": ("skill", "skill"),
    "plugin_dir": ("agent plugin", "plugin di un agente"),
    "tools": ("agent tools", "strumenti di un agente"),
    "hook_dir": ("hook scripts", "script degli hook"),
    "hook": ("agent hook", "hook di un agente"),
    "autorun": ("program that starts by itself", "programma che parte da solo"),
    "hook_script": ("script run by a hook or a server", "script lanciato da un hook o da un server"),
    "unresolved": ("commands whose scripts cannot be found", "comandi di cui non si trovano gli script"),
    "mcp": ("MCP server", "server MCP"),
    "setting": ("agent setting", "impostazione di un agente"),
    "config": ("agent configuration", "configurazione di un agente"),
    "git_hook": ("git hook", "hook di git"),
    "git_config": ("git configuration", "configurazione di git"),
    "auto_task": ("editor task that starts by itself", "task dell'editor che parte da solo"),
    "secret": ("credential file (not opened)", "file di credenziali (non aperto)"),
    "shell_file": ("shell startup file", "file di avvio della shell"),
    "authorized_key": ("SSH key that may log in", "chiave SSH che può entrare"),
    "ssh_config": ("command in the SSH configuration", "comando nella configurazione SSH"),
    "sudoers_file": ("sudo rules file", "file di regole sudo"),
    "sudoers_rule": ("sudo rule", "regola sudo"),
    "command": ("command on the PATH", "comando nel PATH"),
    "known_malware": ("known malware", "malware noto"),
    "malicious_package": ("malicious package", "pacchetto malevolo"),
    "executable": ("executable on the PATH", "eseguibile nel PATH"),
    "app_signature": ("app signature", "firma di un'app"),
    "list_changed": ("malware list", "lista di malware"),
}

REASONS: Dict[str, Tuple[str, str]] = {
    "place_temp": ("runs from a temporary folder", "parte da una cartella temporanea"),
    "place_downloads": ("runs from Downloads", "parte da Download"),
    "place_shared": ("runs from the Shared folder", "parte dalla cartella Condivisa"),
    "place_volume": ("runs from an external disk or a disk image", "parte da un disco esterno o da un'immagine disco"),
    "place_protected": ("starts from a folder vulnwatch does not enter, so nothing else is known about it",
                        "parte da una cartella in cui vulnwatch non entra, quindi non se ne sa altro"),
    "place_hidden": ("sits in a hidden folder", "sta in una cartella nascosta"),
    "sign_unsigned": ("not signed", "non firmato"),
    "sign_adhoc": ("ad hoc signature, nobody vouches for it", "firma ad hoc, nessuno ne risponde"),
    "sign_untrusted": ("signed with a certificate Apple did not issue", "firmato con un certificato non emesso da Apple"),
    "sign_invalid": ("the signature is broken: the content changed after signing", "firma rotta: il contenuto è cambiato dopo la firma"),
    "sign_unknown": ("the signature could not be checked", "firma non verificabile"),
    "missing_program": ("the program is not on disk any more", "il programma non è più sul disco"),
    "unreadable_plist": ("the file cannot be parsed", "il file non si può interpretare"),
    "apple_name": ("uses an Apple name but Apple did not sign it", "usa un nome di Apple ma Apple non l'ha firmato"),
    "dyld": ("injects a library (DYLD_* variable)", "inietta una libreria (variabile DYLD_*)"),
    "hidden_file": ("hidden file", "file nascosto"),
    "pipe_to_shell": ("downloads code and runs it (curl piped to a shell)", "scarica codice e lo esegue (curl passato a una shell)"),
    "decoded_exec": ("decodes hidden code and runs it (base64 and similar)", "decodifica codice nascosto e lo esegue (base64 e simili)"),
    "reverse_shell": ("opens a shell towards the network", "apre una shell verso la rete"),
    "credential_exfil": ("names credentials and a network address together", "cita insieme credenziali e un indirizzo di rete"),
    "exfil_endpoint": ("names an address typical of data theft", "cita un indirizzo tipico del furto di dati"),
    "password_prompt": ("asks for a password or reads the keychain", "chiede una password o legge il portachiavi"),
    "raw_ip": ("talks to a bare IP address", "parla con un indirizzo IP nudo"),
    "override_instructions": ("tells an agent to ignore its instructions", "dice a un agente di ignorare le istruzioni"),
    "hide_from_user": ("tells an agent to hide something from the user", "dice a un agente di nascondere qualcosa all'utente"),
    "fake_role": ("imitates system messages", "imita messaggi di sistema"),
    "bypass_permissions": ("turns permission checks off", "spegne i controlli dei permessi"),
    "hidden_unicode": ("contains invisible characters", "contiene caratteri invisibili"),
    "env_redirect": ("sets variables that redirect traffic or load code", "imposta variabili che dirottano il traffico o caricano codice"),
    "broad_allow": ("allows any shell command without asking", "permette ogni comando di shell senza chiedere"),
    "sandbox_off": ("the sandbox is off", "la sandbox è spenta"),
    "mcp_all_projects": ("accepts every MCP server of a project", "accetta ogni server MCP di un progetto"),
    "mcp_unpinned": ("package without a fixed version", "pacchetto senza versione fissa"),
    "mcp_plain_http": ("not encrypted (http)", "non cifrato (http)"),
    "git_hooks_path": ("git runs hooks from another folder", "git esegue hook da un'altra cartella"),
    "too_many_commands": ("more commands in one file than are examined", "più comandi in un file di quanti se ne esaminino"),
    "git_fsmonitor": ("git runs a command at every status", "git esegue un comando a ogni status"),
    "git_ssh_command": ("git uses a custom ssh command", "git usa un comando ssh su misura"),
    "git_filter": ("git runs a filter command", "git esegue un comando di filtro"),
    "git_shell_alias": ("git alias that runs a shell command", "alias di git che esegue un comando di shell"),
    "git_credential_command": ("git asks a command for credentials", "git chiede le credenziali a un comando"),
    "binary_hook": ("binary file", "file binario"),
    "runs_on_open": ("starts when the folder is opened", "parte quando si apre la cartella"),
    "loose_mode": ("readable by other accounts", "leggibile da altri account"),
    "key_options": ("with options (for example a forced command)", "con opzioni (per esempio un comando forzato)"),
    "sudo_nopasswd": ("sudo without a password", "sudo senza password"),
    "masks_system": ("takes the place of a system command", "prende il posto di un comando di sistema"),
    "ext_broad": ("can read every site", "può leggere ogni sito"),
    "ext_powerful": ("has powerful permissions", "ha permessi potenti"),
    "ext_not_store": ("not from the browser's store", "non viene dal negozio del browser"),
    "ext_unpacked": ("loaded by hand from a folder", "caricata a mano da una cartella"),
    "ext_sideloaded": ("installed by another program", "installata da un altro programma"),
    "ext_policy": ("forced by a policy", "imposta da una policy"),
    "ext_orphan": ("on disk but not in the browser's list", "sul disco ma non nell'elenco del browser"),
    "ext_unsigned": ("not signed by the store", "non firmata dal negozio"),
    "hash_malware": ("its SHA-256 is in a list of malware samples", "il suo SHA-256 è in una lista di campioni di malware"),
    "hash_new": ("listed for less than the cooldown: not moved yet", "in lista da meno della pausa di sicurezza: non ancora spostato"),
    "hash_windows": ("its SHA-256 is in a list of malware samples, but it is a Windows program", "il suo SHA-256 è in una lista di campioni di malware, ma è un programma per Windows"),
    "list_changed": ("the list on this Mac changed without a new version upstream: somebody edited it, or it is damaged",
                     "la lista su questo Mac è cambiata senza una nuova versione a monte: qualcuno l'ha modificata, o è rovinata"),
    "origin_unknown": ("exact name and version in a live MAL record, but npm's lockfile does not say it came from the public registry: "
                       "it may be a private package with the same name",
                       "nome e versione esatti in un record MAL valido, ma il lockfile di npm non dice che viene dal registro pubblico: "
                       "può essere un pacchetto privato con lo stesso nome"),
    "outside_project": ("reached through a link out of the project: not moved", "raggiunto da un collegamento fuori dal progetto: non spostato"),
    "hash_indicator": ("its SHA-256 is in a list of indicators, which also holds attack tools",
                       "il suo SHA-256 è in una lista di indicatori, che comprende anche strumenti d'attacco"),
    "exact_package": ("exact name and version in a live MAL record", "nome e versione esatti in un record MAL valido"),
    "not_certain": ("reported as malicious, but not certain enough to be moved (no exact version, withdrawn or old record)",
                    "segnalato come malevolo, ma non abbastanza certo da spostarlo (niente versione esatta, record ritirato o vecchio)"),
    "lockfile_only": ("named by a lockfile, not found on disk", "citato da un lockfile, non trovato sul disco"),
    "not_installed": ("no longer on disk with that version", "non più sul disco con quella versione"),
    "python_manual": ("Python package: vulnwatch does not move it, remove it by hand",
                      "pacchetto Python: vulnwatch non lo sposta, va tolto a mano"),
    "default_path": ("runs the default value of a variable that is not known here", "lancia il valore di riserva di una variabile che qui non si conosce"),
    "bot_endpoint": ("sends to a Telegram bot", "invia a un bot di Telegram"),
    "unresolved_script": ("runs a script whose place cannot be told: not examined", "lancia uno script di cui non si capisce il posto: non esaminato"),
    "unread_script": ("runs a script that could not be read: not examined", "lancia uno script che non si è potuto leggere: non esaminato"),
    "credential_name": ("a script with the name of a credential file: its text is not read",
                        "uno script col nome di un file di credenziali: il testo non si legge"),
    "unread_plist": ("could not be read or judged", "non si è potuto leggere o giudicare"),
    "git_runs_program": ("git runs a program", "git lancia un programma"),
    "unread_denied": ("cannot be read", "non si può leggere"),
    "unread_protected": ("points into a protected folder", "porta in una cartella protetta"),
}

# What could not be examined (besides the kinds above).
WHAT: Dict[str, Tuple[str, str]] = {
    "login_item": ("Login Items database", "database degli Elementi login"),
    "other_crontabs": ("other users' cron and at jobs", "lavori cron e at degli altri utenti"),
    "device_profiles": ("device-level configuration profiles", "profili di configurazione a livello di dispositivo"),
    "other_users_sockets": ("ports and connections of other users' programs", "porte e connessioni dei programmi di altri utenti"),
    "sudoers": ("sudo rules", "regole di sudo"),
    "sip": ("System Integrity Protection", "protezione dell'integrità (SIP)"),
    "gatekeeper": ("Gatekeeper", "Gatekeeper"),
    "filevault": ("FileVault", "FileVault"),
    "firewall": ("firewall", "firewall"),
    "xprotect": ("XProtect", "XProtect"),
    "xprotect_updates": ("automatic security data updates", "aggiornamento automatico dei dati di sicurezza"),
    "malware_lists": ("malware hash lists", "liste di hash di malware"),
    "hash": ("file to compare with the malware lists", "file da confrontare con le liste di malware"),
    "agents": ("agent folders", "cartelle degli agenti"),
    "script": ("script", "script"),
    "temp": ("temporary folders", "cartelle temporanee"),
}

WHY: Dict[str, Tuple[str, str]] = {
    "denied": ("no permission to read it", "senza permesso di lettura"),
    "protected": ("protected folder, never entered", "cartella protetta, non ci si entra"),
    "needs_fda": ("needs Full Disk Access", "serve l'accesso completo al disco"),
    "root_only": ("only the administrator can read it", "lo legge solo l'amministratore"),
    "command": ("the system command failed or gave an unknown answer", "il comando di sistema è fallito o ha dato una risposta ignota"),
    "error": ("the check failed", "il controllo è fallito"),
    "limit": ("too many files, stopped at the limit", "troppi file, fermato al limite"),
    "unresolved": ("a script whose place cannot be told", "uno script di cui non si capisce il posto"),
    "skipped": ("folders of dependencies, only names and sizes are compared", "cartelle di dipendenze, si confrontano solo nomi e dimensioni"),
    "depth": ("too many nested folders", "troppe cartelle annidate"),
    "time": ("out of time", "tempo scaduto"),
    "too_big": ("too big", "troppo grande"),
    "cloud": ("only in the cloud, not downloaded", "solo nel cloud, non scaricato"),
    "symlink": ("symbolic link", "collegamento simbolico"),
    "not_regular": ("not a regular file", "non è un file normale"),
    "secret": ("credential file, never opened", "file di credenziali, mai aperto"),
    "malformed": ("cannot be parsed", "non si può interpretare"),
    "missing": ("not there", "non c'è"),
    "stopped": ("stopped at its deadline", "fermato alla scadenza"),
    "no_path": ("the system does not tell which program it is", "il sistema non dice quale programma è"),
    "no_lists": ("no list downloaded yet", "nessuna lista ancora scaricata"),
    "held": ("the new version lost too many hashes: the previous copy stays", "la nuova versione ha perso troppi hash: resta la copia precedente"),
    "no_run": ("no vulnerability run completed yet", "nessun giro delle vulnerabilità ancora completato"),
}

PROBLEMS: Dict[str, Tuple[str, str]] = {
    "apple": ("signed by Apple, or the signature could not be ruled out", "firmato da Apple, o la firma non si può escludere"),
    "system": ("in a system folder", "in una cartella di sistema"),
    "own": ("belongs to vulnwatch", "appartiene a vulnwatch"),
    "symlink": ("symbolic link", "collegamento simbolico"),
    "hard_links": ("the file has other names (hard links): moving one leaves the others", "il file ha altri nomi (hard link): spostarne uno lascia gli altri"),
    "flags": ("locked by file flags", "bloccato dagli attributi del file"),
    "changed": ("not the file that matched any more", "non è più il file che corrispondeva"),
    "missing": ("not there any more", "non c'è più"),
    "other_volume": ("on another volume: vulnwatch moves, it never copies", "su un altro volume: vulnwatch sposta, non copia mai"),
    "restored_by_owner": ("you put it back: it is not moved again", "l'hai rimesso tu: non viene più spostato"),
    "too_many": ("more than ten in a day: check the list before moving anything", "più di dieci in un giorno: controlla la lista prima di spostare"),
    "no_time": ("not enough time left to finish it safely: the next run will", "non resta tempo per finirlo con sicurezza: lo farà il prossimo giro"),
    "root": ("running as root", "in esecuzione come root"),
    "path": ("the path is not acceptable", "percorso non accettabile"),
    "not_a_package": ("not inside node_modules", "non è dentro node_modules"),
    "denied": ("no permission to move it (it needs the administrator)", "senza permesso di spostarlo (serve l'amministratore)"),
    "error": ("the move failed", "lo spostamento è fallito"),
    "stuck": ("another file took its place during the move: it is whole in the quarantine folder, put it back by hand",
              "durante lo spostamento un altro file ha preso il suo posto: è intero nella cartella di quarantena, rimettilo a mano"),
    "log": ("actions.jsonl cannot be written: nothing moves without a trace", "actions.jsonl non si può scrivere: niente si sposta senza traccia"),
    "windows": ("a Windows program: it does nothing on a Mac, only reported", "un programma per Windows: su un Mac non fa nulla, solo riferito"),
    "not_its_service": ("the running service with that label was not loaded from this file: not unloaded",
                        "il servizio attivo con quell'etichetta non è stato caricato da questo file: non scaricato"),
    "label": ("the launch agent has an invalid label: not unloaded", "l'agente di avvio ha un'etichetta non valida: non scaricato"),
    "bootout": ("the launch agent could not be unloaded: the program may still be running", "l'agente di avvio non si è scaricato: il programma può essere ancora attivo"),
    "bootstrap": ("the launch agent could not be loaded again", "l'agente di avvio non si è ricaricato"),
    "daemon": ("a system daemon uses it: unload it with the administrator's password", "lo usa un demone di sistema: va scaricato con la password di amministratore"),
    "exists": ("something is already there with that name: nothing overwritten", "c'è già qualcosa con quel nome: non sovrascrivo"),
    "parent": ("the original folder is gone or is now a link", "la cartella di origine non c'è più o ora è un collegamento"),
    "unknown_id": ("no quarantined item with that id", "nessun elemento in quarantena con quell'id"),
    "secret": ("credential file, never opened", "file di credenziali, mai aperto"),
    "too_big": ("too big", "troppo grande"),
    "not_regular": ("not a regular file", "non è un file normale"),
    "cloud": ("only in the cloud", "solo nel cloud"),
}

DEFENSE_STATE: Dict[str, Tuple[str, str]] = {"on": ("on", "attivo"), "off": ("OFF", "SPENTO"), "old": ("OLD", "VECCHIO"),
                                             "unknown": ("unknown", "ignoto")}
SEVERITY: Dict[str, Tuple[str, str]] = {"critical": ("critical", "critico"), "high": ("serious", "grave"), "medium": ("to look at", "da guardare"),
                                        "low": ("minor", "minore"), "info": ("recorded", "registrato")}
CHECKS: Dict[str, Tuple[str, str]] = {
    "autostart": ("What starts by itself", "Cosa parte da solo"), "defenses": ("macOS defences", "Difese di macOS"),
    "processes": ("Programs, ports and connections", "Programmi, porte e connessioni"),
    "spyware": ("Browser extensions and privacy permissions", "Estensioni dei browser e permessi di privacy"),
    "agents": ("Agents' environment", "Ambiente degli agenti"), "shell": ("Shell and access", "Shell e accessi"),
    "malware": ("Known malware", "Malware noti"), "deep": ("Sunday's deep check", "Controllo profondo della domenica"),
}


def text(table: Dict[str, Tuple[str, str]], code: str) -> str:
    pair = table.get(code)
    return t(*pair) if pair else code


def what(code: str) -> str:
    return text(WHAT if code in WHAT else KINDS, code)


def cannot_see() -> List[str]:
    """What this check does not see, in every report: silence about these is not good news."""
    return [
        t("Which apps have been allowed to record the screen, read the keyboard or control the Mac: macOS hides it without "
          "Full Disk Access. The report lists only which apps may ask for camera or microphone.",
          "Quali app hanno il permesso di registrare lo schermo, leggere la tastiera o controllare il Mac: senza accesso completo "
          "al disco macOS lo nasconde. Il report elenca solo quali app possono chiedere fotocamera o microfono."),
        t("The Login Items database, device-level profiles, other users' cron jobs, sudo rules that only root can read, and ports "
          "and connections of root's programs.",
          "Il database degli Elementi login, i profili a livello di dispositivo, il cron degli altri utenti, le regole sudo "
          "leggibili solo da root, le porte e le connessioni dei programmi di root."),
        t("Documents, Desktop, Downloads, iCloud Drive, Photos, Mail, Messages, other apps' containers and external disks: "
          "vulnwatch never enters them.",
          "Documenti, Scrivania, Download, iCloud Drive, Foto, Mail, Messaggi, i contenitori delle altre app e i dischi esterni: "
          "vulnwatch non ci entra."),
        t("Malware that is not in the hash lists, or that changed even one byte: the lists hold a few thousand samples, most of them "
          "for Windows. This is not an antivirus.",
          "Il malware che non è nelle liste di hash, o che è cambiato anche di un solo byte: le liste contano poche migliaia di "
          "campioni, quasi tutti per Windows. Questo non è un antivirus."),
        t("Code that lives only in memory, rootkits, firmware, and anything that can lie to macOS's own tools.",
          "Codice che vive solo in memoria, rootkit, firmware e tutto ciò che sa mentire agli strumenti di macOS."),
        t("Agents that keep their files in places not named in host.agent_paths; agents' transcripts and plugin catalogues; in "
          "projects, hidden, dependency and build folders and the deepest ones.",
          "Gli agenti che tengono i file in posti non indicati in host.agent_paths; le trascrizioni degli agenti e i cataloghi di "
          "plugin; nei progetti, le cartelle nascoste, di dipendenze e di build e quelle più profonde."),
        t("Commands and injection disguised in ways the patterns do not follow (docs/host.md lists the known ones), in other "
          "languages, in images or in web pages.",
          "Comandi e injection travestiti in modi che gli schemi non seguono (docs/host.it.md elenca quelli noti), in altre lingue, "
          "in immagini o in pagine web."),
        t("A program running as you can edit the baseline, the lists and the quarantine in vulnwatch's folder: hide what it added, "
          "or add a hash so that a harmless file is moved. Compare the numbers at the head of this report with yesterday's, kept elsewhere.",
          "Un programma che gira col tuo utente può modificare base, liste e quarantena nella cartella di vulnwatch: nascondere ciò che "
          "ha aggiunto, o aggiungere un hash perché un file innocuo venga spostato. Confronta i numeri in testa a questo report con "
          "quelli di ieri, tenuti altrove."),
    ]
