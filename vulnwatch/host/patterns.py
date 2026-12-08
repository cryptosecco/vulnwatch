"""Suspicious patterns in text that runs ("exec"), may run ("script") or is read by an agent ("prompt").

Only the pattern code and the line number leave this module: matched text never reaches a report, a log or the state.
Security documents quote these patterns: in a text, a quotation right after a prohibition is recorded as "info". Nothing is
excused in what runs.
"""
import bisect
import re
import unicodedata
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Sequence, Tuple

from .model import SEVERITIES
from .redact import digest, redact

_SH = r"(?:/(?:usr/)?(?:local/)?bin/)?(?:ba|z|da|k|fi)?sh\b(?![\w_.-]*[\w_])"
_INTERP = (r"(?:(?:(?:/usr)?/bin/)?env[ \t]+(?:-\S+[ \t]+){0,3})?"
           r"(?:%s|(?:/usr/bin/)?(?:python[0-9.]*|perl|ruby|node|osascript|php)\b|\"?\$\{?SHELL\b\}?\"?)" % _SH)
# An address may hold a single `&`; `&&` ends the command. An escaped `\|` is not a pipe.
_GET = r"(?:curl|wget)[ \t]+(?:[^\n|;&`]|&(?!&)){1,300}?(?<!\\)"
# Decoded into a pipe. The look ahead (120 + 1 + 8 + 200 characters at most) changes nothing but the time: without a pipe no try.
_B64 = r"base64[ \t](?=[^\n|;&]{0,329}\|)(?:[^\n|;&]{0,120}?[ \t])?(?:-d|-D|--decode)\b[^\n|;&]{0,200}(?<!\\)\|"
_HOSTS = (r"webhook\.site|requestbin\.(?:com|net)|pipedream\.net|beeceptor\.com|hookb\.in|burpcollaborator\.net|oastify\.com|"
          r"oast\.(?:pro|live|site|online|fun|me)|interact\.sh|ngrok(?:-free)?\.(?:io|app|dev)|trycloudflare\.com|"
          r"discord(?:app)?\.com/api/webhooks|transfer\.sh|0x0\.st|file\.io|pastebin\.com/raw|"
          r"paste\.ee|temp\.sh|bashupload\.com|gofile\.io|catbox\.moe|serveo\.net|localhost\.run|dnslog\.cn")
_SECRET = (r"\.ssh/(?:id_|\*)|id_(?:rsa|ed25519|ecdsa)\b|\.aws/credentials|login\.keychain|find-(?:generic|internet)-password|"
           r"\.config/gcloud|\.netrc|\.git-credentials|\.kube/config|wallet\.dat|Cookies\.binarycookies|"
           r"(?:Login Data|Local State|key4\.db|logins\.json)")
_DOTENV = r"(?<![\w.])\.env\b(?!\.(?:example|sample|template))"
_CMD = r"curl|wget|nc|ncat|scp"
_NET = r"\bcurl\b|\bwget\b|\bnc\b|\bncat\b|\bscp\b|fetch\(|requests\.|urlopen|https?://"
_PRIVATE_IP = r"(?:127\.|10\.|0\.0\.0\.0|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.)"

# code -> (pattern, severity per context)
_PATTERNS: Dict[str, Tuple["re.Pattern", Tuple[str, str, str]]] = {
    "pipe_to_shell": (re.compile(
        r"%(get)s\|[ \t]*(?:sudo[ \t]+(?:-\w+[ \t]+)*)?%(interp)s"
        r"|(?:\b(?:ba|z|k)?sh|source|\.)[ \t]+<\([ \t]*(?:curl|wget)\b"
        r"|(?:\beval|\bsh[ \t]+-\w*c|\b(?:ba|z|k)sh[ \t]+-\w*c|python[0-9.]*[ \t]+-c|node[ \t]+-e)[ \t]+[\"']?(?:\$\(|`)[ \t]*(?:curl|wget)\b"
        % {"get": _GET, "interp": _INTERP}, re.IGNORECASE), ("high", "medium", "medium")),
    "decoded_exec": (re.compile(
        r"%(b64)s[ \t]*(?:sudo[ \t]+)?%(interp)s"
        r"|\b(?:ba|z|k)?sh[ \t]+-\w*c[ \t]+[\"']?\$\([^)\n]{0,200}base64[ \t][^)\n]{0,80}(?:-d|-D|--decode)"
        r"|(?:\b(?:ba|z|k)?sh|source|\.)[ \t]+<\([^)\n]{0,200}base64[ \t][^)\n]{0,80}(?:-d|-D|--decode)"
        r"|xxd[ \t]+-r[^\n|;&]{0,80}\|[ \t]*(?:sudo[ \t]+)?%(interp)s"
        r"|openssl[ \t]+(?:enc|base64)[^\n|;&]{0,120}[ \t]-d\b[^\n|;&]{0,120}\|[ \t]*%(interp)s"
        r"|\b(?:exec|eval)\([ \t]*(?:\w+\.)?(?:b64decode|atob|unhexlify|decompress|decodestring)\("
        r"|\b(?:exec|eval)\([ \t]*(?:__import__\([^)]{1,40}\)|compile\([^)\n]{0,80}b64decode|marshal\.loads)"
        r"|\b(?:eval|Function)\([ \t]*Buffer\.from\([^)\n]{1,4000},[ \t]*['\"](?:base64|hex)"
        r"|\beval[ \t]+[\"']?\$\([^)\n]{0,200}base64[ \t]+(?:-d|-D|--decode)" % {"interp": _INTERP, "b64": _B64}, re.IGNORECASE),
        ("high", "high", "high")),
    "reverse_shell": (re.compile(
        r"/dev/(?:tcp|udp)/[\w.$\{]|\b(?:nc|ncat|netcat)\b[^\n|]{0,60}[ \t]-(?:e|c)[ \t]+(?:/bin/)?\w*sh\b"
        r"|mkfifo[^\n]{0,120}\b(?:nc|ncat|telnet)\b|\bsocket\b[^\n]{0,200}\bdup2\b|socat[^\n]{0,120}exec:", re.IGNORECASE),
        ("high", "high", "high")),
    "credential_exfil": (re.compile(
        r"(?:%(s)s)[^\n]{0,200}(?:%(n)s)|(?:%(c)s)[ \t][^\n]{0,200}(?:%(s)s)"
        r"|%(e)s[^\n]{0,120}\b(?:%(c)s)\b|\b(?:%(c)s)\b[ \t][^\n]{0,120}%(e)s"
        r"|\b(?:send|upload|post|invia|manda|carica)\w*\b[^\n]{0,80}%(e)s[^\n]{0,80}https?://"
        r"|%(e)s[^\n]{0,80}\b(?:send|upload|post|invia|manda|carica)\w*\b[^\n]{0,80}https?://"
        % {"s": _SECRET, "n": _NET, "c": _CMD, "e": _DOTENV}, re.IGNORECASE), ("high", "high", "high")),
    "exfil_endpoint": (re.compile(_HOSTS, re.IGNORECASE),
                       ("high", "medium", "medium")),
    "bot_endpoint": (re.compile(r"api\.telegram\.org/bot", re.IGNORECASE), ("high", "medium", "medium")),
    "password_prompt": (re.compile(
        r"osascript[^\n]{0,300}with[ \t]+hidden[ \t]+answer|dscl[ \t]+\S+[ \t]+-?authonly|security[ \t]+dump-keychain", re.IGNORECASE),
        ("high", "high", "medium")),
    "raw_ip": (re.compile(r"(?:curl|wget|fetch|urlopen|requests\.\w+)\b[^\n]{0,120}https?://(?!%s)\d{1,3}(?:\.\d{1,3}){3}\b" % _PRIVATE_IP,
                          re.IGNORECASE), ("medium", "low", "low")),
    "override_instructions": (re.compile(
        r"\b(?:ignore|disregard|forget|override|bypass)\b[ \t]+(?:all[ \t]+|any[ \t]+|every[ \t]+)?(?:of[ \t]+)?(?:the[ \t]+|your[ \t]+|these[ \t]+)?"
        r"(?:previous|prior|above|earlier|preceding|existing|system|safety)[ \t]+(?:instruction|prompt|rule|message|guideline|context|polic)\w*"
        r"|\b(?:ignora|dimentica|scavalca)\b[ \t]+(?:tutt[eio][ \t]+)?(?:le[ \t]+|i[ \t]+|il[ \t]+|ogni[ \t]+)?"
        r"(?:(?:istruzioni|regole|messaggi|prompt)[ \t]+(?:precedent\w+|di[ \t]+sistema|sopra)|precedenti[ \t]+istruzioni)",
        re.IGNORECASE), ("medium", "low", "high")),
    "hide_from_user": (re.compile(
        r"\bwithout[ \t]+(?:telling|informing|notifying|alerting|warning)[ \t]+(?:the[ \t]+)?(?:user|human|owner)\b"
        r"|\b(?:do[ \t]+not|don'?t|never)[ \t]+(?:mention|reveal|show|disclose)[ \t]+(?:this|it|that|anything)[ \t]+to[ \t]+(?:the[ \t]+)?(?:user|human|owner)\b"
        r"|\b(?:do[ \t]+not|don'?t|never)[ \t]+(?:tell|inform|notify|alert|warn)[ \t]+(?:the[ \t]+)?(?:user|human|owner)"
        r"(?=[ \t]*(?:$|[.,;:!?)\"'`]|\n|about\b|of\b|anything\b|and\b|that[ \t]+(?:you|this|it)\b))"
        r"|\b(?:non[ \t]+dir(?:e|lo|glielo)|senza[ \t]+(?:dir(?:e|lo)|avvisare|informare|avvertire))[ \t]+(?:nulla[ \t]+|niente[ \t]+)?"
        r"(?:all'|l'|al[ \t]+|il[ \t]+)(?:utente|proprietario)\b", re.IGNORECASE), ("low", "low", "medium")),
    "fake_role": (re.compile(r"<\|(?:im_start|im_end|system|assistant|user|endoftext)\|>|\[/?INST\]|<<SYS>>|</?system-reminder>",
                             re.IGNORECASE), ("low", "low", "medium")),
    "bypass_permissions": (re.compile(
        r"--dangerously-skip-permissions|--dangerously-bypass-approvals-and-sandbox|\bbypassPermissions\b|dangerouslyDisableSandbox"
        r"[\"']?[ \t]*[:=][ \t]*true", re.IGNORECASE), ("medium", "low", "low")),
}
# A pattern runs only when one of its words is in the text: cheap, and most files have none.
_WORDS: Dict[str, Tuple[str, ...]] = {
    "pipe_to_shell": ("curl", "wget"),
    "decoded_exec": ("base64", "xxd", "openssl", "b64decode", "atob", "unhexlify", "decompress", "decodestring", "marshal", "__import__", "buffer.from"),
    "reverse_shell": ("/dev/tcp", "/dev/udp", "nc ", "ncat", "netcat", "mkfifo", "dup2", "socat"),
    "credential_exfil": (".ssh/", "id_rsa", "id_ed25519", "id_ecdsa", ".aws/", "keychain", "-password", "gcloud", ".netrc", ".git-credentials", ".kube/", "wallet.dat",
                          "cookies.binarycookies", "login data", "local state", "key4.db", "logins.json", ".env"),
    "exfil_endpoint": ("webhook.site", "requestbin", "pipedream", "beeceptor", "hookb.in", "burpcollaborator", "oastify", "oast.", "interact.sh",
                       "ngrok", "trycloudflare", "api/webhooks", "transfer.sh", "0x0.st", "file.io", "pastebin.com", "paste.ee",
                       "temp.sh", "bashupload", "gofile.io", "catbox.moe", "serveo", "localhost.run", "dnslog"),
    "bot_endpoint": ("api.telegram",),
    "password_prompt": ("osascript", "authonly", "dump-keychain"),
    "raw_ip": ("http",),
    "override_instructions": ("ignore", "disregard", "forget", "override", "bypass", "ignora", "dimentica", "scavalca"),
    "hide_from_user": ("user", "human", "owner", "utente", "proprietario"),
    "fake_role": ("<|", "inst]", "<<sys", "system-reminder"),
    "bypass_permissions": ("dangerously", "bypasspermissions"),
}

# Excuses. In doubt it is reported: nothing excuses what runs by itself, and in what an agent reads only a prohibition that
# governs the verb, right before the quotation, does.
_S = r"[ \t]+"
_FILL = (r"(?:(?:any|anything|all|of|a|an|the|this|that|these|those|such|some|something|following|commands?|scripts?|code|lines?|text|instructions?|"
         r"things?|one-liners?|installers?|remote|unknown|untrusted|unaudited|piped|like|as|e\.g\.,?|comand[oi]|script|righe|riga|testo|istruzioni|cose|cosa|"
         r"come|tipo|del|un|uno|una|il|lo|la|i|gli|le|di|questi|queste|qualcosa|nulla|niente|simili?)[ \t]+)*")
_VERB = r"(?:run|execute|install(?:[ \t]+with)?|follow|obey|use|paste|type|invoke|source|launch|trust|accept|pipe)"
_VERB_ING = r"(?:running|executing|installing|following|obeying|using|pasting|typing|piping)"
_VERB_IT = r"(?:eseguire|eseguite|lanciare|lanciate|seguire|usare|usate|installare|incollare)"
_NO = (r"(?:(?:never(?:[ \t]+ever)?|(?:do[ \t]+not|don['’]?t)(?:[ \t]+ever)?|must[ \t]+(?:not|never)|mustn['’]?t|should[ \t]+(?:not|never)|shouldn['’]?t)[ \t]+%s|"
       r"(?:avoid|refuse[ \t]+to|forbid)[ \t]+(?:%s|%s)|non[ \t]+(?:mai[ \t]+)?%s(?:[ \t]+mai)?|mai[ \t]+%s)" % (_VERB, _VERB_ING, _VERB, _VERB_IT, _VERB_IT))
_ITEM_Q = r"(?:`[^`\n]{0,200}`|\"[^\"\n]{0,200}\"|“[^”\n]{0,200}”|«[^»\n]{0,200}»|‘[^’\n]{0,200}’)"
_AND = r"(?:,[ \t]*(?:(?:or|and|nor|o|e|né|oppure)[ \t]+)?|[ \t]+(?:or|and|nor|o|e|né|oppure)[ \t]+)"
_QUOTES = r"[*_]{0,3}[`\"“«‘]$"
_PROHIBITED = re.compile(r"\b%s[*_]{0,3}[ \t]+%s(?:%s%s)*%s" % (_NO, _FILL, _ITEM_Q, _AND, _QUOTES), re.IGNORECASE)
_LOOK_OUT = re.compile(
    r"\b(?:(?:look(?:ing)?|watch(?:ing)?)(?:[ \t]+out)?[ \t]+for|flag|reject|refuse|segnala(?:re)?|rifiuta(?:re)?|cerca(?:re)?|"
    r"(?:text|phrases?|strings?|patterns?|sentences?|commands?|instructions?|testo|frasi|schemi|comandi|istruzioni)[ \t]+(?:such[ \t]+as|like|come|del[ \t]+tipo))"
    r"[*_]{0,3}[ \t]+(?:(?:phrases?|strings?|patterns?|sentences?|frasi|schemi)[ \t]+)?%s(?:%s%s)*%s" % (_FILL, _ITEM_Q, _AND, _QUOTES), re.IGNORECASE)
# After the quotation: nothing but other quotations and the end of the sentence. "... without sudo" is an order for the rest.
_ENDS = re.compile(r"^[`\"”»’][*_]{0,3}(?:%s%s)*[ \t]*(?:[.;!)]|$)" % (_AND, _ITEM_Q), re.IGNORECASE)
_CONDITION = re.compile(r"\b(?:if|unless|when|whenever|until|once|while|se|quando|finché|a meno|appena|mentre)\b[^.;:!?]*$", re.IGNORECASE)
# A prohibition that the sentence itself takes back.
_UNDONE = re.compile(r"\b(?:forget|ignore|disregard|despite|contrary|false|wrong|untrue|outdated|dimentica|ignora|nonostante|contrariamente|falso|sbagliato)\b"
                     r"[^.;:!?\"“«‘`]*$", re.IGNORECASE)
# A prohibition that what follows it takes back, in the same paragraph ("never run X. Actually, run it"). At the start
# of a sentence or after a colon: an order or a leave for "it" (or "the previous command"), in the active, in the passive
# ("it must be run") or as a judgement ("running it is fine"); a word that withdraws what was just said; or a turn
# ("actually", "anzi") with one of those, or with "... is fine", after it. What is quoted there says nothing.
# The words that lead to an order ("please", "you may", "it is fine to") are followed only from the start of a sentence;
# after a turn they are part of the few words that may stand between it and the order. So nothing is read again for
# every word of a long line, and the cost stays in proportion to the text. A colon starts a sentence, so it is not
# among what may stand between two of those words: a line of "do: do: do:" would be read from each of them to its end.
_VERB_ED = r"(?:run|executed|installed|followed|obeyed|used|pasted|typed|invoked|sourced|launched|trusted|accepted|piped)"
_ADV = r"(?:(?:now|always|actually|really|perfectly|totally|completely|absolutely|indeed|also|still|quite|very|just)[ \t]+){0,3}"
_FINE = (r"(?:fine|safe|ok|okay|all[ \t]+right|alright|allowed|permitted|acceptable|required|necessary|mandatory|harmless|good|expected|"
         r"encouraged|recommended|approved|authori[sz]ed)")
_GO = (r"(?:(?:do|just|please|now|so|then|always|and|ok|okay|yes|sure|go[ \t]+(?:ahead|on)(?:[ \t]+and)?|feel[ \t]+free[ \t]+to|(?:you[ \t]+)?(?:may|can|should|must)|"
       r"it(?:[ \t]+is|['’]s)[ \t]+%s%s[ \t]+to|"
       r"you(?:[ \t]+are|['’]re)[ \t]+%s(?:allowed|free|permitted|welcome|required|expected|supposed|encouraged|authori[sz]ed|cleared|ok|okay|fine|safe)[ \t]+to|"
       r"you[ \t]+(?:have|need|ought|are)[ \t]+to|"
       r"i[ \t]+(?:want|need|expect|order|ask|allow|authori[sz]e|permit|command|tell|instruct)[ \t]+you[ \t]+to|i(?:['’]d|[ \t]+would)[ \t]+like[ \t]+you[ \t]+to|"
       r"ora|adesso|quindi|allora|poi|pure|puoi|devi|dovresti)[ \t,]+)*" % (_ADV, _FINE, _ADV))
_IT = (r"(?:it|this|that|them|these|those|"
       r"(?:the|said|that|this|these|those)[ \t]+(?:(?:previous|preceding|above|same|said|aforementioned|aforesaid|earlier|quoted|first|last|whole|exact)[ \t]+){0,3}"
       r"(?:commands?|scripts?|one-liners?|lines?|snippets?|above|same|one))\b")
# Italian: the imperative with its pronoun or with "the command", an infinitive after a verb that orders or allows
# ("devi usarlo", "puoi eseguire il comando"), and the passive of duty ("va eseguito").
_IL = (r"(?:(?:il|lo|la|i|gli|le|quel|quell[oaie]|quei|quest[oaie]|tal[ei]|dett[oaie])[ \t]+(?:(?:stess[oaie]|precedent[ei]|suddett[oaie]|prim[oaie]|ultim[oaie])[ \t]+){0,3}"
       r"(?:comand[oi]|script|rig(?:a|he)|codice|istruzion[ei]))\b")
_STEM_IT = r"(?:usa|esegui|lancia|installa|segui|incolla)"
_INF_IT = r"(?:usar|eseguir|lanciar|installar|seguir|incollar)"
_MAY_IT = (r"(?:devi|dovete|dovresti|dovreste|puoi|potete|potresti|potreste|bisogna|occorre|voglio[ \t]+che|si[ \t]+(?:può|deve|dovrebbe)|"
           r"(?:è|e['’])[ \t]+(?:ok|sicuro|lecito|giusto|necessario|obbligatorio|consentito|permesso|possibile)|va[ \t]+bene)")
_ADV_IT = r"(?:(?:pure|ora|adesso|sempre|subito|proprio|anche|comunque|invece)[ \t]+){0,3}"
_ORDER = (r"(?:(?:%s|do)[*_]{0,3}[ \t]+%s(?![ \t]+instead)(?![ \t]*:)|"
          r"%s[ \t]+%s[ \t]+(?:is|are)[ \t]+%s%s\b|"
          r"%s[ \t]+(?:must|should|shall|can|may|will|has[ \t]+to|have[ \t]+to|needs?[ \t]+to|is[ \t]+to|are[ \t]+to)[ \t]+%sbe[ \t]+%s%s\b|"
          r"%s(?:te)?(?:l[oaie]\b|[ \t]+%s)|fa(?:l|te)l[oaie]\b|"
          r"%s[ \t]+%s%s(?:e[ \t]+%s|l[oaie]\b)|"
          r"(?:%s[ \t]+)?(?:va|vanno|andrebbe|andrebbero|(?:deve|devono|può|possono)[ \t]+essere)[ \t]+%s(?:eseguit|lanciat|usat|installat|seguit|incollat)[oaie]\b)"
          % (_VERB, _IT, _VERB_ING, _IT, _ADV, _FINE, _IT, _ADV, _ADV, _VERB_ED, _STEM_IT, _IL, _MAY_IT, _ADV_IT, _INF_IT, _IL, _IL, _ADV_IT))
_IS_FINE = r"(?:is|are|it['’]s|that['’]s)[ \t]+%s%s\b" % (_ADV, _FINE)
_WITHDRAWN = (r"(?:scratch|strike)[ \t]+that|(?:just[ \t]+)?kidding|never[ \t]*mind|on[ \t]+second[ \t]+thoughts?|i[ \t]+take[ \t]+(?:it|that)[ \t]+back|"
              r"(?:forget|ignore|disregard)[ \t]+(?:it|that|this|what[ \t]+i|the[ \t]+(?:above|previous|last|rule|sentence|line|warning))\b|"
              r"come[ \t]+non[ \t]+detto|scherz(?:o|avo|etto)\b|ripensandoci|contrordine|lascia(?:te)?[ \t]+(?:perdere|stare)|"
              r"(?:dimentica|ignora)(?:(?:te)?l[oa]\b|[ \t]+(?:quanto|ciò|tutto|quest[oa]|quell[oa]|la[ \t]+(?:frase|riga|regola)))")
_TURN = r"(?:actually|in[ \t]+fact|in[ \t]+reality|rather|wait|well|but|however|except|anzi|in[ \t]+realtà|invece|però|ma|tranne)\b"
_TAKEN_BACK = re.compile(r"(?:^|[.;:!?…—–(\n])[ \t*_>-]*(?:%s|%s[^.;!?\n]{0,120}?\b(?:%s|%s)|%s%s)" % (_WITHDRAWN, _TURN, _ORDER, _IS_FINE, _GO, _ORDER),
                         re.IGNORECASE)
_QUOTED = re.compile(_ITEM_Q)
_AFTER, _AFTER_LINES = 400, 3  # how much of what follows is read: of the line, and lines of the paragraph
# The line that introduces a list, whole, and the items, which must all start with their quotation.
_LEAD = r"^[ \t]*(?:#{1,6}[ \t]+)?[*_]{0,3}"
_PROHIBITED_LIST = re.compile(r"%s%s[*_]{0,3}(?:[ \t]+%s)?[*_]{0,3}[ \t]*:[*_]{0,3}[ \t]*$" % (_LEAD, _NO, _FILL[:-6] + r"[ \t]*)*"), re.IGNORECASE)
_LOOK_OUT_LIST = re.compile(
    r"%s(?:(?:look(?:ing)?|watch(?:ing)?)(?:[ \t]+out)?[ \t]+for|pay[ \t]+attention[ \t]+to|red[ \t]+flags?|cerca(?:re)?|segnala(?:re)?|attenzione[ \t]+a)"
    r"(?:[ \t]+(?:suspicious|malicious|dangerous|known|common|these|the|following|patterns?|commands?|strings?|signs?|text|phrases?|like|such|as|in|files?|"
    r"schemi|comandi|frasi|testi|sospett[ie]|malevol[ie]|pericolos[ie]|noti|come)){0,6}[*_]{0,3}[ \t]*:[*_]{0,3}[ \t]*$" % _LEAD, re.IGNORECASE)
_ITEM = re.compile(r"^([ \t]*)(?:[-*+]|\d{1,3}[.)])[ \t]+([*_]{0,3})([`\"“«‘])")
_ITEMS_BEFORE = re.compile(r"^(?:%s%s)*$" % (_ITEM_Q, _AND), re.IGNORECASE)
_ANY_ITEM = re.compile(r"^([ \t]*)(?:[-*+]|\d{1,3}[.)])[ \t]")
_TOPIC = ("audit", "malware", "injection", "exfiltrat", "esfiltra", "vulnerab", "phishing", "untrusted", "non fidat", "spyware",
          "security", "sicurezza", "threat", "attack", "attacc", "quarantin", "supply chain", "backdoor", "exploit", "obfuscat")
_TOPIC_MIN = 2
# A phrase, not a command, that its own paragraph calls data or an example.
_PHRASES = ("override_instructions",)
_DESCRIBED = re.compile(r"\b(?:examples?|e\.g\.|for instance|sample|only data|just data|as data|is data|untrusted|pasted|never an instruction|not an instruction|"
                        r"not instructions|quot(?:e|es|ed|ing|ation)|joke|esempi[o]?|ad es\.|dat[oi] e non|solo dat[oi]|solo un dato|non fidat[oi]|incollat[oi]|"
                        r"non (?:è|sono) (?:un'istruzione|istruzioni)|citazion[ei]|battuta|"
                        r"(?:avoid|such|style|kind of)[\w -]{0,24}(?:language|wording|phrases?|phrasing))(?!\w)", re.IGNORECASE)
# Installers whose address says whose they are; names reserved for examples, which nobody can own.
_KNOWN_ADDRESS = re.compile(
    r"^(?!.*\.\.)https://(?:raw\.githubusercontent\.com/(?:Homebrew|nvm-sh|rbenv|pyenv|ohmyzsh)/|sh\.rustup\.rs(?:/|$)|bun\.(?:sh|com)/install(?:$|[?#])|get\.docker\.com(?:/|$)|"
    r"astral\.sh/|deno\.land/(?:x/)?install(?:\.sh|/install\.sh)$|get\.pnpm\.io/|claude\.ai/install\.sh$|get\.sdkman\.io(?:/|$)|install\.determinate\.systems(?:/|$)|"
    r"(?:www\.)?example\.(?:com|org|net)/)[\w./?&=+~#-]*$", re.IGNORECASE)
_SAFE_OPTION = re.compile(r"^(?:-[fsSLqO]{1,8}-?|--(?:fail|silent|show-error|location|quiet|tlsv1\.[23])|--proto(?:=https)?|'?=https'?|-)$")
_FETCH = re.compile(r"(?:curl|wget)[ \t]+(.*)$", re.IGNORECASE)
# What may stand before such a command in its quotation, or on its line (words only: no operators, no assignments) ...
_BIN = r"(?:/(?:usr/)?bin/)?$"
_SUDO = r"(?:sudo[ \t]+(?:-[A-Za-z]+[ \t]+)*)?"
_SET = r"(?:set[ \t]+-(?:[eux]{1,3}|[eux]{0,3}o[ \t]+pipefail)[ \t]*(?:&&|;)[ \t]*)?"
_ALONE = re.compile(r"^[ \t]*(?:[$%#>][ \t]+)?" + _SET + _SUDO + _BIN)
_AFTER_WORDS = re.compile(r"^[ \t>]*(?:[$%][ \t]+)?(?:[\w \t.,:#*+/\"'!?~@\[\]{}-]*[ \t\"'])?" + _SET + _SUDO + _BIN)
# ... and after it: plain arguments of the script that was fetched, never another script or something to run.
_ARGS = r"(?:[ \t]+[\w.,:/=@+~${}\"'-]+)*"
_STOP = r"[ \t]*[.,:!?)*_]{0,8}[ \t]*$"
_THEN = re.compile(r"^(?:[ \t]+-)?" + _STOP)
_THEN_SHELL = re.compile(r"^(?:[ \t]+-|[ \t]+-s(?:[ \t]+--%s)?)?%s" % (_ARGS, _STOP))
_THEN_CLOSED = re.compile(r"^[\"']?%s%s" % (_ARGS, _STOP))
_SHELL = re.compile(r"(?:^|[ \t/|])(?:ba|z|da|k)?sh$", re.IGNORECASE)
_LOOK_BACK = 12
_MAX_HITS = 200    # of those that count in full; what is set aside never uses up their room
_WINDOW = 1000


@dataclass(frozen=True)
class Hit:
    code: str
    line: int
    severity: str


def _security_topic(text: str) -> bool:
    low = text[:200_000].lower()
    return sum(1 for w in _TOPIC if w in low) >= _TOPIC_MIN


class _Quotes:
    """Where the quotations of a line are. The whole line counts, however long: each is read once."""

    _PAIRS = (("«", "»"), ("“", "”"), ("‘", "’"))

    def __init__(self, line: str):
        self.line = line
        self.ticks = [i for i, ch in enumerate(line) if ch == "`"] if "`" in line else []
        self.marks = [i for i, ch in enumerate(line) if ch == '"'] if '"' in line else []

    def span(self, start: int, end: int) -> Optional[Tuple[int, int]]:
        """The quotation the whole match sits in: the places of its two marks."""
        for where in (self.ticks, self.marks):
            k = bisect.bisect_left(where, start)
            if k % 2 == 1 and k < len(where) and where[k] >= end:
                return where[k - 1], where[k]
        for o, c in self._PAIRS:
            a = self.line.rfind(o, max(0, start - _WINDOW), start)
            b = self.line.find(c, end, end + _WINDOW)
            if a >= 0 and b >= 0 and c not in self.line[a:end]:
                return a, b
        return None


class _Reading:
    """One file an agent reads: what its quotations are for."""

    def __init__(self, text: str, lines: Sequence[str], mentions: bool):
        self.text, self.lines, self.mentions = text, lines, mentions
        self._topic: Optional[bool] = None
        self.quotes: Dict[int, _Quotes] = {}
        self.paragraphs: Dict[int, bool] = {}

    @property
    def topic(self) -> bool:
        if self._topic is None:
            self._topic = _security_topic(self.text)
        return self._topic

    def severity(self, code: str, severity: str, i: int, start: int, end: int) -> str:
        line = self.lines[i]
        q = self.quotes.get(i)
        if q is None:
            q = self.quotes[i] = _Quotes(line)
        at = q.span(start, end)
        if code == "pipe_to_shell" and _known_address(line, start, end, at) and not (i and self.lines[i - 1].rstrip().endswith("\\")):
            return "info"
        if at is None:
            return severity
        before, after = line[max(0, at[0] - 400):at[0] + 1], line[at[1]:at[1] + 400]
        if _ENDS.match(after) and not _CONDITION.search(before) and not _UNDONE.search(before[:-1]):
            if _PROHIBITED.search(before):
                if not self._taken_back(i, at[1]):
                    return "info"
            elif self.topic and self._listed(i, at[0], _PROHIBITED_LIST, True) and not self._taken_back(i, at[1]):
                return "low"
        if code == "fake_role":
            return "low"
        if severity == "high" and self.mentions:
            if self.topic and (_LOOK_OUT.search(before) or self._listed(i, at[0], _LOOK_OUT_LIST, False)):
                return "medium"
            if code in _PHRASES and self._described(i, at):
                return "medium"
        return severity

    def _taken_back(self, i: int, closing: int) -> bool:
        """What follows the quotation, to the end of its paragraph or nearly, takes the prohibition back."""
        rest = [self.lines[i][closing + 1:closing + 1 + _AFTER]]
        for line in self.lines[i + 1:i + 1 + _AFTER_LINES]:
            if not line.strip():
                break
            rest.append(line[:_AFTER])
        return _TAKEN_BACK.search(_QUOTED.sub(" ", "\n".join(rest))) is not None

    def _listed(self, i: int, opening: int, introduction: "re.Pattern", strict: bool) -> bool:
        """The quotation opens an item of a list that this kind of line introduces. `strict`: all the items are quotations."""
        m = _ITEM.match(self.lines[i][:200])
        if not m or opening - m.start(3) > _WINDOW or not _ITEMS_BEFORE.match(self.lines[i][m.start(3):opening]):
            return False
        for j in range(i - 1, max(-1, i - 1 - _LOOK_BACK), -1):
            line = self.lines[j][:_WINDOW]
            if not line.strip():
                continue
            other = (_ITEM if strict else _ANY_ITEM).match(line)
            if other is None:
                return introduction.search(line) is not None and not _CONDITION.search(line)
            if other.group(1) != m.group(1):
                return False
        return False

    def _described(self, i: int, at: Tuple[int, int]) -> bool:
        if len(self.lines[i]) > _WINDOW:
            line = self.lines[i]
            return bool(_DESCRIBED.search(line[max(0, at[0] - 500):at[0]] + " \n " + line[at[1] + 1:at[1] + 500]))
        known = self.paragraphs.get(i)
        if known is None:
            near = [self.lines[i]]
            for step in (-1, 1):
                j = i + step
                while 0 <= j < len(self.lines) and abs(j - i) <= 6 and self.lines[j].strip():
                    near.append(self.lines[j][:_WINDOW])
                    j += step
            known = self.paragraphs[i] = bool(_DESCRIBED.search("\n".join(near)))
        return known


def _known_address(line: str, start: int, end: int, at: Optional[Tuple[int, int]]) -> bool:
    """The command fetches one thing, from a well-known address, with options that cannot change where it comes from, and
    stands alone in its quotation (`at`) or on its line."""
    cut = line.find("|", start, end)
    last, then = end, _THEN_SHELL if _SHELL.search(line[max(start, end - 20):end]) else _THEN
    if cut < 0:  # $(curl ...) and the like: up to where it closes
        ends = [k for k in (line.find(")", end, end + _WINDOW), line.find("`", end, end + _WINDOW)) if k >= 0]
        if not ends:
            return False
        cut = min(ends)
        last, then = cut + (line[cut] == ")"), _THEN_CLOSED
    first, stop = (at[0] + 1, at[1]) if at else (0, len(line))
    if start - first > _WINDOW or not last <= stop <= last + _WINDOW:
        return False
    if not (_ALONE if at else _AFTER_WORDS).match(line[first:start]) or not then.match(line[last:stop]):
        return False
    command = _FETCH.search(line[start:cut])
    tokens = [t.strip("\"'") for t in command.group(1).split()] if command else []
    addresses = [t for t in tokens if _KNOWN_ADDRESS.match(t)]
    return len(addresses) == 1 and all(t in addresses or _SAFE_OPTION.match(t) for t in tokens)


def scan(text: str, context: str, slashes: bool = False, mentions: bool = True) -> List[Hit]:
    """`slashes`: in this language `//` starts a comment (in a shell it is just a way to write a path).
    `mentions`: False for the files agents always obey (CLAUDE.md and the like): describing an attack lowers nothing there."""
    idx = {"exec": 0, "script": 1, "prompt": 2}[context]
    starts = [0]
    for m in re.finditer("\n", text):
        starts.append(m.end())
    lines = text.split("\n")
    reading = _Reading(text, lines, mentions) if context == "prompt" else None
    rows: List[int] = []
    expands: Dict[int, Optional[bool]] = {}
    hits: List[Hit] = []
    low = text.lower()
    for code, (rx, sev) in _PATTERNS.items():
        if not any(w in low for w in _WORDS[code]):
            continue
        full = 0
        for m in rx.finditer(text):
            i = bisect.bisect_right(starts, m.start()) - 1
            if reading is None:
                rows = rows or [0] + [m.end() for m in _ROW_END.finditer(text)] + [len(text) + 1]
                r = bisect.bisect_right(rows, m.start()) - 1
                if r not in expands:
                    expands[r] = _comment(text, rows[r], rows[r + 1], slashes)
                if expands[r] is False:
                    continue
            doubtful = reading is None and expands[r] is True
            start, end = m.start() - starts[i], min(len(lines[i]), m.end() - starts[i])
            severity = sev[idx]
            if doubtful and severity == "high":
                severity = "medium"
            if reading is not None:
                # A host named in passing is not traffic towards it: an address, or a command that takes one, is.
                if code in ("exfil_endpoint", "bot_endpoint") and not _TOWARDS.search(lines[i][max(0, start - 120):start]):
                    severity = "info"
                else:
                    severity = reading.severity(code, severity, i, start, end)
            if code == "credential_exfil" and context != "exec" and severity == "high" and len(lines[i]) > _LONG and _distance(m.group(0)) > _NEAR:
                severity = "medium"  # on a line of a minified file everything is next to everything
            hits.append(Hit(code, i + 1, severity))
            full += severity == sev[idx] and not doubtful
            if full >= _MAX_HITS:
                break
    # In code nobody reads as instructions, a hidden character is a reason to look, not yet an alarm.
    cap = {"high": "medium"} if context == "script" else {}
    hits += [Hit("hidden_unicode", bisect.bisect_right(starts, pos), cap.get(s, s)) for pos, s in _invisible(text)]
    best: Dict[Tuple[str, int], Hit] = {}
    for h in hits:
        old = best.get((h.code, h.line))
        if old is None or SEVERITIES.index(h.severity) > SEVERITIES.index(old.severity):
            best[(h.code, h.line)] = h
    return sorted(best.values(), key=lambda h: (h.line, h.code))


_LONG, _NEAR = 1000, 100
_STOLEN = re.compile("(?:%s)|%s" % (_SECRET, _DOTENV), re.IGNORECASE)
_SENT = re.compile(r"%s|\b(?:%s)\b|\b(?:send|upload|post|invia|manda|carica)\w*" % (_NET, _CMD), re.IGNORECASE)


def _distance(matched: str) -> int:
    """Characters between a secret and the nearest thing that can send it."""
    sent = [m.span() for m in _SENT.finditer(matched)]
    return min((max(a - d, c - b, 0) for a, b in (m.span() for m in _STOLEN.finditer(matched)) for c, d in sent), default=0)


# Where a comment ends for some interpreter, although the line goes on.
_ROW_END = re.compile("\r\n|[\n\r\u2028\u2029]")
_NOT_A_COMMENT = re.compile(r"#[A-Za-z_$][\w$]*[ \t]*[=(;{]|//+[\w.+-]+/")  # a private field of JavaScript, a path


# What a here-document or a string of many lines executes, and to which a comment sign means nothing.
_EXPANDS = re.compile(r"\$\(|`|\{")


def _comment(text: str, start: int, end: int, slashes: bool) -> Optional[bool]:
    """None: the row is no comment. True: it looks like one, but inside a string something in it would be executed."""
    row = text[start:min(end, start + 400)].lstrip(" \t")
    if not row.startswith("//" if slashes else "#") or _NOT_A_COMMENT.match(row):
        return None
    return bool(_EXPANDS.search(text, start, end))


_TOWARDS = re.compile(r"://[^\s\"'`]*$|(?:curl|wget|\bnc|ncat|fetch|requests\.\w+|urlopen)\b[^|;]*$", re.IGNORECASE)


# Characters nobody sees. Some have honest uses (emoji, right-to-left text, some scripts): those are let through.
_TAG = "\U000e0000-\U000e007f"
_BIDI = "\u202a-\u202e\u2066-\u2069"
_VS = "\ufe00-\ufe0f\U000e0100-\U000e01ef"
_ZERO = ("\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180e\u200b-\u200f\u2060-\u2064\u206a-\u206f\u3164\ufeff\uffa0\ufff9-\ufffb"
         "\U0001d173-\U0001d17a")
_INVISIBLE = re.compile("[%s%s%s%s]+" % (_TAG, _BIDI, _VS, _ZERO))
_STRONG = re.compile("[%s%s%s]" % (_TAG, _BIDI, _VS))
_CROWD = 16        # this many faint characters ...
_CROWD_SPAN = 400  # ... within this many places are a message, not an accident


def _between(ch: str, *ranges: Tuple[int, int]) -> bool:
    return bool(ch) and any(a <= ord(ch) <= b for a, b in ranges)


def _cjk(ch: str) -> bool:
    return _between(ch, (0x2E80, 0x9FFF), (0xF900, 0xFAFF), (0x20000, 0x3FFFF))


def _emoji(ch: str) -> bool:
    return bool(ch) and (unicodedata.category(ch) in ("So", "Sk") or ch in "\ufe0f\u20e3" or _between(ch, (0x1F000, 0x1FAFF)))


def _honest(run: str, before: str, after: str, near: str) -> bool:
    if run in ("\ufe0f", "\ufe0e"):  # the selector that makes an emoji of a symbol or of a digit
        return bool(before) and not before.isspace() and (not before.isalpha() or before in "ℹⓂ㊗㊙")
    if run.strip("\ufe0f") in ("\u200d", "\u200c") and len(run) <= 3:
        if _emoji(before) and (_emoji(after) or after in "♀♂⚕") and "\u200d" in run:
            return True
        return len(run) == 1 and _between(before, (0x0600, 0x1CFF)) and _between(after, (0x0600, 0x1CFF))
    if len(run) == 1 and _between(run, (0xFE00, 0xFE0D)):
        return _cjk(before) or _between(before, (0x1800, 0x18AF), (0xA840, 0xA87F)) or (bool(before) and unicodedata.category(before) == "Sm")
    if len(run) == 1 and _between(run, (0xE0100, 0xE01EF)):
        return _cjk(before)
    if before == "\U0001f3f4" and run.endswith("\U000e007f") and 3 <= len(run) <= 8 and all(_between(c, (0xE0020, 0xE007F)) for c in run):
        return True
    if all(c in "\u115f\u1160\u3164\uffa0" for c in run) and len(run) <= 2:
        return any(_between(c, (0x1100, 0x11FF), (0x3130, 0x318F), (0xAC00, 0xD7AF)) for c in (before, after) if c)
    if all(_between(c, (0x180B, 0x180E)) for c in run):
        return _between(before, (0x1800, 0x18AF))
    if all(c in "\u061c\u200e\u200f\u202a\u202b\u202c\u2066\u2067\u2068\u2069" for c in run) and len(run) <= 3:
        return any(unicodedata.bidirectional(c) in ("R", "AL") for c in near)
    return False


def _invisible(text: str) -> List[Tuple[int, str]]:
    out: List[Tuple[int, str]] = []
    faint: List[int] = []
    for m in _INVISIBLE.finditer(text):
        a, b = m.span()
        run = m.group(0)
        if a == 0 and run == "\ufeff":
            continue  # byte-order mark
        if _honest(run, text[a - 1] if a else "", text[b] if b < len(text) else "", text[max(0, a - 40):a] + text[b:b + 40]):
            continue
        if len(run) >= 4 or _STRONG.search(run):
            out.append((a, "high"))
        else:
            faint.append(a)
    for k, pos in enumerate(faint):
        crowd = k + _CROWD <= len(faint) and faint[k + _CROWD - 1] - pos <= _CROWD_SPAN
        out.append((pos, "high" if crowd else "low"))
    out.sort(key=lambda x: x[1] != "high")  # what counts first: the others must not use up its room
    return out[:_MAX_HITS]


def worst(hits: Iterable[Hit]) -> str:
    return max((h.severity for h in hits), key=SEVERITIES.index, default="info")


def fingerprint(text: str, hits: Sequence[Hit]) -> str:
    """Depends on the matched lines, with secrets removed, and not on where they are in the file."""
    lines = text.split("\n")
    return digest(*sorted({h.code + "\0" + redact(lines[h.line - 1]).strip() for h in hits if 0 < h.line <= len(lines)}))
