"""The words that no name of the traffic may replace (finding F7, review 1).

The redaction learns the first label of an internal host name, so ``filesrv``
of ``filesrv.corp.example`` leaves as a label. The sender of the traffic can
choose that name. A query for ``mimikatz.corp.example`` removed the word
``mimikatz`` from the evidence that the model reads, and a query for
``severity.corp.example`` renamed a field key. A web search lost the same words.

A first label that is one of these words is not learned from traffic. The full
name still leaves as a label, and a field that names a machine (``host.name``)
still teaches the label, because the sender of the traffic does not write it.

The list is the second layer. It cannot hold every tool, so the evidence fields
of a payload protect their own words first
(:meth:`soc_ai.oracle.sanitize.Mapping.protect`). The list covers a text that no
evidence field stands beside, and a user name in a path.

DATA only, the pattern of :mod:`soc_ai.oracle._cred_data`, which holds the
common English words. Each word here leaves in clear when a machine has it as
its name and only traffic names that machine. So the list is fixed text that a
review can read. It leaves out a tool or a malware family whose name is more
often the name of a machine, such as ``hydra``, ``merlin`` and ``phobos``.

It also leaves out a word that is the first name or the family name of a person
(review 3 of F7): ``grant``, ``wilson``, ``ruby``, ``rita``, ``conti``,
``darwin``, ``mcafee``, ``dharma``, ``akira``, ``yara``, ``mirai``, ``vidar``,
``petya``, ``mespinoza``, ``amadey`` and ``gozi``. An evidence field of the case
still protects such a tool. A word that is an ordinary word first, such as
``mark`` or ``keys``, stays evidence as a host name, and :data:`PERSON_NAMES`
keeps it out of the rule for a user.
"""

from __future__ import annotations

from soc_ai.oracle._cred_data import COMMON_ENGLISH_WORDS

# Programs, tools, malware families, protocols, products, rule classes, and the
# field keys of more than one part.
_NAMES_TEXT = """
    8base _score accesschk acrord32 action_data action_id acunetix adexplorer adfind advancedrun
    adware agent_name agenttesla aircrack alphalocker alphv amcache ammyy anydesk
    apache apache2 appcmd appinstaller args_json arping aspnet_compiler asreproast asyncrat
    asyncshell atbroker atera atexec atsvc attempted-admin attempted-dos attempted-recon
    attempted-user auditbeat autoruns avemaria avoslocker azorult azurehound babuk backdoor
    bad-unknown badrabbit base64 bash bashlite bazarbackdoor bazarloader bcdedit beacon beacons
    behinder benign bettercap bianlian bitdefender bitlocker bitsadmin blackbasta blackbyte
    blackcat blackmatter blacksuit bloodhound bluekeep bokbot bootkit botnet bpfdoor brickstorm
    brute-force brute-ratel bruteforce bruteratel bumblebee burp burpsuite busybox bypassuac
    cachedump calc carbonblack cerber certify certipy certoc certreq certutil chinachopper
    chisel chmod chown chrome cl0p client_fqdn client_name clop cloudflared cmdkey cmdl32 cmstp
    cobalt cobalt-strike cobaltstrike code_signature coercer coin-mining coinhive colorcpl
    command-and-control command-line common_name community_id computer_name comsvcs conficker
    conhost connectwise containerd covenant cozyduke crackmapexec credential
    credential-theft credentials crictl critical crontab crowdstrike cryptojacking cryptominer
    cscript csrss csvde curl cylance danabot darkcomet darkgate darkside data_stream dcdiag
    dce_rpc dcerpc dcomexec dcrat dcshadow dcsync defender deserialization desktopimgdownldr
    dest_ip destination_ip devtunnel dfsvc diantz dirbuster discovery diskshadow dllhost
    dns_qname dns_queries dns_query dnscat dnscat2 dnschef dnscmd dnsenum dnsrecon doc_count
    docker domain-c2 domain-fronting donpapi doppelpaymer doublepulsar downloader downloadstring
    dpapi dridex dropper drovorub drsuapi dsquery dst_ip duqu egregor elastalert elastic emotet
    empire encodedcommand enum4linux enumeration epmapper escalation esentutl et-exploit
    et-hunting et-info et-malware et-policy et-scan eternalblue evasion event_data event_id
    eventvwr evil-winrm evilginx evilginx2 excel execution exfil exfiltration exploit
    exploit-kit exploits explorer external-ip-check extexport extrac32 feroxbuster ffuf filebeat
    filezilla findstr firefox flawedammyy fleet flow_method fodhelper follina forfiles formbook
    frombase64string frpc fscan fsutil full_name gafgyt gandcrab gh0st gh0strat ghostrat
    gitleaks gobuster godzilla gootkit gootloader gpresult gpscript grandoreiro grayware
    greyware gsecdump guildma guloader gumblar hancitor hashcat hashdump havoc heartbleed
    hellokitty highest_registered_domain hijacking hive hollowing host_hostname host_name hping3
    http2 http3 http_host http_hosts http_refer hworm icacls icedid icexloader ie4uinit ieexec
    iexplore ifconfig ilasm impacket imphash implant infdefaultinstall info informational
    infostealer injection installutil inveigh invoke-expression invoke-mimikatz
    invoke-webrequest iodine iodined ipconfig iptables ja3s ja4s java javaw karakurt kaspersky
    kerberoast kerbrute keylogger kibana kill-chain kinsing klist koadic krb5 ksetup kubectl
    kubelet lapsus lateral latrodectus lazagne ldapdomaindump ldapsearch ldifde ligolo limerat
    linenum linpeas living-off-the-land llmnr loader lockbit lockergoga locky log4j log4shell
    logmein logstash lokibot lsadump lsaiso lsarpc lsass lsof lumma lummac2 lynx makecab
    makemebat malicious malware malwarebytes masscan mavinject mdatp mdns medium
    medusalocker megacmd megasync mekotio metamorfo metasploit meterpreter
    microsoft_workflow_compiler mime_type mimidrv mimikatz mimipenguin miner misc-activity
    misc-attack mitm6 mozi msbuild msdeploy msdt msedge msfconsole msfvenom mshta msiexec mstsc
    msxsl multirdp mydoom mysqldump mythic nanocore nanodump nbtscan nbtstat ncat ncrack necurs
    nefilim nessus net1 netbios netcat netexec netlogon netsh netstat netsupport netwalker
    netwire network-scan nginx ngrok nikto nishang njrat nltest nmap node nokoyawa
    not-suspicious notable notepad notpetya nslookup nssm ntdsutil ntlmrelayx nuclei
    observer_name odbcconf onedrive onion opencanary openssl openvas openvpn orig_h osquery
    osquery_meta ostap outlook overflow pack_id packetbeat paexec passwd password-spray patator
    payload pcalua pcunlocker perfmon perl persistence petitpotam phishing php2shell
    pikabot pktmon playbook plink plugx poisonivy policy-violation ponyloader portfwd poshc2
    powerpnt powershell powershell_ise powersploit powerup powerview presentationhost
    printnightmare privateloader procdump procexp procmon protocol-command-decode proxychains
    proxylogon proxyshell psexec psexecsvc psexesvc psgetsid psinfo psiphon pskill pslist
    psloggedon psservice pupy putty pwdump pwsh pypykatz python qakbot qbot qemu qilin qualys
    quasar quasarrat quic quser qwinsta raccoon radmin ragnarlocker ramnit ransom ransomexx
    ransomhub ransomware rasautou raspberryrobin rawcopy rclone realvnc recon reconnaissance
    redline regasm regedit regedt32 regini register-cimprovider regsvcs regsvr32 remcom remcos
    resolved_ip resp_h responder response_id restic revil rhadamanthys rhysida riskware
    roadrecon robocopy rootkit rpcbind rpcclient rpcdump rpcping rsync rubeus runas
    rundll32 runonce rustdesk rustscan rustystealer ryuk safetykatz sagerunex sality samr
    satacom schtasks screenconnect scriptrunner scrobj sdclt searchindexer seatbelt secedit
    secretsdump security-onion securityonion sekurlsa sentinelone server_dns_computer_name
    server_name server_nb_computer_name services session_id setspn severe sha1 sha256 sha512
    shadowcopy shadowpad sharpchrome sharpdpapi sharphound sharprdp sharpup sharpview shellcode
    shellcode-detect shellshock shimcache showmount sigma sigma_level sihost sinkhole sinkholed
    sliver smb2 smb3 smbclient smbexec smbmap smbpasswd smishing smokeloader smss snaffler
    snakekeylogger sni_servers snort sobig soc_priority soc_score socat socgholish socks4 socks5
    sodinokibi solarmarker sophos source_ip spearphishing splashtop spoofing spoolfool spoolss
    spoolsv spraying spring4shell spyware sqlmap squiblydoo squirrelwaffle src_ip srvsvc ssdeep
    ssdp sshpass sshuttle stager status_code stealc stealer strace strelka strike strrat stuxnet
    subject_claim successful-admin successful-user sudo sudoers sunburst suricata suspicious
    svcctl svchost sweetpotato symantec symbiote syncappvpublishingserver sysinternals sysmon
    sysprep systembc systemctl systemd systeminfo tailscale takeown targeted-activity taskeng
    taskhostw taskkill tasklist taskmgr tcpreplay teams teamviewer teardrop telnet tftp
    threat_name threeam tightvnc tls_sni tofsee tool_name top_dns top_level_domain torrent
    traversal trickbot trojan trojan-activity troldesh trufflehog tscon tshark tsunami tunnel
    tunneling turla typed_zeek typosquat ultravnc unshadow ursnif usbstealer user-agent
    user_agent user_name valak velociraptor venomrat verclsid vicesociety virtual_host
    virus virut vncviewer vssadmin vssvc w32tm waitfor wannacry warmcookie warzone wastedlocker
    wazuh wbadmin web-application-activity web-application-attack webshell weevely wevtutil
    wfuzz wget whoami wikiloader wininit winlogbeat winlogon winnti winpeas winpmem winrar
    winreg winrm winrs winscp winver winword wiper wireguard wireshark wkssvc wmiapsrv wmic
    wmiexec wmiprvse wordpad worm wpscan wscript wshrat wsmprovhost wuauclt x509 xcopy xdotool
    xenorat xloader xmrig xorddos xwizard xworm yakuza zeek zeek_dns_query zeek_http_host
    zeek_ssl_server_name zegost zerobot zerologon zeus zgrab zloader zmap
"""

# The words of the static prompts, the tool schemas, the field names and the
# keys of the tool results. A test compares this list with them.
_PROMPT_AND_KEY_TEXT = """
    able absence absent abstract abuse abused accept accepted accepts access accessmask account
    accountname acked acknowledge acknowledged acted action actions active activity actor
    actually added additionalproperties address addresses adds adjudicating admin administration
    administrative administrator advertises advisory advocate affected agent agents aggregate
    aggregation aggregations aggs alarming alert alerted alerts algo aliases aligned allowed
    allowlist ambiguous analyst analytic analytics analyze ancestry anchor anchored android
    angle anonymous answerable answered answering answers anyof anything apparent appears
    appliance applicable application applies apply appropriate apps arbitrary architecture
    archive archived args argued argues argument arguments arithmetic array arrival arrived
    artifact ascii asked asking asks assert assertable asserted assertion assessment assessments
    asset assets assigned assignee assistant associated assume assumed assuming asymmetric
    asymmetry atom attach attached attacker attempt attempted attempts attribute attributed
    attributing audit auditd audited auditpolicychangesdescription auth authentication
    authenticationpackagename author authorised authority authorization authorized authorizes
    auto automatically automation autonomously available avoid azure backed backend backfill
    background backslash backtest backup backwards band banners bare baseline basis batch
    batched batches beaconing beats begins behave behavior behavioral behaviour behavioural
    believes belong belongs benignness beside beyond bidirectional binary birth bits blame blast
    blind block blocked blocklist blocklistdb blocklists blocks bold bool boolean bound bounded
    bounds breach breaches breakdown brief briefs broader broken browser browsing bucket buckets
    budget buffer builder builds built bulk bullet bulleted bullets bundle burst burstiness
    busiest button buttons byte bytes bzar cache cadence calendar called caller
    callercomputername calling calls campaign campaigns candidate candidates candidateverdict
    cannot canonical capped caps captures cardinality carefully carries carrying caseid cases
    catalog catches categories categorize category caused causes caveat ceiling census centered
    centred centroid certificate chain changes channel channels character characterisation
    characterise characters chart charts chat cheap checked checking checks chosen cidr cidrs
    cipher ciphers circuits citation citations cite cited citing claim claimants claiming claims
    classic classification classtype clauses cleared clearer clearly clears client clientname
    closed closes closest closing cloudflare clump cluster cname code codes coefficient coin
    coincidences collect collects columns combine combined comes coming command commands comment
    comments commodity community completed composite compromise compromised compute computer
    computername concatenated concise conclude concluding conclusion conclusions concrete
    concurrent concurrently conditional conditions confidence config configuration configured
    confirm confirmation confirmed confirming confirms conflict conflicts conn connection
    connections conns consecutive consent consequence consider consistency console constant
    constantly consult consumed contact contacted contacts contained container containing
    contains content context continues contraction contradicted contradiction contradictory
    contradicts controller controllers conventional conversation cookie copied corporate correct
    correctly correlates correlation corroborate corroborated corroborates corroborating
    corroboration costs counted counterpoint counters counts coverage covered covers covert
    crawl created createservicew creation criticality crypto currency cvss daemon dangerous
    dash dashboard database dataset datasets daterange daterangeformat days deception
    decided decides deciding decision decisive decisiveness declare decode decoded decoders
    decodes decoy dedicated dedup default defaults defend deferred definition definitive delete
    demand demoted denial denied departures depend depends deployment derive derives desc
    describe described description desktop dest destination destinationhostname destinations
    detail details detect detected detection detections detector detectors determine
    deterministic deviation device devices dhcp diff dimension dimensions direction directions
    directly disabled disagreeing disagreement discipline disconfirming discount discovered
    discrete discussion disk dismiss dismissed dispatch dispersion disposition disproved
    distance distinct distribution distrusting dives dividing dnsdomainname dnshostname docs
    document documents doing domain domainname domains dominant dominated dossier dossiers
    dotted doubt downgrade downgraded downgrades downgrading download downloading dozen dport
    drifted driver driving dropped drops drove drsgetncchanges dsgetncchanges dsize dsts dump
    duplicate durable duration earlier echo edges effective efficiently effort egress
    elasticsearch eleven ellipsis elsewhere email embedded emit emits emitted empty enabled
    encoded encoding ended ending endpoint endpoints ends enforce enforces engineering engines
    english enrich enriched enriching enrichment enrichments ensure entire entities entity
    entries entropies entropy entry enum enumerate environment epss equally equals error errored
    errors escalate escalated escalates escape established estimated eval evaluated evaluation
    evaluator evaluators eventfilter events everyone everything evidence exactly examples
    exceptions exchange excluded exculpatory executable execute exemption exfiltrate exist
    existed existing exists exit expected expensive expired expires explain explains explanation
    explicit exploitation exploration exploring expression external extra extreme eyeball
    eyeballed eyeballing faas fabricate fabricated facing factor facts fail failed failing
    failure fallback fallbacks false faster feature features feed feeds feodo fetch fetched
    fetches fewer fields file filename files filter filters finding findings finds fingerprint
    finished fired fires firewall firing fits fitted fixed flag flagged flags float floored
    focus focused folded followed follows footprint forbidden forbids forces format formats
    formed forms forty fourteen fqdn fraction fragment framework freebsd freshly frombase fully
    func function further gain gaps gateway gather gathered generic genuinely geoip gets given
    gives gnats goal goes going gotchas governs grade grammar grid grounded groupby
    grouped groups guard guessing guest guilt hallucinated hallucination hallucinations handful
    handled handles handling hangs happened harmless harvests hash hashes having header headers
    headline heartbeat heavier hedge heuristic hides highest hint hints histogram histograms
    hits hmac holders holds honest honestly honeypot hooks host hostile hosting hostname
    hostnames hosts hours http https hunted hunting huntreport hunts hypervisor hypotheses
    hypothesis icloud icmp ideas identical identifier identifiers identify identity idents idiom
    illustrate images immediate impact implicated important imported inactive inappropriate
    inbound incident including inconclusive indent independent index indication indications
    indicator indicators individually infer inference inferred inferring influenceable
    information informative infra infrastructure ingress inherently initialization initiates
    input inputs insensitive inside inspecting instance instant instead instruction instructions
    integer intel intended inter interaction interactive interface internal interval into
    intruder invalid invent invented inventory investigate investigated investigates
    investigating investigation investigations investigationtranscript investigator invisible
    invocations invoked involved ipad ipaddress iphone ipod ipsec item items itself jitter
    joined journald json judge judged junk keeps kerberoasting kerberos keys keyword kinds
    knowledge known knows kwargs label labels lack larger largescale lately later latest layered
    ldap leading leads leak leaked leaning leans learned learning lease leases leaves ledger
    legal legit legitimate lens lessons lights likely limit limited limits liner lines link
    linked linkedrules linux listed lists litellm literal lived lmpackagename load loaded loads
    local localhost locally localservice localsystem lock locked lockouts logged logger logging
    login logins logon logonprocessname logons logontype logs longer longest lookback looked
    looks lookup lookups loop loose lower lowercase lowers lucene machinename machines macos
    macs mail mailbox maintenance maker makes malformed manager mandate mapping markdown marked
    marker markers marks masked matched matches matching materialized matters maxmind meaningful
    means measured measures measuring median membername members membersid memory mention mere
    merely message messages meta metadata methods mime minify minimum mining minor minutes misc
    misp missing mitre mixed mode model models module monitor mostly movement mtimes multi
    multiple mute muted named names namespaces naming nanos narrating narrative narrow nearest
    needed needs negative negotiable neither netrserverauthenticate network networks
    networkservice neutral newest newly news nobody noisiness noisy nominates normal normally
    notes nothingness notices notification notifications noting novel novelty ntlm ntlmssp
    nuisance null numbers numeric numpy nxdomain obey objectdn objection objective objectname
    objecttype observation observations observe observed observer occurrences offending offered
    offers offset older oldest omit omitted ones onto opaque opened opens operation operations
    operator opinion optional optionally oracle orchestrator ordered ordering ordinal ordinals
    ordinary organization orig origin original originated originator originators otherwise
    outage outbound outcome outliers output outranks outside overall overlap overlaps overnight
    override owner ownership owns pack package packet packets paired pairing pairs paragraph
    parallel parameter parameters params parent parentheses parents parse parsed parser parses
    partial particular parties partition partitions parts passing password paths pattern
    patterns pause paused payloads pcap pcre peak peer peers pentest percentiles percents
    performance performed periodic periodicity phase phases phone phrase phrasing ping pipe
    pipeline pipes pitfalls pivot pivoting pivots places plainly planes plausible playbooks plus
    pmtud pointed points policy populated populates population portal portmap ports positive
    positives possibly post postfix posture potential potentially preamble preauthtype preceding
    precise precision precondition prefer prefetch prefetched prefix prefixes preserved presses
    prevalence preview previous primary primer print printable printer prior priority privacy
    privilege probe probes probing process profile profiles profinet program projection
    promising promoted prompt prompted proof properties property proportions proposal proposals
    propose prose protects proto protocol protocols protos provenance provided provider
    provisioning proxy pruned public publicid published pulled pulling punctuation purged
    purpose puts qname qnames qtype qtypes queried queries query querying questions quote quoted
    quotes quoting radius raised raises random range ranges ranked ranking rare rarity rate
    rather ratio rationale rcode reached reaches reaching readable reader reading reads realm
    realms reasoning reasons reassuring rebound receipts receive received recent recently
    recommend recommendation recommended recommends recomputes reconcile reconciliation
    reconstruct reconstruction recorded records recurrence recurs redaction redirect redirected
    redirects reduce refer reference references referrer referring refers reflex refs refuse
    refused refuses registered registry regular rehunt reinvestigate rejected rejects rekey
    related relevant remaining remains remote remotehost remotemachine remove removed removes
    rendered renders repeated repeating repeats replay replication report reported reports
    reputation request requested requests require required requires rerun research reserved
    reset reshaped resolution resolve resolved resolver resp respond response restate
    restatements restore results retask retell retired retracted retries retrieving retry
    retrying return returned returnformat returns reveal reverse review reviews rewrite rewrites
    rewritten riot risks role roles rollup rollups rotated roughly rounds router routes
    routine rows rrname rubber rubric ruled rules ruleset runbook runbooks running runs runtime
    saas safety samaccountname sample sampled samples sampling sanctioned sanitized saturated
    says scale scaled scan scanned scanner scanning scans schedule scheduled schedules schema
    scope scoped scopes scored scores search searched searches searchfilter searxng seasonal
    seconds secret sections secure security seeded seeing seen sees select selective selects
    semantic semicolon senior sensor sensors sentence sentences separate separators sequence
    series serious served server servername servers service servicename session sessionmaker
    sessions sets setting settings settled setup seventy severity shadow shaped shared sharpen
    shippers ships shown shows siem sighting sightings signal signals signature signatures
    silence silences silently silhouette similarity simplified site sits sizes skip skipped
    sklearn slice slices smaller smtp sname snapshot snippet snoozed social soften software
    solicited something sort sortby sorts sounding source sourcehostname sources
    sourceworkstation spaces spamhaus span spec specific specs spellings spent spike splits
    sport spun srcs sshd stack stacked stage staged stages stale stamp stamped standalone
    standard standing stands started starter starting starts stated statement states static
    statistic stats status statuses stays stdev steer steered steps stopped storage stored
    strategy strength stretch strict string strings stripped strips stronger strongest structure
    structured stun style subcategory subdomain subdomains subjectdomainname subjectusername
    subnet subs substantiated substring succeeded success successful sufficient suffix suffixes
    suggest suggested suggestion suggests summarize summary superset supplies supporting
    supports suppressed surrounding surroundings suspicion sustained swarm sweep sweeps switch
    sync synth synthesis synthesize synthesizer synthetic syslog tables tagged tags takes talked
    talks tally target targetcomputer targetdomainname targeted targethostname
    targetoutboundusername targetservername targetusername task tcpdump technical technique
    techniques telemetry tells template templated temporal tense tentative terms tested text
    theft themselves they things thinking thirty thread threat threatfox threats threshold
    thresholds ticket ticketencryptiontype tickets tied tier tiers ties tight time timeframe
    timeline timeout times timestamp timestamps timezone timing title titles token tokens tools
    topic totals touched touches touching trace traffic trailing traits transaction transcript
    transfer translates transport treat trees trend triage triaged triagereport triaging tried
    trigger triggered triggers trim trips truncated truncation trust trusted trusting trusts
    truth tuned tuning tuple tuples turned turns twelve twin typed types typically unanswered
    unattached unattributed unavailable unbacked unbounded uncalled uncertain uncertainty
    uncited unconfirmed uncorroborated undecided underneath undo unenriched unexamined
    unexpected unexplained ungrounded unique unjudged unknowable unknown unless unlocked
    unmapped unmarked unmeasurable unnamed unnecessary unquoted unreachable unread unreadable
    unrelated unresolved unsafe unset unsigned unsuccessful unsupported untrusted unusual
    unverifiable unverified unwanted update updated updater updates upgrade upload upper
    upstream uris urlhaus urls usage used useful useless user useragent username usernames
    userprincipalname users using usually uucp uuid vacuous valid validate validated validates
    validation validator vals valuable values variation vary vector vectors verb verbatim
    verdict verdicts verification verify version views violation virtual visibility visible vlan
    volume voted vulnerability vulnerable vulns waits warrants wasted wastes waves waypoint weak
    webhook webmail websocket weekend weeks weigh weird whatever whenever whether whitelist
    whose widen widened wider width wildcard wildcards willing windows winlog wins
    withheld within without words worked worker workers workload works workstation
    workstationname worse worth wpad writes writeup writing written wrote yesterday yields
    yourself zero zone
"""

EVIDENCE_WORDS: frozenset[str] = frozenset((_NAMES_TEXT + _PROMPT_AND_KEY_TEXT).split())

# The common words and the evidence words that are also a first name or a family
# name. The user of a path can have one, so none of them is evidence there.
_PERSON_NAMES_TEXT = """
    angle apple art back ball bear bell best bill bird black block blood blue book
    born box brain branch bridge bright brown button call camp card case chance
    child church close cloud cook counts covert cross day deal dollar driver early east echo
    edge english fair field fields fine fish flower forest free friend glass gold good
    green guess hair hand head heard held high hill hooks hope house hunt joy
    judge just key keys king lady lake land large law lay light link little long love low
    main major man many mark marker marks master may means miner minor miss money moon more
    morning mountain nation new noon north numbers pack page park parent peak person ping
    place plant post power quick race ransom read reader rich ring river rock roll root rose
    rounds rule sample samples sand say see self sell senior sessions settle shadow sharp shine
    shore short silver small snow son song south speed spring stack star steel still stone storm
    story straight strange street strong summer sun sweet tiny town treat true valley wall way
    weeks west white wild will wind wing winter wood word worth yard young
"""
PERSON_NAMES: frozenset[str] = frozenset(_PERSON_NAMES_TEXT.split())

# The short parts of a field key, for a label with an underscore.
_SHORT_PARTS_TEXT = """
    add and asn avg bin by day dce dns doc dst for gap get has id in ip is ja3 key log mac max md5
    min new no not num of old on oql os per pid raw rdp ref rpc run set sha smb sni soc src ssh ssl
    sum t the tls to top ttl uri url use web
"""
_SHORT_PARTS: frozenset[str] = frozenset(_SHORT_PARTS_TEXT.split())

# ``beacons`` and ``beaconing`` say the same as ``beacon``.
_ENDINGS = ("s", "es", "ed", "ing")


def _is_word(low: str) -> bool:
    if low in EVIDENCE_WORDS or low in COMMON_ENGLISH_WORDS:
        return True
    return any(
        low.endswith(end) and len(low) - len(end) >= 4 and low[: -len(end)] in EVIDENCE_WORDS
        for end in _ENDINGS
    )


def is_evidence_word(label: str) -> bool:
    """True if *label*, one label of a host name, is a word of the evidence.

    A label with an underscore is one when each part is: a field key such as
    ``doc_count`` has that form, and a DNS host name has no underscore. A
    hyphen does not split a label, because ``backup-server`` is a machine.
    """
    low = label.lower()
    if _is_word(low):
        return True
    parts = [p for p in low.split("_") if p]
    return "_" in low and all(p in _SHORT_PARTS or _is_word(p) for p in parts)


def is_evidence_user(user: str) -> bool:
    """True if *user*, the user of a path, is a word of the evidence and no name.

    ``powershell`` is one. ``mark`` and ``rose`` are names of people, so the
    redaction replaces them wherever they stand.
    """
    return user.lower() not in PERSON_NAMES and is_evidence_word(user)
