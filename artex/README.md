# ARTEX & BLUEBEAM detection package

Experimental, tenant-unvalidated detection content for Microsoft Defender XDR / Sentinel (KQL),
CrowdStrike Falcon LogScale / NG-SIEM (CQL), Sigma, and YARA, covering intrusions reported to use the
ARTEX AI pentest framework and BLUEBEAM webshell operations.

## Layout

| Folder | Content |
|---|---|
| `kql/` | 11 hunts, `00`–`10`. `00`–`04` were derived from the matching CQL hunts (no KQL was supplied). |
| `cql/` | 11 hunts, `00`–`10`. |
| `sigma/` | 10 files (`08b` and `10` are base rule + correlation rule pairs). |
| `yara/` | `a` exact hashes, `b` high-confidence artifact strings (2 rules), `c` HUNTING-ONLY heuristics (3 rules). |
| `iocs/artex_iocs.csv` | 128 indicators with confidence and recommended use. |

## Use-case map

| # | Use case | KQL | CQL | Sigma | YARA |
|---|---|---|---|---|---|
| 00 | CVE-2026-31431 kernel exposure | ✔ (derived) | ✔ | — | — |
| 01 | Web/DB server spawning shell or LOLBin | ✔ (derived) | ✔ | 01 | — |
| 02 | ARTEX literal markers & intent-ID files | ✔ (derived) | ✔ | 02 | b · ARTEX_Operational_Markers |
| 03 | Scripted upload to webhook.site / ntfy.sh | ✔ (derived) | ✔ | 03 | — |
| 04 | Tiered IP + hash sweep | ✔ (derived) | ✔ | — | a |
| 05 | Webshell drop (log poisoning, masqueraded paths) | ✔ | ✔ | — | c |
| 06 | BLUEBEAM hex-boundary command wrapper | ✔ | ✔ | 06 | b · BLUEBEAM_Operator_Artifacts |
| 07 | Potato family & CVE-2026-31431 PoC | ✔ | ✔ | 07 | — |
| 08 | Edge / WAF / Kudu | ✔ | ✔ | 08a, 08b, 08c | — |
| 09 | Cloud control plane | ✔ | ✔ | 09 | — |
| 10 | AD post-exploitation | ✔ | ✔ | 10 | — |

## Changes made to the supplied rules

- `cql/01`, `cql/03`: the `ImageFileName` regex had an unclosed `pwsh(\.exe?` / `curl(\.exe?` group, so most
  alternatives only matched after "pwsh"/"curl". Rewritten as a path-anchored alternation.
- `cql/04`: `SHA256HashString` / `MD5HashString` are not Falcon fields; changed to `SHA256HashData` / `MD5HashData`.
- `cql/05`: the reported-name regex grouped every name under `0b[12]?\.(…)`; regrouped and anchored to a path separator.
- `sigma/01`: added `id` and `status` for consistency with the other rules.
- Sigma and YARA indentation restored (the supplied copies were flattened and would not parse).

## Validation required

- Validate table and field names against your tenant and parser versions; CQL `08`/`09` match `@rawstring`
  and should be rewritten to parsed fields once a parser is confirmed.
- `kql/00` relies on MDVM coverage for the distro kernel; "Not mapped" means verify, not safe.
- `iocs`: confirm the source and redistribution terms of every indicator before publishing. Keep shared-VPN
  and low-confidence infrastructure hunt-only. `ntfy.sh` and `webhook.site` are legitimate services.

## Portfolio lab

`assets/js/artex-library.js` loads these rules into the portfolio's detection lab with deterministic
synthetic telemetry, three correlated investigations (IIS/SQL Server, Weaver OA on Linux, App Service +
cloud control plane), 20 simulated IOC-enrichment records, and labelled tuning corpora for the
webhook-exfiltration and Kerberos 0x6 scenarios. Lab hosts, accounts, and the AWS account ID are fictitious.

Author: Dhruv Singh — 2026-11-06 · lab integration 2026-12-04
