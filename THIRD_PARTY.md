# Third-party tools

wardbook bundles none of these tools. It does not include their code or binaries. Some features can run them if you installed them yourself, or read the file formats they produce. Their licences apply to your use of them, not to wardbook.

| Tool | What wardbook does with it | Licence | Upstream |
|---|---|---|---|
| restic | Can run it for backups and restore checks | BSD-2-Clause (confirmed from the project's GitHub page and README) | https://github.com/restic/restic |
| OSV-Scanner | Can run it for vulnerability scans; reads its output | Apache-2.0 (confirmed from the project's GitHub page) | https://github.com/google/osv-scanner |
| ClamAV | Can run it for malware scans | GPL-2.0 (confirmed from the project's GitHub page and README; the README notes some bundled components have other licences, for example UnRAR) | https://github.com/Cisco-Talos/clamav |
| OpenSSH | Can run it for remote copies | BSD-style, ISC-style and MIT-style terms; "contains no GPL code" (confirmed from the LICENCE file in openssh-portable) | https://www.openssh.org and https://github.com/openssh/openssh-portable |
| Sysmon (Sysinternals) | Reads the events it writes to the Windows event log | UNVERIFIED: the Microsoft page says only that you accept an EULA at install; the licence text was not checked. It is not open source. | https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon |

Licence names above were read from the upstream pages on 30 November 2026. Check upstream before relying on them.
