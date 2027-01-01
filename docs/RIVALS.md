# Rivals

Checked 31 December 2026. Questions: "Is the fix for CVE X in this compiled Go program's machine code?" and "Is there a function fingerprint for Go that survives relinking?"

I did not find a free tool that checks a Go program's code for a CVE fix. Parts of both exist. I read pages and some source. I ran none of these tools for this list. Later govulncheck was run on the programs of the measurement ([result](EKSD-RESULT.md#what-govulncheck-says-about-the-same-programs)), and Trivy on two programs of k3s: there it reports CVE-2026-95839 for a build that has the fix, because it reads `v2.2.10-k3s1+dirty` as older than `2.2.10` ([discussion](https://github.com/aquasecurity/trivy/discussions/12100), [raw](../lab/trivy)).

Dates are the latest release (rel) or commit (com) seen today, in 2026 unless a year is given.

| Tool | What it does, and where it stops | Looks at | Licence, date |
|---|---|---|---|
| [govulncheck](https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck) binary mode | Matches module versions and symbol names. Its [source](https://raw.githubusercontent.com/golang/vuln/v1.11.0/internal/vulncheck/binary.go) says that with no package symbols (stripped) it reports by module version | labels, names | [BSD-3](https://github.com/golang/vuln), rel 10 Dec |
| [Trivy](https://trivy.dev/docs/latest/coverage/language/golang/) | Reads build info. Says standard library findings may be false | labels | [Apache-2.0](https://github.com/aquasecurity/trivy), rel 1 Dec |
| [Grype](https://github.com/anchore/grype), [Syft](https://github.com/anchore/syft/blob/main/syft/pkg/cataloger/golang/parse_go_binary.go) | Syft reads Go build info. Grype matches packages, also from Syft lists | labels | Apache-2.0, rel 17 and 16 Dec |
| [vexscan](https://github.com/cwayne18/vexscan) | Is the vulnerable code present and reachable? Uses Go's function table. No fix check seen ([limits](https://cwayne18.github.io/vexscan/known-limits)) | names, labels | MIT, rel 30 Nov |
| [ixdiff](https://github.com/loov/ixdiff) | Compares two Go builds (also [compile archives](https://pkg.go.dev/github.com/loov/ixdiff/ixdiff)) function by function. Hides address noise. No CVE use | code | MIT, rel 19 Dec |
| [fnprint](https://github.com/1rhino2/fnprint) | "triage": does a stripped function lean to the vulnerable or patched build? x86-64 and arm64 ELF. Go not mentioned | emulated behaviour | MIT, rel 8 Oct |
| [BinDiff](https://github.com/google/bindiff), [Diaphora](https://github.com/joxeankoret/diaphora), [Ghidra Version Tracking](https://github.com/NationalSecurityAgency/ghidra/blob/master/Ghidra/Features/VersionTracking/src/main/help/help/topics/VersionTrackingPlugin/Version_Tracking_Intro.html) | Match functions between two binaries for a person to read. No Go CVE verdict seen. Diaphora is an IDA plugin | code | Apache-2.0 com 16 Dec; AGPL-3.0 rel 25 Oct; Apache-2.0 rel 22 Oct |
| [GoReSym](https://github.com/mandiant/GoReSym) (archived 2 Dec), [redress](https://github.com/goretk/redress), [gore](https://github.com/goretk/gore), [unstrip](https://github.com/riven-labs/unstrip) | Recover names and types from stripped Go. No CVE verdict seen | metadata | MIT; AGPL-3.0; BSD and AGPL; Apache-2.0 and MIT. rel 14 Sep, 28 Dec, 18 Dec, 2 Dec |
| [IDA Go FLIRT](https://hex-rays.com/blog/go2pat-a-tool-for-building-signatures-for-golang-binaries) | Names standard library functions. The 2022 post says Go 1.10 to 1.16 | byte patterns | part of IDA, post 2022 |
| [semantic_firewall](https://github.com/BlackVectorOps/semantic_firewall) | Fingerprints Go functions from **source** | source | MIT, rel 22 Oct |
| [Vanir](https://github.com/google/vanir) | Finds missing patches in C, C++, Java source | source | BSD-3, com 22 Dec |
| [Capslock](https://github.com/google/capslock) | Lists what Go packages can do. Not a CVE check | source packages | BSD-3, rel 14 Oct |
| [gorebuild](https://pkg.go.dev/golang.org/x/build/cmd/gorebuild), [gorepro](https://github.com/capnspacehook/gorepro) | Rebuild and compare: Go's own downloads; any Go 1.18+ program. No CVE verdict | whole files | BSD-3 com 23 Dec; MIT com 30 Jun |
| [FIBER](https://github.com/fiberx/fiber), [PDiff](https://github.com/seclab-fudan/PDiff), [PS3](https://github.com/Qi-Zhan/ps3), [Lares](https://github.com/Siyuan-Li201/Lares) | Research code for "is it patched". No Go support seen | code | BSD-2 com 2022; none seen 2020; none seen 2024; none seen 2025 |

**Papers.** [PatchAlign](https://arxiv.org/html/2610.25071) (Oct) tests stripped binaries, on C and C++ projects. [Binary to source matching](https://arxiv.org/html/2612.10160) (Dec) also studies C and C++. [SBind](https://arxiv.org/abs/2611.25394) (Nov) and [PLocator](https://arxiv.org/abs/2501.17413) (2025) work on stripped binaries; their abstracts do not mention Go. BinXray code: not found in my search.

**Vendors.** [Red Hat](https://access.redhat.com/security/updates/backporting) explains that backports keep old version numbers. [Docker](https://docs.docker.com/dhi/core-concepts/attestations/) signs statements about its own images. [Chainguard](https://edu.chainguard.dev/chainguard/chainguard-images/staying-secure/working-with-scanners/) documents scanner errors. These pages offer no check of your program. [Binarly](https://www.binarly.io/blog/binary-patch-validation) has a post on binary patch checks. The page showed no more than its title, as on 30 December.

**Since the notes of 30 December:** ixdiff, fnprint triage and semantic_firewall are new to us. Those notes found nothing Go-specific for backports.

**Could not open:** Red Hat Trusted Profile Analyzer docs (refused), Binarly post body. Reddit not opened.

**Search words** (31 December): detect CVE fix in compiled Go binary stripped; patch presence test open source 2025 2026; golang function fingerprint survives relinking; govulncheck binary mode stripped backport; go-binary-diff functions changed between builds; verify backported fix container Chainguard Docker Red Hat; BinDiff Diaphora Ghidra Go 2026; FLIRT signatures Go; IDA Go plugin FLIRT; OSV-Scanner OSS-Fuzz binary; gorebuild go version -m; Go patch presence pclntab paper; Capslock Trivy Grype Go stripped; Binarly NetRise Quarkslab backport; BinXray PS3 React code; Go binary patch detection (Chinese); "is it actually patched" Go. GitHub search: patch presence golang; go binary diff function; golang binary CVE; go function fingerprint; backport verify go binary; gopclntab diff; stripped go vulnerability; golang binary similarity. "go-binary-diff" as a project: not found in my search.

**Nearest rivals:** ixdiff (library), fnprint triage and govulncheck (question). **What they lack:** ixdiff [masks](https://github.com/loov/ixdiff/blob/main/internal/norm/reloc.go) data it cannot name, or larger than 4096 bytes, so two such references can compare equal; I saw no "unknown" answer, stored fingerprint or CVE verdict. fnprint is not built for Go and gives a likeness score. govulncheck does not compare function bodies.

**What would change the picture:** ixdiff or govulncheck comparing a program's functions with builds made with and without a fix.
