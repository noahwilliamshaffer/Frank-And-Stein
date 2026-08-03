# LockridgeSecurity Pentesting Tool

> Authorized pentest orchestration platform — fork of [RedAmon](https://github.com/samugit83/redamon), being adapted into **GungnirPT** per an internal build specification.

**Maintainer:** Noah Shaffer / LockridgeSecurity &lt;noah@lockridgesecurity.com&gt;
**Status:** Initial fork. Active adaptation in progress.
**License:** MIT (see `LICENSE`).

---

## What this is

This repository starts as a verbatim fork of the open-source RedAmon
project. It is being progressively adapted into **GungnirPT**, an
AI-native offensive security orchestration platform for authorized
penetration testing, per the GungnirPT specification.

GungnirPT, when complete, is a Layer 7 application-layer orchestration
platform: a web-based command center that pulls the authorized pentest
lifecycle into one auditable place (scope, controlled execution,
findings, evidence, AI-assisted analysis, approval gates, attack-graph
reasoning, report generation), with structured AI context and built-in
defenses against prompt injection.

## What this is not

GungnirPT is not a Linux distribution, not a hypervisor, not malware,
not a C2 implant, and not an autonomous hacking bot. The AI suggests
and explains; it never takes dangerous action by itself. The platform
never runs tools directly on the host machine, never runs unrestricted
shells, never persists implants, and never performs autonomous
exploitation.

## Legal

This tool is intended exclusively for **authorized security testing**,
**educational purposes**, and **research**. Never use it to scan, probe,
or test any system you do not own or have explicit written permission to
test. Unauthorized access is illegal. See `DISCLAIMER.md` for the full
legal disclaimer inherited from upstream.

## Status of the adaptation

The repository currently contains the verbatim RedAmon source tree as
the starting point. The GungnirPT adaptation is being built on top of
this in subsequent commits, following the phased roadmap in the
GungnirPT specification.

Phase 0 introduces the GungnirPT layout (`apps/api`, `apps/worker`,
`apps/sanitizer`, `apps/frontend`, `packages/adapter-sdk`, `infra/`)
alongside the upstream tree. Subsequent phases trim or migrate upstream
components as appropriate.

## Attribution

This is a fork. The upstream `LICENSE` and `THIRD-PARTY-LICENSES.md`
files are preserved unchanged per MIT license requirements. See
`NOTICE.md` for full attribution and the relationship between this
fork and the upstream project.

---

&copy; 2026 Noah Shaffer / LockridgeSecurity. Original RedAmon
copyright &copy; 2026 Samuele Giampieri, Ritesh Gohil. Released
under the MIT License.
