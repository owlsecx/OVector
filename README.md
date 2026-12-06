<h1 align="center">🦉 OVector</h1>

<p align="center"><b>Advanced IPv6 Security Research Framework</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OAttack%20%20%2F%20%20Offensive-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--2.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python-3.8%2B-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OVector/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Use OVector only on systems and networks you own
> or have explicit written permission to test. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OVector is fully open source.** The complete source code is published in
> this repository under the GNU GPL-2.0. Nothing is hidden: read it, build it, audit it.

OVector is an IPv6 security research framework covering host discovery, DNS enumeration, NDP analysis, traffic analysis, attack / DoS modules and address utilities. Offensive modules stay in dry-run by default; live use needs `--lab` plus `--no-dry-run`.

---

## 💭 Why I built this

IPv6 still gets the shallow treatment on a lot of assessments. OVector puts the classic recon / NDP / RA / RH0 paths in one framework with a dry-run default so lab mistakes stay offline.

— Khaled.s.Haddad

---
## ✨ Features

- Recon: alive6, dnsdict6, detect-new-ip6, trace6
- Attack: parasite6, fake_router6, redir6
- DoS: flood_router6, smurf6, dos-new-ip6
- Exploit assessment (RH0, NCE, DAD and related IPv6 weaknesses)
- Utils: address6, interface-info
- Direct module launch via `-m / --module`; `--self-test` for an offline check
- Dry-run by default; live offensive modules require `--lab` and `--no-dry-run`

---

## ⚙️ Requirements

- **Linux**
- From source: Python 3.8+ and [Scapy](https://scapy.net/) (`pip install scapy`)
- Optional: `netifaces`, `dnspython`, `rich`
- Live capture / raw sockets typically need **root** (`sudo`)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OVector` from the
[v1.0 release](https://github.com/owlsecx/OVector/releases/tag/v1.0):

```bash
chmod +x OVector
sudo ./OVector
```

**From source:**

```bash
git clone https://github.com/owlsecx/OVector.git
cd OVector
pip install scapy
sudo python3 OVector.py
```

---

## 🚀 Usage

Launch with no arguments for the interactive menu, or run a module directly:

```bash
sudo ./OVector
sudo ./OVector -m 1 -i eth0 -t 2001:db8::/64
./OVector --self-test
./OVector --help
```

---

## 🗂️ Project layout

```
OVector.py     single-file source (IPv6 research modules + interactive menu)
LICENSE        GNU GPL-2.0 (verbatim)
```

---

## 🔍 Transparency

OVector is fully open source: the complete code is in this repository, so you can
read exactly what it does. **No telemetry, no analytics, no licence check-in.**
This tool links against [Scapy](https://scapy.net/) (GPL-2.0), so the tool as a
whole is distributed under GPL-2.0.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OVector/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OVector is part of the **OwlSec Toolkit**: 275+ original security and privacy
tools, shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v2.0](LICENSE).

This tool links against Scapy (GPL-2.0), so the tool as a whole is distributed
under GPL-2.0. Its full source code is published in this repository (`OVector.py`).

> Other OwlSec tools are separate, independent programs and remain under their
> own licences. This licence applies only to this repository.
