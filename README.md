# PlainMap — Standalone Nmap Plain-English Security Analyzer

**PlainMap** is a single-window desktop terminal tool that executes Nmap network scans and automatically translates raw technical results into plain English.

It is **100% self-contained and operates out-of-the-box with zero AI / LLM dependencies**. It relies entirely on a deterministic rule-based engine and an enriched offline cybersecurity knowledge base (`knowledge_base.json`).

---

## Key Highlights

1. **100% Standalone & Zero AI Dependencies**:
   - Requires no Ollama, no Gemma, no API keys, no internet connection, and no GPU.
   - Deterministic and instantaneous analysis: network results are translated using rule-based heuristics and an offline cybersecurity dictionary.
2. **Decoy Cloaking Feature (`-D` / `-Decoy`)**:
   - Allows users to specify decoy IP addresses before scanning (e.g. `192.168.1.99`, `10.0.0.5,10.0.0.6,ME`, or `RND:5` for random spoofed decoys).
   - The target host's intrusion detection system (IDS) sees port probes originating from multiple decoy IP addresses simultaneously, cloaking the true scanner origin.
3. **Comprehensive Nmap DTD XML Parsing**:
   - **Host & Discovery States**: Translates `<status state="up|down">` and probe reasons (`arp-response`, `echo-reply`, `syn-ack`, `reset`, `no-response`, etc.), explaining in plain English *why* a device is online or offline.
   - **Port States & Reasons**: Handles all 6 Nmap port states (`open`, `closed`, `filtered`, `unfiltered`, `open|filtered`, `closed|filtered`) along with probe response reasons and `<extraports>` firewall summaries.
   - **Operating System & Kernel Translations**: Decodes technical OS fingerprints (`<osmatch>`, `<osclass>`, and `<cpe>`) into commercial device names, covering:
     - **Android 17 (2026)** (`Linux 6.18` / `android17-6.18`, GKI `6.12`, `6.6`, `6.1`, `5.15`)
     - **Android 16, 15, 14, 13, 12, 11, 10, 9**
     - **Windows Server 2025, 2022, 2019, 2016**
     - **Windows 11, 10, 8.1, 7, XP**
     - **macOS 15 (Sequoia), 14 (Sonoma), 13 (Ventura), iOS 18/17/16, Darwin**
     - **Linux Distributions** (`Ubuntu`, `Debian`, `Kali`, `Alpine`, `Arch`, `RHEL`, `CentOS`)
     - **Network Appliances** (`OpenWrt`, `MikroTik / RouterOS`, `pfSense / OPNsense`, `FreeBSD`)
   - **Network Path & Diagnostics**: Parses network distance (`<distance>` hops), target device uptime and reboot timestamps (`<uptime>`), and network route hops (`<trace>` / `<hop>` from `--traceroute`).
   - **Script & Vulnerability Detection**: Deep-parses NSE scripts across `<prescript>`, `<hostscript>`, and `<port><script>` (including `--script vuln`), flagging known CVEs and insecure default configurations.
4. **Dual Deliverables on Every Scan**:
   - **Live Terminal Report**: Clean, structured, color-coded plain-English output directly inside your terminal window.
   - **Interactive HTML Report (`plainmap_report.html`)**: An offline, zero-dependency, modern dark-mode dashboard with real-time search/filtering across hosts, ports, device roles, and security alerts. Can be opened in any web browser.
5. **Dual Engine Implementation**:
   - **PowerShell Engine (`run_scan.ps1`)**: Runs natively on any Windows machine using built-in PowerShell and `.NET` XML parsers—works even if Python is not installed.
   - **Python Engine (`plainmap_analyzer.py` / `plainmap.py`)**: Standard Python 3 library (`xml.etree.ElementTree`) with `sys._MEIPASS` PyInstaller compatibility for cross-platform and standalone executable bundling.

---

## File & Folder Structure

```
plainmap/
├── knowledge_base.json   # Device signatures, OS mappings, port dictionary, CVE flags, port states, and scan reasons
├── plainmap_analyzer.py  # Standalone Python PlainMapEngine (ElementTree + knowledge_base.json)
├── plainmap.py           # Top-level Python CLI entry point and module import
├── run_scan.bat          # One-click Windows launcher (handles Admin self-elevation, decoy input & menus)
├── run_scan.ps1          # Core scan runner, decoy orchestrator & native PowerShell analysis engine
├── plainmap_scan.xml     # Raw Nmap XML scan output (generated after scan)
├── plainmap_report.html  # Standalone interactive HTML security report (generated after scan)
├── README.md             # Project documentation and architectural manual
├── .gitignore            # Git exclusion rules
├── .env.example          # Reference environment configuration
└── .vscode/              # Editor workspace & launch configurations
```

### Detailed Component Explanations

| File / Component | Role & Functionality |
| :--- | :--- |
| **`knowledge_base.json`** | **Offline Knowledge Base.** Stores device identification signatures (gateway IP patterns, router/mobile/PC/IoT keywords), OS/kernel/CPE-to-layman translations (Android 17–9, Windows Server 2025–2016, modern Windows/macOS/Linux), common port explanations (ports 20 through 62078), port state translations (`port_states`), probe response reason mappings (`scan_reasons`), and static CVE signatures. |
| **`plainmap_analyzer.py`** | **Python Analysis Engine (`PlainMapEngine`).** Pure Python standard library implementation. Parses any Nmap XML file matching `nmap.dtd`, translates all technical details to plain English, and outputs both terminal text and `plainmap_report.html`. Supports `--html <path>` CLI option and PyInstaller single-file packaging. |
| **`plainmap.py`** | **CLI Entry Point.** Convenient script wrapper for invoking the PlainMap analysis engine directly on any XML file from the command line. |
| **`run_scan.ps1`** | **Native PowerShell Runner & Analyzer.** Locates `nmap.exe`, verifies Npcap/Admin privileges, configures decoy cloaking (`-Decoy`), runs the scan with live console progress, and executes the rule-based analyzer natively in PowerShell (or via Python if available). Always outputs both terminal results and the interactive HTML report. |
| **`run_scan.bat`** | **One-Click Windows Launcher.** Batch script that automatically elevates to Administrator privileges, prompts for target subnet, scan profile, and optional decoy IPs, and invokes `run_scan.ps1`. |
| **`plainmap_report.html`** | **Interactive Report.** Generated on every scan. Fully self-contained (all CSS and JS embedded inline with zero external network calls). Features search-as-you-type, risk badges, device role cards, port tables, traceroute routes, and uptime diagnostics. |

---

## How to Run

### Option 1: One-Click Interactive Launcher (Recommended)
Double-click **`run_scan.bat`**:
1. Accept the Windows Administrator prompt when prompted (unlocks raw SYN packets `-sS`, OS detection `-O`, and decoy spoofing `-D`).
2. Enter your target IP or subnet (or press **Enter** to accept default `192.168.1.0/24`).
3. Select your scan profile:
   - `1` : **Device & OS Inventory** (Detects devices, operating systems, and open ports)
   - `2` : **Quick Ping Sweep** (Finds active devices without port scanning)
   - `3` : **Full Security & Vulnerability Audit** (Ports, OS, NSE scripts, and Traceroute)
4. (Optional) Enter Decoy IP(s) to cloak your scan origin (e.g. `192.168.1.99`, `10.0.0.1,10.0.0.2`, or `RND:5` for 5 random decoy IPs, or press **Enter** to skip).
5. View the plain-English analysis directly in your terminal.
6. Once analysis is complete, use the interactive completion controls:
   - Press **`Enter`** to start another scan immediately (allows consecutive scans across different targets/profiles).
   - Press **`O`** to open the interactive HTML report (`plainmap_report.html`) in your default browser.
   - Press **`Esc`** (or **`Q`**) when you are completely done to exit and close the window.

---

### Option 2: Running from PowerShell CLI

Run `run_scan.ps1` directly from PowerShell:

```powershell
# Default scan (Device & OS Inventory on 192.168.1.0/24)
powershell.exe -ExecutionPolicy Bypass -File .\run_scan.ps1

# Scan with Decoy Cloaking enabled (using 5 random decoy IPs)
powershell.exe -ExecutionPolicy Bypass -File .\run_scan.ps1 -Target "192.168.1.50" -Profile devices -Decoy "RND:5"

# Scan with specific Decoy IP addresses
powershell.exe -ExecutionPolicy Bypass -File .\run_scan.ps1 -Target "192.168.1.1" -Profile devices -Decoy "192.168.1.88,192.168.1.99,ME"

# Run a deep security audit with traceroute and vulnerability scripts
powershell.exe -ExecutionPolicy Bypass -File .\run_scan.ps1 -Target "192.168.1.1" -Profile full

# Custom output file paths
powershell.exe -ExecutionPolicy Bypass -File .\run_scan.ps1 -Target "192.168.1.0/24" -OutputFile "myscan.xml" -HtmlReport "myreport.html"
```

---

### Option 3: Running the Python Analyzer Standalone

If you already have an Nmap XML file:

```bash
# Analyze XML and print terminal report + generate default plainmap_report.html
python plainmap.py plainmap_scan.xml

# Or using plainmap_analyzer.py directly:
python plainmap_analyzer.py plainmap_scan.xml

# Specify custom HTML output path:
python plainmap.py plainmap_scan.xml --html custom_report.html
```

---

## Building a Standalone Executable with PyInstaller

PlainMap uses `sys._MEIPASS` path resolution so it bundles cleanly into a single binary with zero external dependencies:

```bash
pyinstaller --onefile --name plainmap --add-data "knowledge_base.json;." plainmap.py
```
This produces `dist/plainmap.exe`, which can run on any Windows machine without requiring Python or external files.
