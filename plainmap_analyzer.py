"""
PlainMapEngine: Offline Rule-Based Nmap XML Analysis Engine.
Analyzes Nmap XML scan results and translates technical network fingerprints,
operating systems, ports, firewalls, network paths, and vulnerabilities into plain English.
Uses only the Python standard library.
"""

import json
import os
import sys
import xml.etree.ElementTree as ET
from datetime import datetime, timezone


def resource_path(relative_path: str) -> str:
    """Resolves file paths cleanly whether run as a script or a PyInstaller single-file binary."""
    if hasattr(sys, "_MEIPASS"):
        return os.path.join(sys._MEIPASS, relative_path)
    return os.path.join(os.path.dirname(os.path.abspath(__file__)), relative_path)


class PlainMapEngine:
    def __init__(self, kb_path: str = "knowledge_base.json"):
        resolved = resource_path(kb_path)
        if not os.path.exists(resolved):
            resolved = os.path.abspath(kb_path)
        if not os.path.exists(resolved):
            raise FileNotFoundError(f"Knowledge base file missing: {kb_path} (resolved: {resolved})")

        with open(resolved, "r", encoding="utf-8") as f:
            self.kb = json.load(f)

    def identify_device_role(self, ip: str, mac_vendor: str, hostname: str, open_ports: list, raw_os_list: list, cpe_list: list) -> str:
        """Combines IP patterns, MAC vendor, hostname, OS, and open ports to identify what the device is."""
        sigs = self.kb.get("device_signatures", {})
        combined_text = f"{mac_vendor} {hostname} {' '.join(raw_os_list)} {' '.join(cpe_list)}".lower()

        # 1. Gateway / Router heuristics
        is_gateway_ip = (
            ip in sigs.get("gateway_ips", [])
            or ip.endswith(".1")
            or ip.endswith(".254")
        )
        has_router_ports = any(str(p) in open_ports for p in ["53", "80", "443", "8080", "8443", "8291"])
        has_router_kw = any(kw in combined_text for kw in sigs.get("router_keywords", []))

        if is_gateway_ip and (has_router_ports or has_router_kw):
            vendor_note = f" ({mac_vendor})" if mac_vendor else ""
            return f"Home Router / Network Gateway{vendor_note} — Directs traffic between your devices and the internet."

        if has_router_kw:
            return f"Router, Wi-Fi Extender, or Network Hardware ({mac_vendor or 'Network Device'})"

        # 2. IoT / Media / Camera / Printer heuristics
        if any(kw in combined_text for kw in sigs.get("iot_keywords", [])) or any(str(p) in open_ports for p in ["554", "9100", "631", "1883", "8883", "8008", "8009", "8123"]):
            if "printer" in combined_text or "9100" in open_ports or "631" in open_ports:
                return f"Network Printer ({mac_vendor or 'Printer'})"
            if "camera" in combined_text or "554" in open_ports:
                return f"IP Security Camera / Video Streamer ({mac_vendor or 'Camera'})"
            return f"Smart Home / IoT Device ({mac_vendor or 'Smart Device'})"

        # 3. Mobile / Tablet heuristics
        if any(kw in combined_text for kw in sigs.get("mobile_keywords", [])) or "5555" in open_ports or "62078" in open_ports:
            return f"Smartphone or Tablet ({mac_vendor or 'Mobile Device'})"

        # 4. PC / Laptop heuristics
        if any(kw in combined_text for kw in sigs.get("pc_keywords", [])) or any(w in combined_text for w in ["windows", "macos", "darwin"]) or any(str(p) in open_ports for p in ["135", "139", "445", "3389", "5985"]):
            return f"Desktop or Laptop Computer ({mac_vendor or 'PC'})"

        # 5. Fallback to MAC hardware manufacturer
        if mac_vendor:
            return f"Networked Device (Hardware made by {mac_vendor})"

        return "Unidentified Network Device (May use MAC address privacy randomization)"

    def translate_os(self, raw_os_list: list, cpe_list: list, open_ports: list) -> tuple:
        """
        Translates Nmap technical OS/kernel fingerprints and CPE tags into plain-English descriptions.
        Gracefully handles cases where -O was omitted or blocked by lack of admin privileges.
        """
        combined = " ".join(raw_os_list + cpe_list).lower()

        if raw_os_list or cpe_list:
            for entry in self.kb.get("os_translations", []):
                if entry["match"].lower() in combined:
                    tech_label = raw_os_list[0] if raw_os_list else cpe_list[0]
                    return f"{entry['friendly_name']} [Technical: {tech_label}]", entry["explanation"]

            top_guess = raw_os_list[0] if raw_os_list else cpe_list[0]
            return top_guess, "Detected operating system signature. Running standard vendor software."

        # Graceful fallback when -O was not run or blocked
        if any(p in open_ports for p in ["135", "139", "445", "3389", "5357", "5985"]):
            return "Likely Microsoft Windows PC (Inferred)", "Nmap OS detection (-O) was not included or blocked, but open Windows ports (RPC/SMB/RDP/WinRM) indicate a Windows PC."
        if "5555" in open_ports:
            return "Likely Android Device (Inferred)", "Detected open Android Debug Bridge port (5555), indicating an Android phone, tablet, or TV."
        if "62078" in open_ports or "7000" in open_ports:
            return "Likely Apple Device (Inferred)", "Detected Apple Wi-Fi Sync or AirPlay port, typical of an iPhone, iPad, or Mac."

        return (
            "Operating System Not Detected",
            "Nmap did not detect an OS fingerprint. Run Nmap with Administrator/sudo privileges using '-O' or '-A' to identify the exact OS."
        )

    def translate_reason(self, reason: str) -> str:
        """Translates an Nmap scan probe reason into layman terms."""
        if not reason:
            return ""
        reasons = self.kb.get("scan_reasons", {})
        return reasons.get(reason.lower(), f"Nmap probe received '{reason}' reply.")

    def translate_port_state(self, state: str) -> tuple:
        """Translates any of the 6 Nmap port states into friendly name and explanation."""
        state_map = self.kb.get("port_states", {})
        entry = state_map.get(state.lower())
        if entry:
            return entry.get("meaning", state.upper()), entry.get("explanation", "")
        return state.upper(), f"Port state reported as {state}."

    def extract_script_details(self, script_el: ET.Element) -> dict:
        """Recursively parses script output, tables, and elems into structured details."""
        script_id = script_el.get("id", "script")
        raw_output = script_el.get("output", "").strip()

        tables_data = []
        for table in script_el.findall("table"):
            t_key = table.get("key", "")
            elems = {elem.get("key", f"item_{i}"): elem.text for i, elem in enumerate(table.findall("elem")) if elem.text}
            tables_data.append({"key": t_key, "elems": elems})

        return {
            "id": script_id,
            "output": raw_output,
            "tables": tables_data
        }

    def check_vulnerabilities(self, product: str, version: str, scripts: list) -> list:
        """Checks detected software versions against static CVE flags and Nmap NSE vuln script outputs."""
        warnings = []
        service_string = f"{product} {version}".strip()

        # 1. Static CVE version matching
        if service_string:
            for vuln_sig, description in self.kb.get("cve_flags", {}).items():
                if vuln_sig.lower() in service_string.lower():
                    warnings.append(f"[Known Vulnerability] {description}")

        # 2. Dynamic Nmap NSE script parsing
        for sc in scripts:
            out_upper = sc["output"].upper()
            if any(term in out_upper for term in ["VULNERABLE", "CVE-", "EXPLOITABLE", "LIKELY VULNERABLE"]):
                clean_lines = [line.strip() for line in sc["output"].splitlines() if line.strip()]
                snippet = clean_lines[0] if clean_lines else "Vulnerability flagged by script."
                warnings.append(f"[Active Vulnerability Script: {sc['id']}] {snippet}")

        return warnings

    def calculate_device_exposure(self, open_ports_data: list, vuln_warnings: list) -> tuple:
        """Calculates an overall device exposure rating (CRITICAL, HIGH, MEDIUM, LOW/NORMAL)."""
        if any("CRITICAL" in w for w in vuln_warnings) or any(p.get("risk") == "CRITICAL" for p in open_ports_data):
            return "CRITICAL EXPOSURE", "Immediate attention recommended. One or more critical vulnerabilities or high-risk remote access ports are open."
        if any("HIGH" in w for w in vuln_warnings) or any(p.get("risk") == "HIGH" for p in open_ports_data):
            return "HIGH EXPOSURE", "Action recommended. Services with unencrypted logins, legacy file sharing, or exposed databases were found."
        if any(p.get("risk") == "MEDIUM" for p in open_ports_data):
            return "REVIEW RECOMMENDED", "Standard network services are present, but their access permissions and passwords should be reviewed."
        return "NORMAL / SECURE", "Device exhibits standard local network behavior with no high-risk exposures spotted."

    def parse_nmap_xml(self, root: ET.Element) -> dict:
        """Parses an ElementTree root into rich structured scan data matching nmap.dtd."""
        scan_info = {
            "scanner": root.get("scanner", "nmap"),
            "args": root.get("args", ""),
            "start_time": root.get("startstr", ""),
            "nmap_version": root.get("version", ""),
            "hosts": []
        }

        # Prescan / Postscan scripts
        scan_info["prescripts"] = [self.extract_script_details(s) for s in root.findall("./prescript/script")]
        scan_info["postscripts"] = [self.extract_script_details(s) for s in root.findall("./postscript/script")]

        for host in root.findall("host"):
            status_el = host.find("status")
            state = status_el.get("state", "unknown") if status_el is not None else "unknown"
            reason = status_el.get("reason", "") if status_el is not None else ""
            reason_ttl = status_el.get("reason_ttl", "") if status_el is not None else ""

            # IP & MAC
            ip = "Unknown IP"
            ipv6 = ""
            mac_addr = "Hidden / Local"
            mac_vendor = ""
            for addr in host.findall("address"):
                atype = addr.get("addrtype")
                if atype == "ipv4":
                    ip = addr.get("addr")
                elif atype == "ipv6":
                    ipv6 = addr.get("addr")
                elif atype == "mac":
                    mac_addr = addr.get("addr")
                    mac_vendor = addr.get("vendor", "")

            # Hostname
            hostname = ""
            hostnames_el = host.find("hostnames")
            if hostnames_el is not None:
                hn = hostnames_el.find("hostname")
                if hn is not None:
                    hostname = hn.get("name", "")

            # Uptime & Distance (Network Path)
            uptime_seconds = None
            lastboot_str = ""
            uptime_el = host.find("uptime")
            if uptime_el is not None:
                uptime_seconds = int(uptime_el.get("seconds", "0"))
                lastboot_str = uptime_el.get("lastboot", "")

            distance_hops = None
            dist_el = host.find("distance")
            if dist_el is not None:
                distance_hops = int(dist_el.get("value", "0"))

            # Traceroute
            trace_hops = []
            trace_el = host.find("trace")
            if trace_el is not None:
                for hop in trace_el.findall("hop"):
                    trace_hops.append({
                        "ttl": hop.get("ttl", ""),
                        "ip": hop.get("ipaddr", ""),
                        "rtt": hop.get("rtt", ""),
                        "host": hop.get("host", "")
                    })

            # OS guesses & CPEs
            raw_os_list = []
            cpe_list = []
            os_el = host.find("os")
            if os_el is not None:
                for osmatch in os_el.findall("osmatch"):
                    raw_os_list.append(osmatch.get("name", ""))
                    for osclass in osmatch.findall("osclass"):
                        for cpe in osclass.findall("cpe"):
                            if cpe.text:
                                cpe_list.append(cpe.text)

            # Extraports (filtered / closed summaries)
            extraports_list = []
            filtered_count = 0
            closed_count = 0
            ports_el = host.find("ports")
            if ports_el is not None:
                for extra in ports_el.findall("extraports"):
                    est = extra.get("state", "").lower()
                    ecnt = int(extra.get("count", "0"))
                    reasons = []
                    for er in extra.findall("extrareasons"):
                        reasons.append(f"{er.get('count')} {er.get('reason')}")
                    extraports_list.append({
                        "state": est,
                        "count": ecnt,
                        "reasons": reasons
                    })
                    if "filtered" in est:
                        filtered_count += ecnt
                    elif "closed" in est:
                        closed_count += ecnt

            # Ports & Services
            ports_data = []
            open_port_numbers = []
            host_vulns = []

            if ports_el is not None:
                for port in ports_el.findall("port"):
                    port_id = port.get("portid")
                    protocol = port.get("protocol", "tcp").upper()

                    state_el = port.find("state")
                    p_state = state_el.get("state", "unknown") if state_el is not None else "unknown"
                    p_reason = state_el.get("reason", "") if state_el is not None else ""

                    if p_state == "filtered":
                        filtered_count += 1
                    elif p_state == "open":
                        open_port_numbers.append(port_id)

                    service_el = port.find("service")
                    svc_name = service_el.get("name", "unknown") if service_el is not None else "unknown"
                    product = service_el.get("product", "") if service_el is not None else ""
                    version = service_el.get("version", "") if service_el is not None else ""
                    extrainfo = service_el.get("extrainfo", "") if service_el is not None else ""
                    ostype = service_el.get("ostype", "") if service_el is not None else ""
                    service_cpes = [c.text for c in service_el.findall("cpe") if c.text] if service_el is not None else []

                    # Scripts
                    port_scripts = [self.extract_script_details(s) for s in port.findall("script")]

                    # Knowledge base port match
                    kb_port = self.kb.get("ports", {}).get(port_id)
                    if kb_port:
                        title = kb_port["service"]
                        summary = kb_port["summary"]
                        risk = kb_port["risk"]
                        advice = kb_port["advice"]
                    else:
                        title = f"Port {port_id}/{protocol} ({svc_name})"
                        software_str = f"{product} {version}".strip()
                        summary = f"Runs the '{svc_name}' network service" + (f" via {software_str}." if software_str else ".")
                        risk = "LOW" if int(port_id) > 1024 else "MEDIUM"
                        advice = "Verify whether this application is needed. Close the port if unused."

                    # Port-level vulnerabilities
                    p_vulns = self.check_vulnerabilities(product, version, port_scripts)
                    host_vulns.extend(p_vulns)

                    p_friendly_state, p_state_expl = self.translate_port_state(p_state)
                    p_reason_expl = self.translate_reason(p_reason)

                    ports_data.append({
                        "port": port_id,
                        "protocol": protocol,
                        "state": p_state,
                        "friendly_state": p_friendly_state,
                        "state_explanation": p_state_expl,
                        "reason": p_reason,
                        "reason_explanation": p_reason_expl,
                        "service_name": svc_name,
                        "product": product,
                        "version": version,
                        "extrainfo": extrainfo,
                        "ostype": ostype,
                        "cpes": service_cpes,
                        "title": title,
                        "summary": summary,
                        "risk": risk,
                        "advice": advice,
                        "scripts": port_scripts,
                        "vulns": p_vulns
                    })

            # Host scripts
            host_scripts = [self.extract_script_details(s) for s in host.findall("./hostscript/script")]
            for hs in host_scripts:
                out_upper = hs["output"].upper()
                if any(k in out_upper for k in ["VULNERABLE", "CVE-", "EXPLOITABLE"]):
                    first_l = [line.strip() for line in hs["output"].splitlines() if line.strip()][0]
                    host_vulns.append(f"[Host Script Vulnerability: {hs['id']}] {first_l}")

            # Heuristic translations
            device_role = self.identify_device_role(ip, mac_vendor, hostname, open_port_numbers, raw_os_list, cpe_list)
            os_friendly, os_explanation = self.translate_os(raw_os_list, cpe_list, open_port_numbers)
            open_ports_only = [p for p in ports_data if p["state"] == "open"]
            exposure_rating, exposure_advice = self.calculate_device_exposure(open_ports_only, host_vulns)

            scan_info["hosts"].append({
                "ip": ip,
                "ipv6": ipv6,
                "mac": mac_addr,
                "vendor": mac_vendor,
                "hostname": hostname,
                "state": state,
                "reason": reason,
                "reason_explanation": self.translate_reason(reason),
                "uptime_seconds": uptime_seconds,
                "lastboot": lastboot_str,
                "distance_hops": distance_hops,
                "trace_hops": trace_hops,
                "device_role": device_role,
                "os_friendly": os_friendly,
                "os_explanation": os_explanation,
                "raw_os_list": raw_os_list,
                "cpe_list": cpe_list,
                "filtered_count": filtered_count,
                "closed_count": closed_count,
                "extraports": extraports_list,
                "ports": ports_data,
                "open_ports": open_ports_only,
                "host_scripts": host_scripts,
                "vulns": host_vulns,
                "exposure_rating": exposure_rating,
                "exposure_advice": exposure_advice
            })

        return scan_info

    def generate_terminal_report(self, scan_info: dict) -> str:
        """Formats scan data into a human-readable plain-text terminal report."""
        lines = []
        lines.append("=" * 76)
        lines.append("   PLAINMAP OFFLINE ENGINE: PLAIN-ENGLISH NETWORK & SECURITY AUDIT")
        lines.append("=" * 76)

        active_hosts = [h for h in scan_info["hosts"] if h["state"] == "up"]
        down_hosts = [h for h in scan_info["hosts"] if h["state"] != "up"]
        total_open = sum(len(h["open_ports"]) for h in active_hosts)
        high_risk_count = sum(1 for h in active_hosts if "CRITICAL" in h["exposure_rating"] or "HIGH" in h["exposure_rating"])

        lines.append(f"Scan Overview : {len(active_hosts)} active device(s) online | {total_open} total open port(s)")
        lines.append(f"Risk Rating   : {high_risk_count} device(s) require security review.")
        lines.append("=" * 76)

        if not active_hosts and not down_hosts:
            lines.append("No devices were detected. Check your network connection or target subnet.")
            return "\n".join(lines)

        for i, h in enumerate(active_hosts, 1):
            lines.append("")
            hdr = f"DEVICE #{i}: {h['ip']}"
            if h["hostname"]:
                hdr += f" ({h['hostname']})"
            lines.append(hdr)
            lines.append(f"  • Device Role      : {h['device_role']}")
            lines.append(f"  • Hardware MAC     : {h['mac']}")
            lines.append(f"  • Online Proof     : {h['reason_explanation']} (Status: {h['state']})")
            lines.append(f"  • Operating System : {h['os_friendly']}")
            lines.append(f"    -> Plain English : {h['os_explanation']}")
            lines.append(f"  • Security Status  : [{h['exposure_rating']}]")
            lines.append(f"    -> Advice        : {h['exposure_advice']}")

            if h["distance_hops"] is not None:
                lines.append(f"  • Network Distance : {h['distance_hops']} network hop(s) away from scanner.")

            if h["lastboot"]:
                lines.append(f"  • Last Rebooted    : {h['lastboot']} (Uptime ~{h['uptime_seconds'] // 3600} hours)")

            if h["filtered_count"] > 0:
                lines.append(f"  • Firewall Status  : {h['filtered_count']} port(s) actively filtered/protected.")

            if h["trace_hops"]:
                lines.append("  • Network Route (Hops):")
                for hop in h["trace_hops"]:
                    hop_name = f" ({hop['host']})" if hop['host'] else ""
                    lines.append(f"      Hop {hop['ttl']}: {hop['ip']}{hop_name} [RTT: {hop['rtt']}ms]")

            lines.append("-" * 76)

            if not h["open_ports"]:
                lines.append("  [✓] NO OPEN PORTS: Device has no listening network services exposed.")
            else:
                lines.append(f"  OPEN DOORS (PORTS) FOUND: {len(h['open_ports'])}")
                for p in h["open_ports"]:
                    lines.append(f"\n  [Port {p['port']}/{p['protocol']}] — {p['title']} | Risk: {p['risk']}")
                    lines.append(f"    - Purpose       : {p['summary']}")
                    if p["product"] or p["version"]:
                        lines.append(f"    - Software      : {p['product']} {p['version']}".strip())
                    lines.append(f"    - State Details : {p['friendly_state']} ({p['reason_explanation']})")
                    lines.append(f"    - Action Advice : {p['advice']}")

                    for v in p["vulns"]:
                        lines.append(f"    [!] ALERT       : {v}")

            if h["vulns"]:
                lines.append("\n  [!] SECURITY WARNINGS:")
                for v in set(h["vulns"]):
                    lines.append(f"    * {v}")

            lines.append("=" * 76)

        if down_hosts:
            lines.append(f"\n[i] Inactive / Offline Hosts ({len(down_hosts)}):")
            for dh in down_hosts:
                lines.append(f"  • {dh['ip']}: Offline ({dh['reason_explanation'] or 'No response'})")

        return "\n".join(lines)

    def generate_html_report(self, scan_info: dict, output_file: str = "plainmap_report.html") -> str:
        """Generates a modern, responsive, standalone HTML report with embedded CSS/JS and no external dependencies."""
        active_hosts = [h for h in scan_info["hosts"] if h["state"] == "up"]
        down_hosts = [h for h in scan_info["hosts"] if h["state"] != "up"]
        total_open = sum(len(h["open_ports"]) for h in active_hosts)
        high_risk_count = sum(1 for h in active_hosts if "CRITICAL" in h["exposure_rating"] or "HIGH" in h["exposure_rating"])
        now_str = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

        def risk_color(rating):
            if "CRITICAL" in rating:
                return "#ef4444"
            if "HIGH" in rating:
                return "#f97316"
            if "REVIEW" in rating or "MEDIUM" in rating:
                return "#eab308"
            return "#10b981"

        def risk_badge_class(rating):
            if "CRITICAL" in rating:
                return "badge-critical"
            if "HIGH" in rating:
                return "badge-high"
            if "REVIEW" in rating or "MEDIUM" in rating:
                return "badge-medium"
            return "badge-low"

        cards_html = []
        for i, h in enumerate(active_hosts, 1):
            badge_class = risk_badge_class(h["exposure_rating"])

            # Ports table rows
            port_rows = []
            for p in h["open_ports"]:
                p_badge = risk_badge_class(p["risk"])
                sw = f"{p['product']} {p['version']}".strip() or "Standard Service"
                alerts = "".join([f"<div class='vuln-alert'>⚠️ {v}</div>" for v in p["vulns"]])
                port_rows.append(f"""
                <tr>
                    <td><strong>{p['port']}</strong>/{p['protocol']}</td>
                    <td>{p['title']}</td>
                    <td><span class='service-sw'>{sw}</span></td>
                    <td><span class='badge {p_badge}'>{p['risk']}</span></td>
                    <td>{p['summary']}<br><small class='text-muted'>💡 {p['advice']}</small>{alerts}</td>
                </tr>
                """)

            ports_table = "".join(port_rows) if port_rows else "<tr><td colspan='5' class='text-center text-muted'>✓ No open ports discovered on this device.</td></tr>"

            # Traceroute rows
            trace_html = ""
            if h.get("trace_hops"):
                hops_items = []
                for hop in h["trace_hops"]:
                    hop_ttl = hop.get("ttl", "")
                    hop_ip = hop.get("ip", "")
                    hop_host = f" ({hop['host']})" if hop.get("host") else ""
                    hop_rtt = hop.get("rtt", "")
                    hops_items.append(f"<li><strong>Hop {hop_ttl}</strong>: {hop_ip}{hop_host} <span class='badge badge-low'>{hop_rtt} ms</span></li>")
                hops_li = "".join(hops_items)
                trace_html = f"""
                <div class='detail-group'>
                    <h4>🌐 Network Route (Traceroute)</h4>
                    <ul class='trace-list'>{hops_li}</ul>
                </div>
                """

            # Uptime & Distance metadata pills
            meta_pills = []
            if h.get("distance_hops") is not None:
                meta_pills.append(f"<span class='pill'>📍 {h['distance_hops']} hop(s) away</span>")
            if h.get("lastboot"):
                meta_pills.append(f"<span class='pill'>⏱️ Last reboot: {h['lastboot']}</span>")
            if h.get("filtered_count", 0) > 0:
                meta_pills.append(f"<span class='pill pill-firewall'>🛡️ {h['filtered_count']} port(s) firewalled</span>")
            pills_html = " ".join(meta_pills)

            # Vulnerabilities box
            vuln_box = ""
            if h.get("vulns"):
                v_items = "".join([f"<li>{v}</li>" for v in sorted(set(h["vulns"]))])
                vuln_box = f"""
                <div class='card-alerts'>
                    <h4>🚨 Identified Security Risks</h4>
                    <ul>{v_items}</ul>
                </div>
                """

            host_ip = h.get("ip", "Unknown IP")
            host_name_display = f"({h['hostname']})" if h.get("hostname") else ""
            device_role = h.get("device_role", "Network Device")
            exposure_rating = h.get("exposure_rating", "NORMAL / SECURE")
            exposure_color = risk_color(exposure_rating)
            vendor_display = h.get("vendor") or "Local or Private Randomized MAC"
            os_friendly = h.get("os_friendly", "Operating System Not Detected")
            os_explanation = h.get("os_explanation", "")
            mac_display = h.get("mac", "Hidden / Local")
            host_state_upper = h.get("state", "unknown").upper()
            reason_explanation = h.get("reason_explanation", "")
            exposure_advice = h.get("exposure_advice", "")

            cards_html.append(f"""
            <div class='host-card' data-ip='{host_ip}' data-role='{device_role}' data-risk='{exposure_rating}'>
                <div class='card-header'>
                    <div>
                        <span class='host-index'>#{i}</span>
                        <h3 class='host-ip'>{host_ip} <small class='host-name'>{host_name_display}</small></h3>
                        <p class='host-role'>{device_role}</p>
                    </div>
                    <div class='header-right'>
                        <span class='badge {badge_class}'>{exposure_rating}</span>
                    </div>
                </div>

                <div class='card-body'>
                    <div class='info-grid'>
                        <div class='info-item'>
                            <span class='info-label'>Operating System</span>
                            <span class='info-value'>{os_friendly}</span>
                            <span class='info-sub'>{os_explanation}</span>
                        </div>
                        <div class='info-item'>
                            <span class='info-label'>Hardware MAC / Vendor</span>
                            <span class='info-value'>{mac_display}</span>
                            <span class='info-sub'>{vendor_display}</span>
                        </div>
                        <div class='info-item'>
                            <span class='info-label'>Online Detection</span>
                            <span class='info-value'>{host_state_upper}</span>
                            <span class='info-sub'>{reason_explanation}</span>
                        </div>
                        <div class='info-item'>
                            <span class='info-label'>Exposure Advice</span>
                            <span class='info-value' style='color: {exposure_color};'>{exposure_rating}</span>
                            <span class='info-sub'>{exposure_advice}</span>
                        </div>
                    </div>

                    <div class='pills-row'>{pills_html}</div>

                    {vuln_box}

                    <div class='table-responsive'>
                        <table class='ports-table'>
                            <thead>
                                <tr>
                                    <th>Port</th>
                                    <th>Service</th>
                                    <th>Software Version</th>
                                    <th>Risk</th>
                                    <th>Plain-English Function & Advice</th>
                                </tr>
                            </thead>
                            <tbody>
                                {ports_table}
                            </tbody>
                        </table>
                    </div>

                    {trace_html}
                </div>
            </div>
            """)

        if cards_html:
            all_cards_html = "\n".join(cards_html)
        else:
            all_cards_html = """
            <div class='no-hosts-card'>
                <div class='no-hosts-icon'>🔍</div>
                <h3>No Active Devices Responded</h3>
                <p>The scan completed, but no responding hosts or open ports were detected at the targeted destination.</p>
                <div class='no-hosts-tips'>
                    <strong>Troubleshooting & Recommended Actions:</strong>
                    <ul>
                        <li><strong>Host Firewall / ICMP Ping Filter:</strong> Target devices (especially Windows machines and smartphones) often drop ping probes. Re-run the scan with <code>-Pn</code> to force scanning even if ping fails.</li>
                        <li><strong>Administrator Privileges:</strong> Raw ARP discovery requires Administrator rights. Run <code>run_scan.bat</code> as Administrator.</li>
                        <li><strong>Subnet Verification:</strong> Check your local subnet (e.g., <code>192.168.1.0/24</code> or <code>10.0.0.0/24</code>) via <code>ipconfig</code>.</li>
                    </ul>
                </div>
            </div>
            """

        # Down hosts section
        down_hosts_html = ""
        if down_hosts:
            dh_items = "".join([f"<li><strong>{dh['ip']}</strong>: Offline ({dh['reason_explanation'] or 'No response'})</li>" for dh in down_hosts])
            down_hosts_html = f"""
            <div class='offline-section'>
                <h3>💤 Inactive / Offline Hosts ({len(down_hosts)})</h3>
                <ul>{dh_items}</ul>
            </div>
            """

        html_template = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PlainMap Security Audit Report</title>
    <style>
        :root {{
            --bg-color: #0b0f19;
            --surface-color: #111827;
            --surface-border: #1f2937;
            --card-color: #172033;
            --card-border: #23314d;
            --text-primary: #f3f4f6;
            --text-secondary: #9ca3af;
            --text-muted: #6b7280;
            --accent-cyan: #06b6d4;
            --accent-blue: #3b82f6;
            --color-critical: #ef4444;
            --color-high: #f97316;
            --color-medium: #eab308;
            --color-low: #10b981;
        }}
        * {{ box-sizing: border-box; margin: 0; padding: 0; }}
        body {{
            background-color: var(--bg-color);
            color: var(--text-primary);
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            line-height: 1.5;
            padding: 24px;
        }}
        .container {{ max-width: 1200px; margin: 0 auto; }}
        header {{
            background: linear-gradient(135deg, #1e293b, #0f172a);
            border: 1px solid var(--surface-border);
            border-radius: 12px;
            padding: 28px 32px;
            margin-bottom: 24px;
            box-shadow: 0 10px 25px rgba(0,0,0,0.4);
        }}
        .header-top {{ display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px; }}
        h1 {{ font-size: 26px; font-weight: 700; color: #fff; letter-spacing: -0.5px; }}
        .header-sub {{ color: var(--accent-cyan); font-weight: 500; font-size: 14px; margin-top: 4px; }}
        .timestamp {{ color: var(--text-muted); font-size: 13px; text-align: right; }}
        
        /* Stats Ribbon */
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 16px;
            margin-top: 24px;
        }}
        .stat-card {{
            background-color: var(--surface-color);
            border: 1px solid var(--surface-border);
            border-radius: 8px;
            padding: 16px 20px;
        }}
        .stat-val {{ font-size: 28px; font-weight: 700; color: #fff; }}
        .stat-label {{ font-size: 13px; color: var(--text-secondary); text-transform: uppercase; letter-spacing: 0.5px; }}

        /* Filter bar */
        .toolbar {{
            display: flex;
            gap: 12px;
            margin-bottom: 24px;
            flex-wrap: wrap;
        }}
        .search-box {{
            flex: 1;
            min-width: 250px;
            background-color: var(--surface-color);
            border: 1px solid var(--surface-border);
            color: #fff;
            padding: 10px 16px;
            border-radius: 8px;
            font-size: 14px;
        }}
        .search-box:focus {{ outline: none; border-color: var(--accent-cyan); }}

        /* Host Cards */
        .host-card {{
            background-color: var(--card-color);
            border: 1px solid var(--card-border);
            border-radius: 12px;
            margin-bottom: 24px;
            overflow: hidden;
            box-shadow: 0 4px 15px rgba(0,0,0,0.25);
            transition: transform 0.15s ease, border-color 0.15s ease;
        }}
        .host-card:hover {{ border-color: #3b82f6; }}
        .card-header {{
            background: rgba(17, 24, 39, 0.7);
            padding: 18px 24px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid var(--card-border);
        }}
        .host-index {{
            background: #334155;
            color: #cbd5e1;
            font-size: 11px;
            font-weight: 700;
            padding: 2px 8px;
            border-radius: 4px;
            margin-right: 8px;
        }}
        .host-ip {{ font-size: 18px; font-weight: 700; color: #fff; display: inline-block; }}
        .host-name {{ color: var(--text-secondary); font-weight: 400; font-size: 14px; }}
        .host-role {{ font-size: 14px; color: var(--accent-cyan); margin-top: 4px; font-weight: 500; }}

        .card-body {{ padding: 24px; }}
        .info-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
            gap: 16px;
            margin-bottom: 20px;
        }}
        .info-item {{
            background: rgba(15, 23, 42, 0.4);
            border: 1px solid rgba(255, 255, 255, 0.05);
            padding: 12px 14px;
            border-radius: 6px;
        }}
        .info-label {{ display: block; font-size: 11px; color: var(--text-muted); text-transform: uppercase; margin-bottom: 4px; font-weight: 600; }}
        .info-value {{ display: block; font-size: 14px; font-weight: 600; color: #f3f4f6; }}
        .info-sub {{ display: block; font-size: 12px; color: var(--text-secondary); margin-top: 3px; line-height: 1.4; }}

        /* Badges & Pills */
        .badge {{
            display: inline-block;
            padding: 4px 10px;
            border-radius: 20px;
            font-size: 11px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }}
        .badge-critical {{ background: rgba(239, 68, 68, 0.2); color: #f87171; border: 1px solid #ef4444; }}
        .badge-high {{ background: rgba(249, 115, 22, 0.2); color: #fb923c; border: 1px solid #f97316; }}
        .badge-medium {{ background: rgba(234, 179, 8, 0.2); color: #facc15; border: 1px solid #eab308; }}
        .badge-low {{ background: rgba(16, 185, 129, 0.2); color: #34d399; border: 1px solid #10b981; }}

        .pills-row {{ display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 18px; }}
        .pill {{
            background: #1e293b;
            border: 1px solid #334155;
            color: #cbd5e1;
            padding: 4px 10px;
            border-radius: 6px;
            font-size: 12px;
        }}
        .pill-firewall {{ border-color: var(--accent-cyan); color: var(--accent-cyan); }}

        /* Security alerts box */
        .card-alerts {{
            background: rgba(239, 68, 68, 0.1);
            border: 1px solid rgba(239, 68, 68, 0.3);
            border-radius: 8px;
            padding: 14px 18px;
            margin-bottom: 20px;
        }}
        .card-alerts h4 {{ color: #f87171; font-size: 13px; text-transform: uppercase; margin-bottom: 8px; }}
        .card-alerts ul {{ list-style-type: none; font-size: 13px; color: #fca5a5; }}
        .card-alerts li {{ margin-bottom: 4px; }}

        /* Ports Table */
        .table-responsive {{ overflow-x: auto; margin-top: 10px; }}
        .ports-table {{
            width: 100%;
            border-collapse: collapse;
            font-size: 13px;
            background: rgba(15, 23, 42, 0.6);
            border-radius: 8px;
            overflow: hidden;
        }}
        .ports-table th {{
            background: #1e293b;
            color: #cbd5e1;
            text-align: left;
            padding: 10px 14px;
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            border-bottom: 1px solid var(--surface-border);
        }}
        .ports-table td {{
            padding: 12px 14px;
            border-bottom: 1px solid rgba(255,255,255,0.05);
            vertical-align: top;
        }}
        .service-sw {{ color: var(--accent-cyan); font-weight: 500; font-size: 12px; }}
        .vuln-alert {{ color: #f87171; font-size: 11px; margin-top: 4px; }}

        /* Traceroute list */
        .trace-list {{ list-style-type: none; margin-top: 8px; font-size: 13px; }}
        .trace-list li {{ padding: 4px 0; color: var(--text-secondary); }}

        /* Offline section */
        .offline-section {{
            background: var(--surface-color);
            border: 1px solid var(--surface-border);
            border-radius: 8px;
            padding: 18px 24px;
            margin-top: 30px;
        }}
        .offline-section h3 {{ font-size: 15px; margin-bottom: 10px; color: var(--text-muted); }}
        .offline-section ul {{ list-style-type: none; font-size: 13px; color: var(--text-muted); }}
        .offline-section li {{ margin-bottom: 4px; }}

        /* Empty state & utilities */
        .no-hosts-card {{
            background-color: var(--surface-color);
            border: 1px dashed var(--surface-border);
            border-radius: 12px;
            padding: 40px 30px;
            text-align: center;
            margin: 20px 0;
        }}
        .no-hosts-icon {{ font-size: 48px; margin-bottom: 16px; }}
        .no-hosts-card h3 {{ font-size: 20px; color: #fff; margin-bottom: 8px; }}
        .no-hosts-card p {{ color: var(--text-secondary); font-size: 14px; max-width: 600px; margin: 0 auto 20px auto; }}
        .no-hosts-tips {{
            background: rgba(15, 23, 42, 0.7);
            border: 1px solid var(--surface-border);
            border-radius: 8px;
            padding: 16px 20px;
            max-width: 640px;
            margin: 0 auto;
            text-align: left;
            font-size: 13px;
            color: var(--text-secondary);
        }}
        .no-hosts-tips strong {{ color: var(--accent-cyan); display: block; margin-bottom: 8px; }}
        .no-hosts-tips ul {{ padding-left: 20px; }}
        .no-hosts-tips li {{ margin-bottom: 6px; }}
        .no-hosts-tips code {{ background: #1e293b; color: #38bdf8; padding: 2px 6px; border-radius: 4px; font-size: 12px; }}

        .text-center {{ text-align: center; }}
        .text-muted {{ color: var(--text-muted); }}

        footer {{
            text-align: center;
            color: var(--text-muted);
            font-size: 12px;
            margin-top: 40px;
            padding-bottom: 20px;
        }}
    </style>
</head>
<body>
    <div class="container">
        <header>
            <div class="header-top">
                <div>
                    <h1>PlainMap Plain-English Security Audit</h1>
                    <div class="header-sub">Built-in Standalone Offline Engine • Zero-AI Dependency</div>
                </div>
                <div class="timestamp">
                    Generated: {now_str}<br>
                    Nmap Command: <code>{scan_info['args'] or 'Live Network Scan'}</code>
                </div>
            </div>

            <div class="stats-grid">
                <div class="stat-card">
                    <div class="stat-val">{len(active_hosts)}</div>
                    <div class="stat-label">Active Devices</div>
                </div>
                <div class="stat-card">
                    <div class="stat-val">{total_open}</div>
                    <div class="stat-label">Total Open Ports</div>
                </div>
                <div class="stat-card">
                    <div class="stat-val" style="color: {'#ef4444' if high_risk_count > 0 else '#10b981'};">{high_risk_count}</div>
                    <div class="stat-label">Devices Needing Attention</div>
                </div>
            </div>
        </header>

        <div class="toolbar">
            <input type="text" id="searchInput" class="search-box" placeholder="🔍 Search by IP, device role, port, OS, or security status..." onkeyup="filterCards()">
        </div>

        <div id="hostsContainer">
            {all_cards_html}
        </div>

        {down_hosts_html}

        <footer>
            PlainMap Standalone Nmap Interpreter • Offline Cybersecurity Inspection Report
        </footer>
    </div>

    <script>
        function filterCards() {{
            const input = document.getElementById('searchInput').value.toLowerCase();
            const cards = document.getElementsByClassName('host-card');
            for (let card of cards) {{
                const text = card.innerText.toLowerCase();
                if (text.includes(input)) {{
                    card.style.display = '';
                }} else {{
                    card.style.display = 'none';
                }}
            }}
        }}
    </script>
</body>
</html>
"""
        with open(output_file, "w", encoding="utf-8") as f:
            f.write(html_template)

        return os.path.abspath(output_file)

    def analyze_xml_file(self, xml_file: str, html_output: str = None) -> str:
        """Parses an Nmap XML file, returns terminal text report, and writes HTML report if requested or default."""
        if not os.path.exists(xml_file):
            raise FileNotFoundError(f"Scan file not found: {xml_file}")
        tree = ET.parse(xml_file)
        scan_info = self.parse_nmap_xml(tree.getroot())

        if html_output:
            self.generate_html_report(scan_info, html_output)

        return self.generate_terminal_report(scan_info)

    def analyze_xml_string(self, xml_string: str) -> str:
        """Parses an Nmap XML string from memory and returns a formatted layman report."""
        root = ET.fromstring(xml_string)
        scan_info = self.parse_nmap_xml(root)
        return self.generate_terminal_report(scan_info)

    # Backward compatibility alias
    def analyze_xml(self, xml_file: str) -> str:
        return self.analyze_xml_file(xml_file)


# Backward compatibility alias
NetLensEngine = PlainMapEngine


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python plainmap_analyzer.py <nmap_scan.xml> [--html <output.html>]")
        sys.exit(1)

    xml_path = sys.argv[1]
    html_target = None
    if "--html" in sys.argv:
        h_idx = sys.argv.index("--html")
        if h_idx + 1 < len(sys.argv):
            html_target = sys.argv[h_idx + 1]
        else:
            html_target = "plainmap_report.html"
    else:
        # Default HTML report alongside XML file
        base, _ = os.path.splitext(xml_path)
        html_target = f"{base}_report.html" if base != "plainmap_scan" else "plainmap_report.html"

    try:
        engine = PlainMapEngine()
        terminal_report = engine.analyze_xml_file(xml_path, html_output=html_target)
        print(terminal_report)
        if html_target and os.path.exists(html_target):
            print(f"\n[✓] Interactive PlainMap HTML report generated at: {os.path.abspath(html_target)}")
    except Exception as e:
        print(f"Error running PlainMap Analyzer: {e}")
        sys.exit(1)
