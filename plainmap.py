"""
PlainMap: Standalone, Zero-AI Nmap Scan Interpreter.
Translates technical Nmap scan output into clear, plain English for laymen.
"""

import sys
from plainmap_analyzer import PlainMapEngine, NetLensEngine

__all__ = ["PlainMapEngine", "NetLensEngine"]

def main():
    if len(sys.argv) < 2:
        print("PlainMap: Offline Nmap Plain-English Security Analyzer")
        print("Usage: python plainmap.py <scan.xml> [--html <output.html>]")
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
        html_target = "plainmap_report.html"

    try:
        engine = PlainMapEngine()
        report = engine.analyze_xml_file(xml_path, html_output=html_target)
        print(report)
        print(f"\n[✓] PlainMap HTML report saved: {html_target}")
    except Exception as e:
        print(f"Error running PlainMap: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
