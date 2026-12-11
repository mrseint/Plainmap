<#
.SYNOPSIS
    PlainMap Standalone Desktop Companion & Automated Terminal Pipeline
.DESCRIPTION
    Runs Nmap scans on your local network, parses findings in real-time,
    and interprets results into plain English using the built-in PlainMap
    offline analysis engine and knowledge base. 
    100% standalone with zero AI/LLM dependencies.
    Includes Decoy Cloaking (-Decoy / -D) support to mask your scanning IP.
#>

param(
    [string]$Target = "192.168.1.0/24",
    [ValidateSet("quick", "devices", "full", "custom")]
    [string]$Profile = "devices",
    [string]$CustomArgs = "",
    [string]$Decoy = "",
    [string]$OutputFile = "plainmap_scan.xml",
    [string]$HtmlReport = "plainmap_report.html"
)

# Ensure paths are resolved relative to script directory
$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
if (-not [System.IO.Path]::IsPathRooted($OutputFile)) {
    $OutputFile = Join-Path $ScriptDir $OutputFile
}
if (-not [System.IO.Path]::IsPathRooted($HtmlReport)) {
    $HtmlReport = Join-Path $ScriptDir $HtmlReport
}
$KbPath = Join-Path $ScriptDir "knowledge_base.json"
$PythonScriptPath = Join-Path $ScriptDir "plainmap_analyzer.py"
if (-not (Test-Path $PythonScriptPath)) {
    $PythonScriptPath = Join-Path $ScriptDir "plainmap.py"
}

Clear-Host
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host " PlainMap Standalone Network Scanner & Security Analyzer  " -ForegroundColor White
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host ""

# 1. Check Administrator Rights
$IsAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if ($IsAdmin) {
    Write-Host "[✓] Running with Administrator privileges." -ForegroundColor Green
} else {
    Write-Host "[!] Note: Terminal is not running as Administrator." -ForegroundColor Yellow
}

# 2. Locate Nmap
$NmapPath = "C:\Program Files (x86)\Nmap\nmap.exe"
if (-not (Test-Path $NmapPath)) {
    $CommandNmap = Get-Command nmap -ErrorAction SilentlyContinue
    if ($CommandNmap) {
        $NmapPath = $CommandNmap.Source
    } else {
        Write-Host "[!] Nmap was not found on your system." -ForegroundColor Red
        Write-Host "    Please install Nmap from https://nmap.org/download.html" -ForegroundColor Yellow
        if ([Environment]::UserInteractive) {
            Write-Host "Press any key to exit..."
            try { [void][System.Console]::ReadKey() } catch {}
        }
        exit 1
    }
}
Write-Host "[✓] Found Nmap at: $NmapPath" -ForegroundColor Green

# 3. Check Npcap Driver Availability
$NpcapReady = $false
try {
    $TestOutput = & $NmapPath -sS 127.0.0.1 2>&1 | Out-String
    if ($TestOutput -notlike "*You requested a scan type which requires Npcap*") {
        $NpcapReady = $true
    }
} catch {}

if ($NpcapReady) {
    Write-Host "[✓] Npcap raw packet driver is active (Full SYN & OS fingerprinting enabled)." -ForegroundColor Green
} else {
    Write-Host "[i] Npcap driver not active. Using TCP Connect mode (-sT)." -ForegroundColor Yellow
}

# 4. Decoy Cloaking Support (-D)
$DecoyArgs = @()
if ($Decoy -and $Decoy.Trim() -ne "") {
    $CleanDecoy = $Decoy.Trim()
    $DecoyArgs = @("-D", $CleanDecoy)
    Write-Host "[✓] Decoy Cloaking Active: Masking scan origin with decoy(s): $CleanDecoy" -ForegroundColor Magenta
}

# 5. Build Arguments based on profile & driver support
if (Test-Path $OutputFile) {
    Remove-Item $OutputFile -Force -ErrorAction SilentlyContinue
}

$NmapArgs = @()
switch ($Profile) {
    "quick" {
        Write-Host "[*] Profile: Quick Ping Sweep (-sn)" -ForegroundColor Cyan
        $NmapArgs = @("-sn", "-oX", $OutputFile) + $DecoyArgs + @($Target)
    }
    "devices" {
        Write-Host "[*] Profile: Device & OS Inventory" -ForegroundColor Cyan
        if ($NpcapReady -and $IsAdmin) {
            $NmapArgs = @("-sS", "-sV", "-O", "--osscan-guess", "-sC", "-T4", "-oX", $OutputFile) + $DecoyArgs + @($Target)
        } else {
            $NmapArgs = @("-sT", "-sV", "-sC", "-T4", "-oX", $OutputFile) + $DecoyArgs + @($Target)
        }
    }
    "full" {
        Write-Host "[*] Profile: Deep Audit (Ports, OS, Scripts, Traceroute)" -ForegroundColor Cyan
        if ($NpcapReady -and $IsAdmin) {
            $NmapArgs = @("-sS", "-sU", "-sV", "-O", "--osscan-guess", "-sC", "--traceroute", "-T4", "-oX", $OutputFile) + $DecoyArgs + @($Target)
        } else {
            $NmapArgs = @("-sT", "-sV", "-sC", "-T4", "-oX", $OutputFile) + $DecoyArgs + @($Target)
        }
    }
    "custom" {
        Write-Host "[*] Profile: Custom flags ($CustomArgs)" -ForegroundColor Cyan
        $NmapArgs = $CustomArgs.Split(" ") + $DecoyArgs + @("-oX", $OutputFile, $Target)
    }
}

Write-Host ""
Write-Host "----------------------------------------------------------" -ForegroundColor DarkGray
Write-Host "Starting Nmap Scan: & `"$NmapPath`" $($NmapArgs -join ' ')" -ForegroundColor Yellow
Write-Host "----------------------------------------------------------" -ForegroundColor DarkGray
Write-Host ""

# 6. Execute Nmap in real-time
& $NmapPath $NmapArgs

Write-Host ""
Write-Host "----------------------------------------------------------" -ForegroundColor DarkGray

if (-not (Test-Path $OutputFile)) {
    Write-Host "[!] Scan output file ($OutputFile) was not generated." -ForegroundColor Red
    if ([Environment]::UserInteractive) {
        Write-Host "Press any key to exit..."
        try { [void][System.Console]::ReadKey() } catch {}
    }
    exit 1
}

$FileSize = (Get-Item $OutputFile).Length
Write-Host "[✓] Scan completed. Captured $OutputFile ($FileSize bytes)." -ForegroundColor Green
Write-Host ""

# 7. Standalone PowerShell Engine Implementation
function Invoke-PlainMapPowerShellEngine {
    param(
        [string]$XmlPath,
        [string]$KnowledgeBasePath,
        [string]$HtmlPath
    )

    if (-not (Test-Path $XmlPath)) {
        Write-Host "[!] XML file not found: $XmlPath" -ForegroundColor Red
        return
    }

    [xml]$Doc = Get-Content $XmlPath -Raw
    $Kb = Get-Content $KnowledgeBasePath -Raw | ConvertFrom-Json

    $Hosts = @($Doc.SelectNodes("//host"))
    $ActiveCount = 0
    $TotalOpen = 0
    $HighRiskCount = 0

    $HtmlCards = @()
    $DownHostsList = @()

    Write-Host "========================================================================" -ForegroundColor Cyan
    Write-Host " PLAINMAP OFFLINE ENGINE: PLAIN-ENGLISH NETWORK & SECURITY REPORT" -ForegroundColor White
    Write-Host "========================================================================" -ForegroundColor Cyan

    foreach ($H in $Hosts) {
        $HostState = if ($H.status) { $H.status.state } else { "unknown" }
        $HostReason = if ($H.status) { $H.status.reason } else { "" }
        
        $ReasonExpl = ""
        if ($HostReason -and $Kb.scan_reasons) {
            $ReasonProp = $Kb.scan_reasons.PSObject.Properties[$HostReason]
            if ($ReasonProp) { $ReasonExpl = $ReasonProp.Value }
        }
        if (-not $ReasonExpl) { $ReasonExpl = "Nmap probe replied ($HostReason)" }

        # IP & MAC
        $Ip = ($H.address | Where-Object { $_.addrtype -eq "ipv4" } | Select-Object -First 1).addr
        if (-not $Ip) { $Ip = ($H.address | Select-Object -First 1).addr }
        $MacObj = $H.address | Where-Object { $_.addrtype -eq "mac" } | Select-Object -First 1
        $Mac = if ($MacObj) { $MacObj.addr } else { "Hidden / Local" }
        $Vendor = if ($MacObj) { $MacObj.vendor } else { "" }

        if ($HostState -ne "up") {
            $DownHostsList += [PSCustomObject]@{
                Ip = $Ip
                Reason = $ReasonExpl
            }
            continue
        }
        $ActiveCount++

        # Hostname
        $Hostname = ($H.hostnames.hostname | Select-Object -First 1).name

        # Distance & Uptime
        $DistanceHops = if ($H.distance) { [int]$H.distance.value } else { $null }
        $LastBoot = if ($H.uptime) { $H.uptime.lastboot } else { "" }
        $UptimeSec = if ($H.uptime) { [int]$H.uptime.seconds } else { 0 }

        # Traceroute hops
        $TraceHops = @()
        if ($H.trace -and $H.trace.hop) {
            foreach ($Hop in $H.trace.hop) {
                $TraceHops += [PSCustomObject]@{
                    Ttl = $Hop.ttl
                    Ip = $Hop.ipaddr
                    Rtt = $Hop.rtt
                    Host = $Hop.host
                }
            }
        }

        # OS and CPEs
        $RawOsList = @()
        $CpeList = @()
        if ($H.os -and $H.os.osmatch) {
            foreach ($Om in $H.os.osmatch) {
                $RawOsList += $Om.name
                if ($Om.osclass) {
                    foreach ($Oc in $Om.osclass) {
                        if ($Oc.cpe) { $CpeList += $Oc.cpe }
                    }
                }
            }
        }

        # Extraports (filtered / closed count)
        $FilteredCount = 0
        $ClosedCount = 0
        if ($H.ports -and $H.ports.extraports) {
            foreach ($Ep in $H.ports.extraports) {
                if ($Ep.state -like "*filtered*") { $FilteredCount += [int]$Ep.count }
                if ($Ep.state -like "*closed*") { $ClosedCount += [int]$Ep.count }
            }
        }

        # Ports analysis
        $OpenPortsData = @()
        $OpenPortNumbers = @()
        $HostVulns = @()

        if ($H.ports -and $H.ports.port) {
            foreach ($P in $H.ports.port) {
                $PState = $P.state.state
                $PReason = $P.state.reason

                if ($PState -eq "filtered") { $FilteredCount++; continue }
                if ($PState -ne "open") { continue }

                $PortId = [string]$P.portid
                $Proto = ([string]$P.protocol).ToUpper()
                $OpenPortNumbers += $PortId
                $TotalOpen++

                $SvcName = if ($P.service.name) { $P.service.name } else { "unknown" }
                $Product = if ($P.service.product) { $P.service.product } else { "" }
                $Version = if ($P.service.version) { $P.service.version } else { "" }
                $ServiceStr = "$Product $Version".Trim()

                # Port Scripts
                $PortVulns = @()
                if ($P.script) {
                    foreach ($Sc in $P.script) {
                        if ($Sc.output -like "*VULNERABLE*" -or $Sc.output -like "*CVE-*" -or $Sc.output -like "*EXPLOIT*") {
                            $FirstLine = ($Sc.output -split "`n")[0].Trim()
                            $PortVulns += "[Active Vulnerability Script: $($Sc.id)] $FirstLine"
                            $HostVulns += "[Active Vulnerability Script: $($Sc.id)] $FirstLine"
                        }
                    }
                }

                # Static CVE Check
                if ($ServiceStr -and $Kb.cve_flags) {
                    foreach ($Prop in $Kb.cve_flags.PSObject.Properties) {
                        if ($ServiceStr -like "*$($Prop.Name)*") {
                            $PortVulns += "[Known Vulnerability] $($Prop.Value)"
                            $HostVulns += "[Known Vulnerability] $($Prop.Value)"
                        }
                    }
                }

                # State explanation
                $PStateFriendly = "Active & Listening"
                $PReasonExpl = ""
                if ($Kb.port_states -and $Kb.port_states.$PState) {
                    $PStateFriendly = $Kb.port_states.$PState.meaning
                }
                if ($PReason -and $Kb.scan_reasons) {
                    $RProp = $Kb.scan_reasons.PSObject.Properties[$PReason]
                    if ($RProp) { $PReasonExpl = $RProp.Value }
                }

                # KB Port Match
                $KbPort = $Kb.ports.$PortId
                if ($KbPort) {
                    $Title = $KbPort.service
                    $Summary = $KbPort.summary
                    $Risk = $KbPort.risk
                    $Advice = $KbPort.advice
                } else {
                    $Title = "Port $PortId/$Proto ($SvcName)"
                    $Summary = "Runs the '$SvcName' network service" + $(if ($ServiceStr) { " via $ServiceStr." } else { "." })
                    $Risk = if ([int]$PortId -gt 1024) { "LOW" } else { "MEDIUM" }
                    $Advice = "Verify whether this application is needed. Close the port if unused."
                }

                $OpenPortsData += [PSCustomObject]@{
                    Port = $PortId
                    Protocol = $Proto
                    Title = $Title
                    Summary = $Summary
                    Product = $Product
                    Version = $Version
                    Risk = $Risk
                    Advice = $Advice
                    FriendlyState = $PStateFriendly
                    ReasonExpl = $PReasonExpl
                    Vulns = $PortVulns
                }
            }
        }

        # Host Scripts
        if ($H.hostscript -and $H.hostscript.script) {
            foreach ($Hs in $H.hostscript.script) {
                if ($Hs.output -like "*VULNERABLE*" -or $Hs.output -like "*CVE-*" -or $Hs.output -like "*EXPLOIT*") {
                    $FirstLine = ($Hs.output -split "`n")[0].Trim()
                    $HostVulns += "[Host Script Vulnerability: $($Hs.id)] $FirstLine"
                }
            }
        }

        # Role Heuristics
        $CombinedText = "$Vendor $Hostname $($RawOsList -join ' ') $($CpeList -join ' ')".ToLower()
        $IsGatewayIp = ($Kb.device_signatures.gateway_ips -contains $Ip) -or $Ip.EndsWith(".1") -or $Ip.EndsWith(".254")
        $HasRouterPorts = $OpenPortNumbers | Where-Object { @("53", "80", "443", "8080", "8443", "8291") -contains $_ }
        $HasRouterKw = $Kb.device_signatures.router_keywords | Where-Object { $CombinedText -like "*$_*" }

        $DeviceRole = "Unidentified Network Device"
        if ($IsGatewayIp -and ($HasRouterPorts -or $HasRouterKw)) {
            $DeviceRole = "Home Router / Network Gateway$(if ($Vendor) { ' (' + $Vendor + ')' }) — Directs traffic between your devices and the internet."
        } elseif ($HasRouterKw) {
            $DeviceRole = "Router, Wi-Fi Extender, or Network Hardware ($(if ($Vendor) { $Vendor } else { 'Network Device' }))"
        } elseif (($Kb.device_signatures.iot_keywords | Where-Object { $CombinedText -like "*$_*" }) -or ($OpenPortNumbers | Where-Object { @("554", "9100", "631", "1883", "8883") -contains $_ })) {
            if ($CombinedText -like "*printer*" -or ($OpenPortNumbers -contains "9100") -or ($OpenPortNumbers -contains "631")) {
                $DeviceRole = "Network Printer ($(if ($Vendor) { $Vendor } else { 'Printer' }))"
            } elseif ($CombinedText -like "*camera*" -or ($OpenPortNumbers -contains "554")) {
                $DeviceRole = "IP Security Camera / Video Streamer ($(if ($Vendor) { $Vendor } else { 'Camera' }))"
            } else {
                $DeviceRole = "Smart Home / IoT Device ($(if ($Vendor) { $Vendor } else { 'Smart Device' }))"
            }
        } elseif (($Kb.device_signatures.mobile_keywords | Where-Object { $CombinedText -like "*$_*" }) -or ($OpenPortNumbers -contains "5555") -or ($OpenPortNumbers -contains "62078")) {
            $DeviceRole = "Smartphone or Tablet ($(if ($Vendor) { $Vendor } else { 'Mobile Device' }))"
        } elseif (($Kb.device_signatures.pc_keywords | Where-Object { $CombinedText -like "*$_*" }) -or ($CombinedText -like "*windows*") -or ($CombinedText -like "*macos*") -or ($OpenPortNumbers | Where-Object { @("135", "139", "445", "3389", "5985") -contains $_ })) {
            $DeviceRole = "Desktop or Laptop Computer ($(if ($Vendor) { $Vendor } else { 'PC' }))"
        } elseif ($Vendor) {
            $DeviceRole = "Networked Device (Hardware made by $Vendor)"
        }

        # OS Translation Heuristics
        $OsFriendly = "Operating System Not Detected"
        $OsExpl = "Nmap did not detect an OS fingerprint. Run Nmap with Administrator/sudo privileges using '-O' or '-A' to identify the exact OS."

        $FoundOs = $false
        foreach ($Trans in $Kb.os_translations) {
            if ($CombinedText -like "*$($Trans.match.ToLower())*") {
                $TechGuess = if ($RawOsList.Count -gt 0) { $RawOsList[0] } else { $Trans.match }
                $OsFriendly = "$($Trans.friendly_name) [Technical: $TechGuess]"
                $OsExpl = $Trans.explanation
                $FoundOs = $true
                break
            }
        }
        if (-not $FoundOs) {
            if ($OpenPortNumbers | Where-Object { @("135", "139", "445", "3389", "5985") -contains $_ }) {
                $OsFriendly = "Likely Microsoft Windows PC (Inferred)"
                $OsExpl = "Nmap OS detection (-O) was not included or blocked, but open Windows ports (RPC/SMB/RDP/WinRM) indicate a Windows PC."
            } elseif ($OpenPortNumbers -contains "5555") {
                $OsFriendly = "Likely Android Device (Inferred)"
                $OsExpl = "Detected open Android Debug Bridge port (5555), indicating an Android phone, tablet, or TV."
            } elseif ($OpenPortNumbers -contains "62078" -or $OpenPortNumbers -contains "7000") {
                $OsFriendly = "Likely Apple Device (Inferred)"
                $OsExpl = "Detected Apple Wi-Fi Sync or AirPlay port, typical of an iPhone, iPad, or Mac."
            } elseif ($RawOsList.Count -gt 0) {
                $OsFriendly = $RawOsList[0]
                $OsExpl = "Detected operating system signature. Running standard vendor software."
            }
        }

        # Exposure Rating
        $ExposureRating = "NORMAL / SECURE"
        $ExposureAdvice = "Device exhibits standard local network behavior with no high-risk exposures spotted."
        if (($HostVulns | Where-Object { $_ -like "*CRITICAL*" }) -or ($OpenPortsData | Where-Object { $_.Risk -eq "CRITICAL" })) {
            $ExposureRating = "CRITICAL EXPOSURE"
            $ExposureAdvice = "Immediate attention recommended. One or more critical vulnerabilities or high-risk remote access ports are open."
            $HighRiskCount++
        } elseif (($HostVulns | Where-Object { $_ -like "*HIGH*" }) -or ($OpenPortsData | Where-Object { $_.Risk -eq "HIGH" })) {
            $ExposureRating = "HIGH EXPOSURE"
            $ExposureAdvice = "Action recommended. Services with unencrypted logins, legacy file sharing, or exposed databases were found."
            $HighRiskCount++
        } elseif ($OpenPortsData | Where-Object { $_.Risk -eq "MEDIUM" }) {
            $ExposureRating = "REVIEW RECOMMENDED"
            $ExposureAdvice = "Standard network services are present, but their access permissions and passwords should be reviewed."
        }

        # Print Formatted Terminal Output
        Write-Host ""
        $HeaderStr = "DEVICE #$ActiveCount : $Ip"
        if ($Hostname) { $HeaderStr += " ($Hostname)" }
        Write-Host $HeaderStr -ForegroundColor Yellow
        Write-Host "  • Device Role      : $DeviceRole" -ForegroundColor White
        Write-Host "  • Hardware MAC     : $Mac" -ForegroundColor DarkGray
        Write-Host "  • Online Proof     : $ReasonExpl (Status: $HostState)" -ForegroundColor Gray
        Write-Host "  • Operating System : $OsFriendly" -ForegroundColor Green
        Write-Host "    -> Plain English : $OsExpl" -ForegroundColor Gray
        
        $RiskColor = if ($ExposureRating -like "*CRITICAL*") { "Red" } elseif ($ExposureRating -like "*HIGH*") { "Magenta" } elseif ($ExposureRating -like "*REVIEW*") { "Yellow" } else { "Green" }
        Write-Host "  • Security Status  : [$ExposureRating]" -ForegroundColor $RiskColor
        Write-Host "    -> Advice        : $ExposureAdvice" -ForegroundColor Gray

        if ($DistanceHops -ne $null) {
            Write-Host "  • Network Distance : $DistanceHops network hop(s) away from scanner." -ForegroundColor Cyan
        }
        if ($LastBoot) {
            $UptimeHours = [math]::Floor($UptimeSec / 3600)
            Write-Host "  • Last Rebooted    : $LastBoot (Uptime ~$UptimeHours hours)" -ForegroundColor Gray
        }
        if ($FilteredCount -gt 0) {
            Write-Host "  • Firewall Status  : $FilteredCount port(s) actively filtered/protected by firewall." -ForegroundColor Cyan
        }

        if ($TraceHops.Count -gt 0) {
            Write-Host "  • Network Route (Hops):" -ForegroundColor Gray
            foreach ($Th in $TraceHops) {
                $HName = if ($Th.Host) { " ($($Th.Host))" } else { "" }
                Write-Host "      Hop $($Th.Ttl): $($Th.Ip)$HName [RTT: $($Th.Rtt)ms]" -ForegroundColor DarkGray
            }
        }

        Write-Host ("-" * 72) -ForegroundColor DarkGray

        if ($OpenPortsData.Count -eq 0) {
            Write-Host "  [✓] NO OPEN PORTS: Device is not exposing listening services to the network." -ForegroundColor Green
        } else {
            Write-Host "  OPEN DOORS (PORTS) FOUND: $($OpenPortsData.Count)" -ForegroundColor White
            foreach ($P in $OpenPortsData) {
                $PortRiskColor = if ($P.Risk -eq "CRITICAL") { "Red" } elseif ($P.Risk -eq "HIGH") { "Magenta" } elseif ($P.Risk -eq "MEDIUM") { "Yellow" } else { "Green" }
                Write-Host ""
                Write-Host "  [Port $($P.Port)/$($P.Protocol)] — $($P.Title) | Risk: $($P.Risk)" -ForegroundColor $PortRiskColor
                Write-Host "    - Purpose       : $($P.Summary)" -ForegroundColor White
                if ($P.Product -or $P.Version) {
                    Write-Host "    - Software      : $($P.Product) $($P.Version)".Trim() -ForegroundColor DarkCyan
                }
                Write-Host "    - State Details : $($P.FriendlyState) ($($P.ReasonExpl))" -ForegroundColor Gray
                Write-Host "    - Security Tip  : $($P.Advice)" -ForegroundColor Gray

                foreach ($V in $P.Vulns) {
                    Write-Host "    [!] ALERT       : $V" -ForegroundColor Red
                }
            }
        }

        if ($HostVulns.Count -gt 0) {
            Write-Host ""
            foreach ($V in ($HostVulns | Select-Object -Unique)) {
                Write-Host "  [!] SECURITY ALERT : $V" -ForegroundColor Red
            }
        }

        Write-Host ("=" * 72) -ForegroundColor DarkGray

        # Build HTML Host Card
        $BadgeClass = if ($ExposureRating -like "*CRITICAL*") { "badge-critical" } elseif ($ExposureRating -like "*HIGH*") { "badge-high" } elseif ($ExposureRating -like "*REVIEW*") { "badge-medium" } else { "badge-low" }
        $PortTableRows = @()
        foreach ($P in $OpenPortsData) {
            $PBadge = if ($P.Risk -eq "CRITICAL") { "badge-critical" } elseif ($P.Risk -eq "HIGH") { "badge-high" } elseif ($P.Risk -eq "MEDIUM") { "badge-medium" } else { "badge-low" }
            $SwStr = "$($P.Product) $($P.Version)".Trim()
            if (-not $SwStr) { $SwStr = "Standard Service" }
            $PAlerts = ""
            foreach ($Va in $P.Vulns) {
                $PAlerts += "<div class='vuln-alert'>⚠️ $Va</div>"
            }
            $PortTableRows += "<tr><td><strong>$($P.Port)</strong>/$($P.Protocol)</td><td>$($P.Title)</td><td><span class='service-sw'>$SwStr</span></td><td><span class='badge $PBadge'>$($P.Risk)</span></td><td>$($P.Summary)<br><small class='text-muted'>💡 $($P.Advice)</small>$PAlerts</td></tr>"
        }
        $PortsHtml = if ($PortTableRows.Count -gt 0) { $PortTableRows -join "`n" } else { "<tr><td colspan='5' class='text-center text-muted'>✓ No open ports discovered on this device.</td></tr>" }

        $PillsHtml = ""
        if ($DistanceHops -ne $null) { $PillsHtml += "<span class='pill'>📍 $DistanceHops hop(s) away</span> " }
        if ($LastBoot) { $PillsHtml += "<span class='pill'>⏱️ Last reboot: $LastBoot</span> " }
        if ($FilteredCount -gt 0) { $PillsHtml += "<span class='pill pill-firewall'>🛡️ $FilteredCount port(s) firewalled</span> " }

        $TraceHtml = ""
        if ($TraceHops.Count -gt 0) {
            $HopsLi = @()
            foreach ($Th in $TraceHops) {
                $HName = if ($Th.Host) { " ($($Th.Host))" } else { "" }
                $HopsLi += "<li><strong>Hop $($Th.Ttl)</strong>: $($Th.Ip)$HName <span class='badge badge-low'>$($Th.Rtt) ms</span></li>"
            }
            $TraceHtml = "<div class='detail-group'><h4>🌐 Network Route (Traceroute)</h4><ul class='trace-list'>" + ($HopsLi -join '') + "</ul></div>"
        }

        $VulnBoxHtml = ""
        if ($HostVulns.Count -gt 0) {
            $VList = ($HostVulns | Select-Object -Unique) | ForEach-Object { "<li>$_</li>" }
            $VulnBoxHtml = "<div class='card-alerts'><h4>🚨 Identified Security Risks</h4><ul>" + ($VList -join '') + "</ul></div>"
        }

        $HtmlCards += @"
        <div class='host-card' data-ip='$Ip' data-role='$DeviceRole' data-risk='$ExposureRating'>
            <div class='card-header'>
                <div>
                    <span class='host-index'>#$ActiveCount</span>
                    <h3 class='host-ip'>$Ip <small class='host-name'>$(if ($Hostname) { "($Hostname)" })</small></h3>
                    <p class='host-role'>$DeviceRole</p>
                </div>
                <div class='header-right'>
                    <span class='badge $BadgeClass'>$ExposureRating</span>
                </div>
            </div>
            <div class='card-body'>
                <div class='info-grid'>
                    <div class='info-item'>
                        <span class='info-label'>Operating System</span>
                        <span class='info-value'>$OsFriendly</span>
                        <span class='info-sub'>$OsExpl</span>
                    </div>
                    <div class='info-item'>
                        <span class='info-label'>Hardware MAC / Vendor</span>
                        <span class='info-value'>$Mac</span>
                        <span class='info-sub'>$(if ($Vendor) { $Vendor } else { 'Local or Private Randomized MAC' })</span>
                    </div>
                    <div class='info-item'>
                        <span class='info-label'>Online Detection</span>
                        <span class='info-value'>$($HostState.ToUpper())</span>
                        <span class='info-sub'>$ReasonExpl</span>
                    </div>
                    <div class='info-item'>
                        <span class='info-label'>Exposure Advice</span>
                        <span class='info-value'>$ExposureRating</span>
                        <span class='info-sub'>$ExposureAdvice</span>
                    </div>
                </div>
                <div class='pills-row'>$PillsHtml</div>
                $VulnBoxHtml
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
                            $PortsHtml
                        </tbody>
                    </table>
                </div>
                $TraceHtml
            </div>
        </div>
"@
    }

    if ($ActiveCount -eq 0) {
        Write-Host "No active devices responded to the scan. Verify the target IP address or network connection." -ForegroundColor Yellow
    } else {
        Write-Host ""
        Write-Host "Summary: $ActiveCount active device(s) found | $TotalOpen open port(s) | $HighRiskCount device(s) need review." -ForegroundColor Green
    }

    # Generate Standalone HTML file
    $NowUtc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss 'UTC'")
    $AllCardsHtml = if ($HtmlCards.Count -gt 0) { 
        $HtmlCards -join "`n" 
    } else { 
        @"
        <div class='no-hosts-card'>
            <div class='no-hosts-icon'>🔍</div>
            <h3>No Active Devices Responded</h3>
            <p>The scan completed, but no responding hosts or open ports were detected at the targeted destination.</p>
            <div class='no-hosts-tips'>
                <strong>Troubleshooting &amp; Recommended Actions:</strong>
                <ul>
                    <li><strong>Host Firewall / ICMP Ping Filter:</strong> Target devices (especially Windows machines and smartphones) often drop ping probes. Re-run the scan with <code>-Pn</code> to force scanning even if ping fails.</li>
                    <li><strong>Administrator Privileges:</strong> Raw ARP discovery requires Administrator rights. Run <code>run_scan.bat</code> as Administrator.</li>
                    <li><strong>Subnet Verification:</strong> Check your local subnet (e.g., <code>192.168.1.0/24</code> or <code>10.0.0.0/24</code>) via <code>ipconfig</code>.</li>
                </ul>
            </div>
        </div>
"@
    }

    $DownHostsHtml = ""
    if ($DownHostsList.Count -gt 0) {
        $DhItems = $DownHostsList | ForEach-Object { "<li><strong>$($_.Ip)</strong>: Offline ($($_.Reason))</li>" }
        $DownHostsHtml = "<div class='offline-section'><h3>💤 Inactive / Offline Hosts ($($DownHostsList.Count))</h3><ul>" + ($DhItems -join '') + "</ul></div>"
    }

    $HtmlContent = @"
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PlainMap Security Audit Report</title>
    <style>
        :root {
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
        }
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            background-color: var(--bg-color);
            color: var(--text-primary);
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Helvetica, Arial, sans-serif;
            line-height: 1.5;
            padding: 24px;
        }
        .container { max-width: 1200px; margin: 0 auto; }
        header {
            background: linear-gradient(135deg, #1e293b, #0f172a);
            border: 1px solid var(--surface-border);
            border-radius: 12px;
            padding: 28px 32px;
            margin-bottom: 24px;
            box-shadow: 0 10px 25px rgba(0,0,0,0.4);
        }
        .header-top { display: flex; justify-content: space-between; align-items: center; flex-wrap: wrap; gap: 16px; }
        h1 { font-size: 26px; font-weight: 700; color: #fff; letter-spacing: -0.5px; }
        .header-sub { color: var(--accent-cyan); font-weight: 500; font-size: 14px; margin-top: 4px; }
        .timestamp { color: var(--text-muted); font-size: 13px; text-align: right; }
        .stats-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(220px, 1fr));
            gap: 16px;
            margin-top: 24px;
        }
        .stat-card {
            background-color: var(--surface-color);
            border: 1px solid var(--surface-border);
            border-radius: 8px;
            padding: 16px 20px;
        }
        .stat-val { font-size: 28px; font-weight: 700; color: #fff; }
        .stat-label { font-size: 13px; color: var(--text-secondary); text-transform: uppercase; letter-spacing: 0.5px; }
        .toolbar {
            display: flex;
            gap: 12px;
            margin-bottom: 24px;
            flex-wrap: wrap;
        }
        .search-box {
            flex: 1;
            min-width: 250px;
            background-color: var(--surface-color);
            border: 1px solid var(--surface-border);
            color: #fff;
            padding: 10px 16px;
            border-radius: 8px;
            font-size: 14px;
        }
        .search-box:focus { outline: none; border-color: var(--accent-cyan); }
        .host-card {
            background-color: var(--card-color);
            border: 1px solid var(--card-border);
            border-radius: 12px;
            margin-bottom: 24px;
            overflow: hidden;
            box-shadow: 0 4px 15px rgba(0,0,0,0.25);
            transition: transform 0.15s ease, border-color 0.15s ease;
        }
        .host-card:hover { border-color: #3b82f6; }
        .card-header {
            background: rgba(17, 24, 39, 0.7);
            padding: 18px 24px;
            display: flex;
            justify-content: space-between;
            align-items: center;
            border-bottom: 1px solid var(--card-border);
        }
        .host-index {
            background: #334155;
            color: #cbd5e1;
            font-size: 11px;
            font-weight: 700;
            padding: 2px 8px;
            border-radius: 4px;
            margin-right: 8px;
        }
        .host-ip { font-size: 18px; font-weight: 700; color: #fff; display: inline-block; }
        .host-name { color: var(--text-secondary); font-weight: 400; font-size: 14px; }
        .host-role { font-size: 14px; color: var(--accent-cyan); margin-top: 4px; font-weight: 500; }
        .card-body { padding: 24px; }
        .info-grid {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(240px, 1fr));
            gap: 16px;
            margin-bottom: 20px;
        }
        .info-item {
            background: rgba(15, 23, 42, 0.4);
            border: 1px solid rgba(255, 255, 255, 0.05);
            padding: 12px 14px;
            border-radius: 6px;
        }
        .info-label { display: block; font-size: 11px; color: var(--text-muted); text-transform: uppercase; margin-bottom: 4px; font-weight: 600; }
        .info-value { display: block; font-size: 14px; font-weight: 600; color: #f3f4f6; }
        .info-sub { display: block; font-size: 12px; color: var(--text-secondary); margin-top: 3px; line-height: 1.4; }
        .badge {
            display: inline-block;
            padding: 4px 10px;
            border-radius: 20px;
            font-size: 11px;
            font-weight: 700;
            text-transform: uppercase;
            letter-spacing: 0.5px;
        }
        .badge-critical { background: rgba(239, 68, 68, 0.2); color: #f87171; border: 1px solid #ef4444; }
        .badge-high { background: rgba(249, 115, 22, 0.2); color: #fb923c; border: 1px solid #f97316; }
        .badge-medium { background: rgba(234, 179, 8, 0.2); color: #facc15; border: 1px solid #eab308; }
        .badge-low { background: rgba(16, 185, 129, 0.2); color: #34d399; border: 1px solid #10b981; }
        .pills-row { display: flex; gap: 8px; flex-wrap: wrap; margin-bottom: 18px; }
        .pill {
            background: #1e293b;
            border: 1px solid #334155;
            color: #cbd5e1;
            padding: 4px 10px;
            border-radius: 6px;
            font-size: 12px;
        }
        .pill-firewall { border-color: var(--accent-cyan); color: var(--accent-cyan); }
        .card-alerts {
            background: rgba(239, 68, 68, 0.1);
            border: 1px solid rgba(239, 68, 68, 0.3);
            border-radius: 8px;
            padding: 14px 18px;
            margin-bottom: 20px;
        }
        .card-alerts h4 { color: #f87171; font-size: 13px; text-transform: uppercase; margin-bottom: 8px; }
        .card-alerts ul { list-style-type: none; font-size: 13px; color: #fca5a5; }
        .card-alerts li { margin-bottom: 4px; }
        .table-responsive { overflow-x: auto; margin-top: 10px; }
        .ports-table {
            width: 100%;
            border-collapse: collapse;
            font-size: 13px;
            background: rgba(15, 23, 42, 0.6);
            border-radius: 8px;
            overflow: hidden;
        }
        .ports-table th {
            background: #1e293b;
            color: #cbd5e1;
            text-align: left;
            padding: 10px 14px;
            font-size: 11px;
            text-transform: uppercase;
            letter-spacing: 0.5px;
            border-bottom: 1px solid var(--surface-border);
        }
        .ports-table td {
            padding: 12px 14px;
            border-bottom: 1px solid rgba(255,255,255,0.05);
            vertical-align: top;
        }
        .service-sw { color: var(--accent-cyan); font-weight: 500; font-size: 12px; }
        .vuln-alert { color: #f87171; font-size: 11px; margin-top: 4px; }
        .trace-list { list-style-type: none; margin-top: 8px; font-size: 13px; }
        .trace-list li { padding: 4px 0; color: var(--text-secondary); }
        .offline-section {
            background: var(--surface-color);
            border: 1px solid var(--surface-border);
            border-radius: 8px;
            padding: 18px 24px;
            margin-top: 30px;
        }
        .offline-section h3 { font-size: 15px; margin-bottom: 10px; color: var(--text-muted); }
        .offline-section ul { list-style-type: none; font-size: 13px; color: var(--text-muted); }
        .offline-section li { margin-bottom: 4px; }

        /* Empty state & utilities */
        .no-hosts-card {
            background-color: var(--surface-color);
            border: 1px dashed var(--surface-border);
            border-radius: 12px;
            padding: 40px 30px;
            text-align: center;
            margin: 20px 0;
        }
        .no-hosts-icon { font-size: 48px; margin-bottom: 16px; }
        .no-hosts-card h3 { font-size: 20px; color: #fff; margin-bottom: 8px; }
        .no-hosts-card p { color: var(--text-secondary); font-size: 14px; max-width: 600px; margin: 0 auto 20px auto; }
        .no-hosts-tips {
            background: rgba(15, 23, 42, 0.7);
            border: 1px solid var(--surface-border);
            border-radius: 8px;
            padding: 16px 20px;
            max-width: 640px;
            margin: 0 auto;
            text-align: left;
            font-size: 13px;
            color: var(--text-secondary);
        }
        .no-hosts-tips strong { color: var(--accent-cyan); display: block; margin-bottom: 8px; }
        .no-hosts-tips ul { padding-left: 20px; }
        .no-hosts-tips li { margin-bottom: 6px; }
        .no-hosts-tips code { background: #1e293b; color: #38bdf8; padding: 2px 6px; border-radius: 4px; font-size: 12px; }

        .text-center { text-align: center; }
        .text-muted { color: var(--text-muted); }

        footer {
            text-align: center;
            color: var(--text-muted);
            font-size: 12px;
            margin-top: 40px;
            padding-bottom: 20px;
        }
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
                    Generated: $NowUtc<br>
                    Nmap Command: <code>$($Doc.nmaprun.args)</code>
                </div>
            </div>
            <div class="stats-grid">
                <div class="stat-card">
                    <div class="stat-val">$ActiveCount</div>
                    <div class="stat-label">Active Devices</div>
                </div>
                <div class="stat-card">
                    <div class="stat-val">$TotalOpen</div>
                    <div class="stat-label">Total Open Ports</div>
                </div>
                <div class="stat-card">
                    <div class="stat-val" style="color: $(if ($HighRiskCount -gt 0) { '#ef4444' } else { '#10b981' });">$HighRiskCount</div>
                    <div class="stat-label">Devices Needing Attention</div>
                </div>
            </div>
        </header>

        <div class="toolbar">
            <input type="text" id="searchInput" class="search-box" placeholder="🔍 Search by IP, device role, port, OS, or security status..." onkeyup="filterCards()">
        </div>

        <div id="hostsContainer">
            $AllCardsHtml
        </div>

        $DownHostsHtml

        <footer>
            PlainMap Standalone Nmap Interpreter • Offline Cybersecurity Inspection Report
        </footer>
    </div>

    <script>
        function filterCards() {
            const input = document.getElementById('searchInput').value.toLowerCase();
            const cards = document.getElementsByClassName('host-card');
            for (let card of cards) {
                const text = card.innerText.toLowerCase();
                if (text.includes(input)) {
                    card.style.display = '';
                } else {
                    card.style.display = 'none';
                }
            }
        }
    </script>
</body>
</html>
"@

    Set-Content -Path $HtmlPath -Value $HtmlContent -Encoding UTF8
    Write-Host "[✓] Interactive HTML report generated at: $HtmlPath" -ForegroundColor Cyan
}

# 8. Execute Built-in Analysis Engine
$PythonRan = $false
$PyCmd = Get-Command python, py, python3 -ErrorAction SilentlyContinue | Select-Object -First 1
if ($PyCmd -and (Test-Path $PythonScriptPath)) {
    try {
        $TestRun = & $PyCmd.Source --version 2>&1
        if ($LASTEXITCODE -eq 0) {
            Write-Host "[*] Running standalone PlainMapEngine (Python)..." -ForegroundColor Cyan
            & $PyCmd.Source $PythonScriptPath $OutputFile --html $HtmlReport
            if ($LASTEXITCODE -eq 0) {
                $PythonRan = $true
            } else {
                Write-Host "[!] Python execution encountered an error (exit code $LASTEXITCODE). Falling back to Native Engine..." -ForegroundColor Yellow
                $PythonRan = $false
            }
        }
    } catch {
        Write-Host "[!] Python execution failed. Falling back to Native Engine..." -ForegroundColor Yellow
        $PythonRan = $false
    }
}

if (-not $PythonRan) {
    Write-Host "[*] Running PlainMapEngine (Native Zero-Dependency Mode)..." -ForegroundColor Cyan
    Invoke-PlainMapPowerShellEngine -XmlPath $OutputFile -KnowledgeBasePath $KbPath -HtmlPath $HtmlReport
}

Write-Host ""
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host "[✓] Full pipeline finished. Raw scan data: $OutputFile" -ForegroundColor Green
Write-Host "[✓] Plain-English HTML report: $HtmlReport" -ForegroundColor Green
Write-Host "==========================================================" -ForegroundColor Cyan
Write-Host ""

# 9. Post-Scan Interactive Menu (Escape to exit, Enter to scan again, O to view report)
$CanReadKeys = [Environment]::UserInteractive
try {
    if ([Console]::IsInputRedirected) { $CanReadKeys = $false }
} catch {}

if ($CanReadKeys) {
    Write-Host "==========================================================" -ForegroundColor DarkCyan
    Write-Host " [Enter] Run another scan   |   [O] Open HTML report in browser" -ForegroundColor White
    Write-Host " [Esc / Q] Exit PlainMap" -ForegroundColor Yellow
    Write-Host "==========================================================" -ForegroundColor DarkCyan
    Write-Host "Press Enter to scan again, 'O' to open report, or Esc to exit: " -NoNewline -ForegroundColor Cyan

    while ($true) {
        $KeyInfo = [System.Console]::ReadKey($true)
        if ($KeyInfo.Key -eq [System.ConsoleKey]::Escape -or $KeyInfo.KeyChar -eq 'q' -or $KeyInfo.KeyChar -eq 'Q') {
            Write-Host "Exit" -ForegroundColor Yellow
            exit 0
        }
        if ($KeyInfo.Key -eq [System.ConsoleKey]::Enter -or $KeyInfo.KeyChar -eq 's' -or $KeyInfo.KeyChar -eq 'S' -or $KeyInfo.KeyChar -eq 'r' -or $KeyInfo.KeyChar -eq 'R') {
            Write-Host "Next Scan" -ForegroundColor Green
            exit 2
        }
        if ($KeyInfo.KeyChar -eq 'o' -or $KeyInfo.KeyChar -eq 'O') {
            Write-Host "Opening report..." -ForegroundColor Cyan
            if (Test-Path $HtmlReport) {
                Start-Process $HtmlReport
                Write-Host "[✓] HTML report opened in browser." -ForegroundColor Green
            } else {
                Write-Host "[!] Report file not found: $HtmlReport" -ForegroundColor Yellow
            }
            Write-Host "`nPress Enter to scan again, 'O' to re-open report, or Esc to exit: " -NoNewline -ForegroundColor Cyan
        }
    }
}
