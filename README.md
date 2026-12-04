# Active Directory Detection Lab with Splunk Enterprise, Splunk Universal Forwarder, and Sysmon

## 1. Overview

This project documents my Active Directory security monitoring and threat-hunting lab. The main goal is to build a realistic enterprise-like environment where Windows endpoint telemetry—specifically **Sysmon** events—is collected by **Splunk Universal Forwarder**, forwarded to **Splunk Enterprise**, and analyzed against controlled **Atomic Red Team** attack simulations.

The lab focuses on defensive security, log pipeline engineering, detection tuning, and SOC investigation workflows.

## 2. Lab Architecture

The lab runs on **VMware Workstation** (`192.168.140.0/24` NAT network) and consists of three virtual machines:

| Machine | Role | Purpose |
| :--- | :--- | :--- |
| **Windows Server** | Domain Controller | Active Directory, DNS, domain user and group management |
| **Windows 10** | Victim / Endpoint | Domain-joined endpoint running **Sysmon**, **Splunk Universal Forwarder**, and **Atomic Red Team** for test simulations |
| **Ubuntu Server** | Splunk Enterprise Server | Receives logs on port `9997` and provides search, formatting, alerting, and dashboarding |

## 3. Network Design

The lab uses the `192.168.140.0/24` subnet:

```text
Subnet: 192.168.140.0/24
Splunk Enterprise Receiving Port: 9997
```

| Machine | IP Address | Description |
| :--- | :--- | :--- |
| **Splunk Enterprise Server** | `192.168.140.140` | Splunk Enterprise indexer & web UI (`:9997` for forwarder ingestion) |
| **Windows Server (Domain Controller)** | `192.168.140.10` | Active Directory Domain Services & DNS |
| **Windows 10 (Endpoint)** | `192.168.140.139` | Domain-joined endpoint forwarding Sysmon logs to Splunk |

The DNS server on the Windows 10 endpoint points to the Windows Server Domain Controller (`192.168.140.10`) so it can resolve the Active Directory domain and authenticate properly.

## 4. Main Components

### 4.1 Windows Server (Domain Controller)

The Windows Server machine (`KhanhSever01`, domain `khanh.local`, IP `192.168.140.10`) acts as the Domain Controller for the lab:

* Active Directory Domain Services (AD DS)
* DNS resolution for domain-joined clients
* Domain user and group management (including standard domain user `khanh\Victim`)
* Centralized authentication and policy control

![Domain Controller Server Manager](docs/image/dc-server-manager.jpg)

![Active Directory Victim Account](docs/image/ad-victim-user.png)

### 4.2 Windows 10 Victim (Endpoint)

The Windows 10 machine is joined to the Active Directory domain and serves as the monitored endpoint:

* **Sysmon** installed to capture detailed endpoint telemetry (`Microsoft-Windows-Sysmon/Operational`)
* **Splunk Universal Forwarder** installed and configured to forward logs to `192.168.140.140:9997`
* **Atomic Red Team** (`Invoke-AtomicTest`) installed in `C:\AtomicRedTeam\` for controlled adversary emulation (e.g., `T1082` System Information Discovery)

> [!IMPORTANT]
> **Service Account Permission:** The **SplunkForwarder** Windows service on the Windows 10 endpoint must run under the **Local System** account. If it runs as a standard or low-privilege domain user, it will lack permissions to read the `Microsoft-Windows-Sysmon/Operational` event channel, and Sysmon logs will not appear in Splunk.

### 4.3 Splunk Enterprise Server

The Ubuntu Server runs **Splunk Enterprise**, listening on TCP port `9997` (configured under *Settings → Forwarding and receiving → Configure receiving*).

The dedicated index used in this lab is:

```text
windows_victim
```

> [!NOTE]
> Make sure the `windows_victim` index exists on the Splunk Enterprise Server (*Settings → Indexes → New Index*) before forwarding data. Otherwise, incoming events will be dropped or will not appear when searching `index=windows_victim`.

Verify active forwarding from the Windows 10 endpoint:

```powershell
& "C:\Program Files\SplunkUniversalForwarder\bin\splunk.exe" list forward-server
```

Expected output:

```text
Active forwards:
        192.168.140.140:9997
Configured but inactive forwards:
        None
```

## 5. Splunk Universal Forwarder Configuration

Configuration file location on the Windows 10 endpoint:

```text
C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf
```

> [!NOTE]
> Always place custom configurations in the `local` folder rather than editing files in `default`.

To keep log ingestion focused and avoid noise from general Windows logs during Sysmon hunting, only `Microsoft-Windows-Sysmon/Operational` is enabled while `Security`, `System`, and `Application` are disabled:

```ini
# Splunk Universal Forwarder inputs.conf
# Location on Windows victim:
# C:\Program Files\SplunkUniversalForwarder\etc\system\local\inputs.conf

[WinEventLog://Security]
disabled = 1
index = windows_victim
renderXml = true

[WinEventLog://System]
disabled = 1
index = windows_victim
renderXml = true

[WinEventLog://Application]
disabled = 1
index = windows_victim
renderXml = true

[WinEventLog://Microsoft-Windows-Sysmon/Operational]
disabled = 0
index = windows_victim
renderXml = true
```

After updating `inputs.conf`, restart the Universal Forwarder service so the changes take effect:

```powershell
Restart-Service SplunkForwarder
```

## 6. Sysmon Telemetry

Sysmon provides high-fidelity endpoint visibility for threat hunting and detection engineering:

| Sysmon Event ID | Description |
| ---: | :--- |
| `1` | Process Creation |
| `3` | Network Connection |
| `7` | Image Loaded |
| `8` | CreateRemoteThread |
| `10` | Process Access |
| `11` | File Create |
| `12` | Registry Object Created/Deleted |
| `13` | Registry Value Set |
| `22` | DNS Query |

## 7. End-to-End Attack Simulation & Splunk Hunting

To emulate a realistic Active Directory intrusion rather than isolated commands, **Atomic Red Team** tests were executed sequentially on the Windows 10 endpoint (`DESKTOP-6DE1IL1`) across four MITRE ATT&CK tactics, and each stage was verified in **Splunk Enterprise** (`index=windows_victim`).

> [!NOTE]
> Depending on whether `renderXml` is enabled in `inputs.conf`, Splunk may auto-extract fields (`WinEventLog:...`) or require `| xmlkv` (`XmlWinEventLog:...`). Add `| xmlkv` before `| search` if table columns appear empty.

### Stage 1: Active Directory Discovery (`T1069.002`, `T1482`)

After gaining access to a domain-joined endpoint, an attacker enumerates domain groups (`Domain Admins`, `Enterprise Admins`) and domain trusts to identify high-value targets on `KhanhSever01.khanh.local`.

```powershell
Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force
Invoke-AtomicTest T1069.002 -TestNumbers 1
Invoke-AtomicTest T1482 -TestNumbers 1
```

**Splunk Detection Query:**

```spl
index=windows_victim EventCode=1
| search Image="*net.exe" OR Image="*net1.exe" OR Image="*nltest.exe" OR CommandLine="*/domain*"
| table _time, host, User, Image, CommandLine, ParentImage
```

![AD Discovery Atomic Red Team Execution](docs/image/ad-discovery-atomic.jpg)

![AD Discovery Splunk Results](docs/image/ad-discovery-splunk.jpg)

### Stage 2: Credential Access — LSASS Memory Dump (`T1003.001`)

Next, the attacker attempts to dump `lsass.exe` memory using built-in Windows LOLBin `rundll32.exe` and `comsvcs.dll` (`MiniDump`) to harvest credentials.

> [!NOTE]
> Windows Defender Real-time Protection blocks `comsvcs.dll MiniDump` by default (`Access is denied`). Temporarily disabling Real-time Protection in the isolated lab allows observing both process creation (`EventCode=1`) and `.dmp` file creation (`EventCode=11`).

```powershell
Invoke-AtomicTest T1003.001 -TestNumbers 2
# Cleanup after verification:
Invoke-AtomicTest T1003.001 -TestNumbers 2 -Cleanup
```

**Splunk Detection Query:**

```spl
index=windows_victim (EventCode=1 OR EventCode=11) (CommandLine="*lsass*" OR CommandLine="*comsvcs*" OR CommandLine="*MiniDump*" OR TargetFilename="*.dmp")
| table _time, EventCode, host, User, Image, CommandLine, TargetFilename
```

![LSASS Dump Atomic Red Team Execution](docs/image/lsass-dump-atomic.png)

![LSASS Dump Splunk Results](docs/image/lsass-dump-splunk.jpg)

### Stage 3: Persistence — Registry Run Keys & Scheduled Tasks (`T1547.001`, `T1053.005`)

To maintain access across reboots, the attacker establishes persistence via Registry Run keys (`T1547.001`) and Scheduled Tasks (`T1053.005` — `T1053_005_OnLogon` and `T1053_005_OnStartup`).

```powershell
Invoke-AtomicTest T1547.001 -TestNumbers 1
Invoke-AtomicTest T1053.005 -TestNumbers 1
# Cleanup after verification:
Invoke-AtomicTest T1547.001 -TestNumbers 1 -Cleanup
Invoke-AtomicTest T1053.005 -TestNumbers 1 -Cleanup
```

**Splunk Detection Query:**

```spl
index=windows_victim (EventCode=13 TargetObject="*\\CurrentVersion\\Run*") OR (EventCode=1 Image="*schtasks.exe" CommandLine="*/create*")
| table _time, EventCode, host, User, Image, CommandLine, TargetObject, Details
```

![Persistence Atomic Red Team Execution](docs/image/persistence-atomic.png)

![Persistence Splunk Results](docs/image/persistence-splunk.png)

### Stage 4: Lateral Movement — SMB / Admin Shares (`T1021.002`)

Finally, the attacker attempts to pivot from the Windows 10 endpoint (`192.168.140.20`) toward the Domain Controller (`192.168.140.10`) using `net use` against the `C$` administrative share.

```powershell
Invoke-AtomicTest T1021.002 -TestNumbers 1 -InputArgs @{"computer_name"="192.168.140.10"}
```

**Splunk Detection Query:**

```spl
index=windows_victim ((EventCode=3 DestinationIp="192.168.140.10") OR (EventCode=1 (CommandLine="*192.168.140.10*" OR CommandLine="*KhanhSever01*")))
| table _time, EventCode, host, User, Image, CommandLine, DestinationIp, DestinationPort
```

![Lateral Movement Atomic Red Team Execution](docs/image/lateral-movement-atomic.png)

![Lateral Movement Splunk Results](docs/image/lateral-movement-splunk.png)

### Additional Baseline & Hunting Queries

Running a baseline Reconnaissance test (`T1082`):

```powershell
Invoke-AtomicTest T1082 -ShowDetailsBrief
Invoke-AtomicTest T1082
```

Each detection query above can be converted into a Splunk Alert via **Save As → Alert** (Trigger Condition: *Number of Results > 0* on a 1–5 minute schedule).

Search all forwarded endpoint logs:

```spl
index=windows_victim
```

Search Sysmon Operational logs:

```spl
index=windows_victim source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational"
```

Format XML Sysmon Process Creation (`EventCode=1`) events into a readable table:

```spl
index=windows_victim EventCode=1
| xmlkv
| table _time, host, User, Image, CommandLine, ParentImage
```

Hunt for reconnaissance commands (e.g., `T1082` System Information Discovery):

```spl
index=windows_victim EventCode=1
| xmlkv
| search Image="*systeminfo.exe" OR Image="*hostname.exe" OR Image="*whoami.exe" OR CommandLine="*ver*"
| table _time, host, User, Image, CommandLine, ParentImage
```

Search suspicious PowerShell activity:

```spl
index=windows_victim (powershell OR PowerShell OR pwsh)
| xmlkv
| table _time, host, User, Image, CommandLine, ParentImage
```

Search Sysmon network connections (`EventCode=3`):

```spl
index=windows_victim EventCode=3
| xmlkv
| table _time, host, Image, SourceIp, SourcePort, DestinationIp, DestinationPort
```

## 8. Lab Goals

The goal of this lab is to understand how endpoint telemetry is generated, forwarded, indexed, and analyzed in a SOC workflow:

* Active Directory administration & domain-joined endpoint management
* Sysmon deployment and event log collection
* Splunk Universal Forwarder setup (`inputs.conf`, receiving port `9997`, Local System service permissions)
* Splunk index management (`windows_victim`) and XML log parsing (`xmlkv`, `table`)
* Controlled adversary simulation using Atomic Red Team (`T1082`)
* Detection engineering and log-based threat hunting

## 9. Important Notes

* This lab is strictly for educational and defensive security learning in an isolated environment.
* Do not run attack simulations against systems you do not own or do not have explicit permission to test.
* Never commit sensitive information such as real passwords, tokens, private keys, or license files to GitHub.

## 10. Author

* **Created by:** `Hoang Gia Khanh`
* **Purpose:** Personal cybersecurity lab, SOC learning, Active Directory monitoring, Splunk Enterprise, Universal Forwarder, and Sysmon practice.
