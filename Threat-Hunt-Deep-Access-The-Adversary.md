
# 🕵️‍♂️ Threat Hunt: *"Deep Access – The Adversary"*

> *"Not all breaches sound alarms. Some whisper their presence, slipping through telemetry and leaving behind only the faintest trace. Our job: amplify the signal."*

In Nov 2026, a coordinated threat hunt was conducted across simulated enterprise environments to investigate adversarial behaviors that mimic advanced persistent threat (APT) tactics. The scenario focused on tracking malicious actions across one Windows virtual machines(Endpoint), designed to replicate real-world intrusion patterns: covert PowerShell usage, registry manipulation, scheduled task abuse, all executed without triggering traditional alerts.

The adversary’s playbook was methodical: from initial PowerShell-based execution on a short-lived system to persistence via registry keys and scheduled tasks, culminating in credential dumping, internal reconnaissance, and data staging for exfiltration. Each technique was a breadcrumb and our task was to follow them all.

This report includes:

- 📅 Timeline reconstruction of adversarial activity across **`Endpoint`** and **desktop-6235pr2**
- 📜 Detailed queries using Microsoft 365 Defender Advanced Hunting (KQL)
- 🧠 MITRE ATT&CK mapping to understand TTP alignment
- 🧪 Evidence-based summaries supporting each flag and behavior discovered


---

## 🧰 Platforms and Tools

**Analysis Environment:**
- Microsoft Defender for Endpoint

**Techniques Used:**
- Kusto Query Language (KQL)
- Behavioral analysis of endpoint logs (DeviceProcessEvents, DeviceNetworkEvents, DeviceRegistryEvents)

**Attack Simulation Patform:**
-Miter Caldera

<img width="1893" height="950" alt="image" src="https://github.com/user-attachments/assets/57c057fd-eae0-4893-a210-b87acad4bc7c" />


---

## 🔍 Summary of Findings (Flags)

| Flag | Objective Description | Finding |
|------|------------------------|---------|
| o | Initial infection vector (low event volume device) | `desktop-6235pr2` was the first targeted machine |
| 1 | First suspicious Encoded PowerShell activity | Timestamp:`2026-12-25T00:10:24:09Z` |
| 2 | OS Credential Dumping: LSASS Memory MimiKats Funcations| Powershell: `Get-Win32Functions","Get-ProcAddress","Get-Win32Types","Get-Win32Constants","Invoke-MemoryLoadLibrary"` |
| 3 | Discovery | Opearations: `System Owner/User Discovery` Process Discovry `View admin sharing` `Discover Antivirus Program` |
| 4 | Registry persistence | Registry Key: `HKCU\...\SOFTWARE\Microsoft\Windows\CurrentVersion\Run` |
| 5 | Scheduled task creation | `schtasks.exe" /create /tn IntelSvc /tr C:\Users\Endpoint\AppData\Roaming\Intel\sideload_test\version.dll /sc onlogon /rl limited /f...` |

---
### 🏁 Flag 0: Starting Point – Entry Device Identification

**Objective:**  
Determine the initial point of compromise by identifying newly created virtual machines that were only active for a short period before deletion. These devices will have minimal process logs, making them ideal starting points for a threat hunt.

**Flag Value:**  
`acolyte756`

**Detection Strategy:**  
We queried the number of recorded process events per device over a focused timeframe. Devices with unusually low process counts are indicative of ephemeral activity, potentially short-lived staging environments for adversary operations.

**KQL Query:**
```kql
DeviceProcessEvents
| where Timestamp > ago(24h)
| summarize ProcessCount = count() by DeviceName
| order by ProcessCount asc
```

**Evidence:**

<img width="448" height="81" alt="image" src="https://github.com/user-attachments/assets/6e6e098d-1905-43c8-80e5-766a756d3449" />

<img width="520" height="870" alt="image" src="https://github.com/user-attachments/assets/1390bdc3-af2e-4cf8-aaed-3a4a1f5e7da2" />




**Why This Matters:**
The device desktop-6235pr2 stood out with significantly fewer logged processes aligning with the behavior of a temporary virtual machine likely used as an initial beachhead.


### 🕵️‍♂️ Flag 1: First suspicious Encoded PowerShell activity(PowerShell Invoke MimiKats)

**Objective:**  
Pinpoint the earliest suspicious PowerShell activity that marks the intruder's possible entry.

**What to Hunt:**  
Initial signs of PowerShell usage that deviate from normal operational behavior. This could include execution via encoded commands, suspicious paths, or unusual launch methods.

**Detection Strategy:**  
We filtered PowerShell executions on the entry device `**desktop-6235pr2**` and sorted the events chronologically to locate the earliest instance.

**KQL Query:**
```kql
DeviceProcessEvents
|where Timestamp >ago(24h)
|where InitiatingProcessFileName  has_any("powershell.exe","svchost.exe")
|where ProcessCommandLine has_any ("-ExecutionPolicy Bypass",
"DownloadingString","github","http","https","//",":","Mimikatz","IEX","-enc")
|project Timestamp,AccountName,DeviceName,InitiatingProcessFileName,FileName,
 InitiatingProcessCommandLine,ProcessCommandLine,FolderPath
|order by Timestamp desc
```
**Evidence:**

<img width="1719" height="283" alt="image" src="https://github.com/user-attachments/assets/b99012dc-1f47-476e-ab52-1bdd661d31af" />

**Process Tree**

<img width="1101" height="243" alt="image" src="https://github.com/user-attachments/assets/b9a08c68-40fe-4add-a2ee-c0d979f36e3c" />


**Why This Matters:**
This timestamp (2026-12-25T00:10:24:09Z) marks the initial use of PowerShell. This invocation runs PowerShell silently, A key indicator of suspicious scripting activity that may have kicked off the broader intrusion sequence.

### 🌐 Flag 2: OS Credential Dumping: LSASS Memory MimiKats Funcations

**Objective:**  
Confirm an unusual outbound communication attempt from a potentially compromised host.

**Flag Value:**  
Powershell: `Get-Win32Functions","Get-ProcAddress","Get-Win32Types","Get-Win32Constants","Invoke-MemoryLoadLibrary......"` 

**What to Hunt:**  
Look for the Suspicious  MimiKats  Funcation Which is execute by the Powershell for Credential Access

**Detection Strategy:**  
We filtered DeviceEvent on `desktop-6235pr2`, For Powershell Sispicious Functioin Execution Followed by MimiKats

**KQL Query:**
```kql
let FunctionIndicators = dynamic([
    "Get-Win32Functions",
    "Get-ProcAddress",
    "Get-Win32Types",
    "Get-Win32Constants",
    "Invoke-MemoryLoadLibrary",
    "Get-PEBasicInfo",
    "Get-ImageNtHeaders",
    "Get-PEDetailedInfo",
    "Copy-Sections",
    "Update-MemoryAddresses",
    "Import-DllImports",
    "Update-MemoryProtectionFlags",
    "Get-VirtualProtectValue",
    "Get-MemoryProcAddress",
    "Invoke-MemoryFreeLibrary"
]);
DeviceEvents
| where Timestamp > ago(24h)
| where ActionType == "PowerShellCommand"
| extend PowerShellCommand = tostring(parse_json(AdditionalFields).Command)
| where PowerShellCommand in~ (FunctionIndicators)
| summarize ObservedFunctions = make_set(PowerShellCommand),
            EventCount = count()
    by DeviceName, DeviceId, InitiatingProcessFileName,
       InitiatingProcessCommandLine,
       InitiatingProcessParentFileName,
       InitiatingProcessAccountName
| order by EventCount desc
```
**Evidence:**

<img width="1678" height="619" alt="image" src="https://github.com/user-attachments/assets/6b2c53f3-50d1-499f-889e-fa7a76d850a4" />



**Why This Matters:**
If PowerShell executes functions associated with PE parsing, API resolution, and memory-based loading, this activity may indicate reflective loading or suspicious in-memory execution and warrants investigation.

### 🛠️ Flag 3: System Discovery ---> System Owner/User Discovery,Process Discovry,View admin sharing,Discover Antivirus Program

**A System Owner/User Discovery**

**Objective:**  
Detect whether the adversary used System Owner/User Discovery.

**Flag Value:**  
` $env:USERNAME`

**Detection Strategy:**  
We reviewed `DeviceProcessEvents` for the device `**desktop-6235pr2**`, focusing on adversary run activity like System Owner/User Discovery



**KQL Query:**
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine contains "$env:USERNAME"
    or ProcessCommandLine contains "whoami"
    or ProcessCommandLine contains "Get-LocalUser"
    |summarize UserDiscovery = make_set (ProcessCommandLine,10) by
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```
**Evidence:**

<img width="1668" height="339" alt="image" src="https://github.com/user-attachments/assets/75be0208-de61-4137-b053-0f1077d480f6" />

**B Process Discovery**

**Why This Matters:**
Detect whether the adversary used Process Discovery.

**Flag Value:**  
"Win32_Process"`
"GetOwner"
"Get-Process"

**What to Hunt:**  
Any Adversary Discover the Process in the environment 


```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine contains "Win32_Process"
    or ProcessCommandLine contains "GetOwner"
    or ProcessCommandLine contains "Get-Process"
   |project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```
**Evidence** 
<img width="1740" height="438" alt="image" src="https://github.com/user-attachments/assets/2c78a4ba-b909-4c99-8778-0d84eb8d3d3c" />

**C View admin sharing Discovery**

**Objective:**  
Detect whether the adversary Doing any View admin sharing Discovery.

**Flag Value:**  
"Get-SmbShare | ConvertTo-Json"

**Detection Strategy:**  
We reviewed `DeviceProcessEvents` for the device `**desktop-6235pr2**`, focusing on adversary run activity like View admin Sharing 


```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName in~ ("powershell.exe", "pwsh.exe")
| where ProcessCommandLine contains "Get-SmbShare | ConvertTo-Json"
   |project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```
**Evidence**

<img width="1580" height="413" alt="image" src="https://github.com/user-attachments/assets/d9a70b9a-343a-48cf-b43b-137edca5f787" />

**D Discover Antivirus Program**

**Objective:**  
Detect whether the adversary  Discover Antivirus Program.

**Flag Value:**  
**powershell.exe -ExecutionPolicy Bypass -C "wmic /NAMESPACE:\\root\SecurityCenter2 PATH AntiVirusProduct GET /value"**

**Detection Strategy:**  
We reviewed `DeviceProcessEvents` for the device `**desktop-6235pr2**`, focusing on adversary run activity like Discover Antivirus Program

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName =~ "wmic.exe"
| where ProcessCommandLine contains "SecurityCenter2"
| where ProcessCommandLine contains "AntiVirusProduct"
| project
    Timestamp,
    DeviceName,
    AccountName,
    FileName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessAccountName,
    ProcessId,
    InitiatingProcessId
| order by Timestamp desc
```
**Evidence**
<img width="1787" height="340" alt="image" src="https://github.com/user-attachments/assets/8a5cb7af-6323-4e17-bb49-ed9b0def1d19" />

### 🗓️ Flag 4: Scheduled Task Persistence

**Objective:**  
Investigate the presence of alternate autorun methods used by the intruder.

**Flag Value:**  
`schtasks.exe" /create /tn IntelSvc /tr C:\Users\Endpoint\AppData\Roaming\Intel\sideload_test\version.dll /sc onlogon /rl limited /f`

**What to Hunt:**  
Verify if scheduled tasks were created in the system that could enable persistence, especially those tied to attacker-controlled scripts or binaries.

**Detection Strategy:**  
We queried registry key creation activity on `**desktop-6235pr2**`, specifically targeting the Windows Task Scheduler’s internal registry structure. The presence of a task entry within the hierarchy indicates a newly registered task.

**KQL Query:**
```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where FileName =~ "schtasks.exe"
| where ProcessCommandLine has "/create"
| where ProcessCommandLine has "/sc onlogon"
| where ProcessCommandLine has "/tr"
| project
    Timestamp,
    DeviceName,
    AccountName,
    ProcessCommandLine,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    InitiatingProcessAccountName
| order by Timestamp desc
```
**Evidence:**

<img width="1767" height="313" alt="image" src="https://github.com/user-attachments/assets/d703b4fc-e2a9-4de2-8762-8bef1d858fce" />



**Why This Matters:**
The use of a scheduled task alongside registry persistence provides redundancy, increasing the malware's chance of executing reliably while remaining under the radar.

### 🧩 Flag 5: Registry persistence

**Objective:**  
Detect attempts to embed control mechanisms within system configuration.

**Flag Value:**  
`"C:\Users\Endpoint\AppData\Roaming\Intel\sideload_test\version.dl"`

**What to Hunt:**  
Registry entries under autorun paths (`Run`, `TaskCache`, etc.) that reference `.ps1`, `.exe`, or `.lnk` files located in `C:\Users\Public`, `%APPDATA%`, or other shared directories, especially those not previously observed on the system.

**Detection Summary:**  
A registry value was identified on the `victor-disa-vm` host that executes a PowerShell script located at `C:\Users\Public\savepoint_sync.ps1`. This aligns with the previously observed lateral entry (`savepoint_sync.lnk`) and confirms persistence registration shortly after file drop.

**KQL Query Used:**
```kql
DeviceRegistryEvents
| where Timestamp > ago(7d)
| where ActionType == "RegistryValueSet"
| where RegistryKey contains @"\CurrentVersion\Run"
    or RegistryKey contains @"\CurrentVersion\RunOnce"
| where RegistryValueData has_any (
    @"\AppData\",
    @"\Temp\",
    ".dll",
    ".ps1",
    ".vbs",
    ".js"
)
| project
    Timestamp,
    DeviceName,
    InitiatingProcessAccountName,
    InitiatingProcessFileName,
    InitiatingProcessCommandLine,
    RegistryKey,
    RegistryValueName,
    RegistryValueData
| order by Timestamp desc
```

**Evidence:**

<img width="1774" height="399" alt="image" src="https://github.com/user-attachments/assets/867c5ddb-dd58-496b-9217-1adaeac2158f" />


**Why This Matters:**
Registry-based persistence remains a common and effective technique for attackers to maintain access without needing login sessions. This PowerShell invocation matches known malicious patterns and directly ties back to the previously discovered .lnk artifact further confirming system compromise and attacker foothold.
---

## 🎯 MITRE ATT&CK Technique Mapping

| Flag | MITRE Technique                    | ID                                                          | Description                                                             |
| ---- | ---------------------------------- | ----------------------------------------------------------- | ----------------------------------------------------------------------- |
| 1    | PowerShell                         | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Initial use of PowerShell for script execution.                         |
| 2    | Application Layer Protocol         | [T1071](https://attack.mitre.org/techniques/T1071/)         | Beaconing via HTTPS to external infrastructure (`pipedream.net`).       |
| 3    | Registry Run Keys/Startup Folder   | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Persistence via `HKCU\...\Run` registry key with `C2.ps1`.              |
| 4    | Scheduled Task/Job                 | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Alternate persistence through scheduled task `SimC2Task`.               |
| 5    | Obfuscated Files or Information    | [T1027](https://attack.mitre.org/techniques/T1027/)         | Execution of base64-encoded PowerShell command.                         |
| 6    | Indicator Removal on Host          | [T1070](https://attack.mitre.org/techniques/T1070/)         | PowerShell v2 downgrade to bypass AMSI/logging.                         |
| 7    | Remote Services: Scheduled Task    | [T1021.003](https://attack.mitre.org/techniques/T1021/003/) | Lateral movement using `schtasks.exe` targeting `victor-disa-vm`.       |
| 8    | Lateral Tool Transfer              | [T1570](https://attack.mitre.org/techniques/T1570/)         | Use of `.lnk` files like `savepoint_sync.lnk` to stage/pivot.           |
| 8.1  | Registry Modification              | [T1112](https://attack.mitre.org/techniques/T1112/)         | `savepoint_sync.ps1` registered for autorun.                            |
| 9    | Application Layer Protocol         | [T1071.001](https://attack.mitre.org/techniques/T1071/001/) | New beaconing to `eo1v1texxlrdq3v.m.pipedream.net`.                     |
| 10   | WMI Event Subscription             | [T1546.003](https://attack.mitre.org/techniques/T1546/003/) | Stealth persistence via WMI script `beacon_sync_job_flag2.ps1`.         |
| 11   | Credential Dumping Simulation      | [T1003](https://attack.mitre.org/techniques/T1003/)         | Mimic of credential access via `mimidump_sim.txt`.                      |
| 12   | Data Staged: Local                 | [T1074.001](https://attack.mitre.org/techniques/T1074/001/) | Powershell process connects to `drive.google.com`.                      |
| 13   | Data from Information Repositories | [T1213](https://attack.mitre.org/techniques/T1213/)         | Access of sensitive doc `RolloutPlan_v8_477.docx`.                      |
| 14   | Archive Collected Data             | [T1560.001](https://attack.mitre.org/techniques/T1560/001/) | Use of `Compress-Archive` to prepare ZIP payload.                       |
| 15   | Ingress Tool Transfer              | [T1105](https://attack.mitre.org/techniques/T1105/)         | Staging of `spicycore_loader_flag8.zip`.                                |
| 16   | Scheduled Task/Job                 | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Final scheduled task `SpicyPayloadSync` set to trigger script on logon. |


---

## 💠 Diamond Model of Intrusion Analysis
The Diamond Model breaks down an intrusion event into four core features: Adversary, Infrastructure, Capability, and Victim. This framework helps correlate activities and identify attacker patterns at a high level.

```
+-----------------+       +------------------+
|                 |<----->|                  |
|    Adversary    |       |  Infrastructure  |
| Phantom Group   |       | pipedream.net,   |
| (Possible        |       | drive.google.com |
| Mercenary Unit) |       | beacon_sync.ps1  |
+-----------------+       +------------------+
        ^                          |
        |                          v
+-----------------+       +------------------+
|     Victim      |<----->|    Capability    |
| acolyte756,     |       | PowerShell, WMI, |
| victor-disa-vm  |       | Registry, LNK,   |
| User: acolight  |       | Scheduled Tasks  |
+-----------------+       +------------------+
```

# 🔍 Breakdown of Each Node

**🕵️ Adversary**

***Name/Attribution:*** 

- Likely APT-aligned threat actor or red-team emulation of a mercenary group.

***Evidence:***

- Coordinated multi-host campaign

- Use of stealthy persistence and living-off-the-land binaries (LOLBins)

- Mimicked data theft via Mimikatz-style dump simulation

**🌐 Infrastructure**

***C2 Endpoints:***

- eoqsu1hq6e9ulga.m.pipedream.net

- eo1v1texxlrdq3v.m.pipedream.net

***Staging & Exfil:***

- drive.google.com

***Execution Artifacts:***

- beacon_sync_job_flag2.ps1

- spicycore_loader_flag8.zip

***Scheduled Tasks:***

- SimC2Task
  
- SpicyPayloadSync

**🛠️ Capability**

***Tactics and Tools:***

- PowerShell for execution, obfuscation, and persistence

- Registry run keys for autorun

- WMI event binding for stealth persistence

- Credential mimicry via mimidump_sim.txt

- Use of Compress-Archive to package payloads

- Scheduled task automation for triggering attacks

***Command Examples:***

```powershell
powershell.exe -EncodedCommand [...]
powershell.exe -ExecutionPolicy Bypass -File "C:\Users\Public\beacon_sync.ps1"
```

**🎯 Victim**

***Devices Affected:***

- acolyte756 (initial access point)

- victor-disa-vm (pivoted target)

***User Accounts:***

- acolight

- V1cth0r

***Targeted Assets:***

- RolloutPlan_v8_477.docx (critical year-end document)

***Shared paths:***
- C:\Users\Public\
- AppData\Roaming
- Startup

---
## 🧾 Conclusion

The June 2025 Cyber Threat Hunt: Deep Access – The Adversary revealed a sophisticated, stealth-oriented attack chain spanning multiple hosts, leveraging native system tools, obfuscation, and layered persistence. Starting from an ephemeral host (acolyte756), the adversary executed obfuscated PowerShell scripts and established outbound communication to obscure external C2 domains such as pipedream.net.

Key persistence methods included both registry autorun entries and scheduled tasks, with additional stealth mechanisms like WMI event consumer binding uncovered later in the campaign. The actor successfully laterally moved to victor-disa-vm, where payloads were staged, compressed, and poised for execution or exfiltration, all without triggering conventional alerting.

The adversary demonstrated a clear interest in credential harvesting simulations (mimidump_sim.txt) and sensitive internal documentation (RolloutPlan_v8_477.docx), suggesting intent beyond simple access — possibly toward data theft or corporate disruption.

This hunt underscores the importance of:

- Baseline monitoring of PowerShell and LOLBin activity

- Regular auditing of scheduled tasks and WMI filters

- Enhanced detection for encoded commands, legacy execution flags, and out-of-band communication

- Inter-host telemetry correlation to track subtle lateral movement paths

---

## 🎓 Lessons Learned

***Attackers Prioritize Stealth over Speed***
- The adversary’s reliance on PowerShell, obfuscation, and system-native utilities (e.g., schtasks.exe, svchost.exe) shows a strong preference for blending into legitimate activity to prolong access.

***Persistence Techniques Were Layered and Diverse***
- Both registry keys and scheduled tasks were used in tandem, followed by a WMI-based fallback — illustrating the adversary’s resilience planning and defense evasion mindset.

***Command-and-Control Infrastructure Evaded Traditional Detection***
- By using public platforms like pipedream.net and redirecting to domains mimicking automation tools, the adversary circumvented conventional network blocklists.

***Credential Theft Was Simulated Using Realistic Artifacts***
- Deployment of mimidump_sim.txt and access patterns matching credential scraping reflect red-team-level staging or reconnaissance tests for future privilege escalation.

***Lateral Movement Occurred Without Credential Changes***
- Remote task creation (schtasks.exe /Create /S ...) indicated successful reuse of stolen or pre-existing credentials without triggering identity-based anomaly alerts.

---

## 🛠️ Recommendations for Remediation

- Implement Script Block Logging & Deep PowerShell Auditing

- Enable enhanced PowerShell logging via Group Policy and forward logs to centralized SIEM.

- Flag obfuscated scripts, encoded commands, and version downgrades (e.g., -Version 2) for alerting.

- Audit and Harden Task Scheduler and WMI Interfaces

- Monitor schtasks.exe and Register-ScheduledTask invocations, especially those triggered remotely or referencing external script paths.

- Periodically review WMI filters, consumers, and bindings using tools like WMIEvtxParser or Sysinternals WMI Explorer.

- Restrict Outbound Traffic to Known Good Destinations

- Use firewall egress filtering and DNS allowlists to prevent beaconing to obscure or dynamic endpoints like *.pipedream.net.

- Apply Lateral Movement Detection Rules

- Monitor for remote task creation, especially from non-admin hosts to critical systems (e.g., schtasks /S or WinRM usage).

- Correlate logon events with unexpected file access or script drops.

- Secure and Monitor Shared Directories

- Disable public folder sharing where unnecessary.

- Monitor C:\Users\Public, AppData, and Temp directories for archive drops or .ps1 scripts.

- Enhance User Credential Protection

- Enforce strong password policies and MFA for all privileged accounts.

- Apply LSASS protection (Credential Guard) to reduce memory scraping risks.

- Run Regular Threat Hunts Using MITRE ATT&CK Mapping

- This scenario mapped to over a dozen ATT&CK techniques, build detections and analytics to continuously validate defenses against these behaviors.
