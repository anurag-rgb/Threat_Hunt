
# 🕵️‍♂️ Threat Hunt: *"Deep Access – The Adversary"*

> *"Not all breaches sound alarms. Some whisper their presence, slipping through telemetry and leaving behind only the faintest trace. Our job: amplify the signal."*

In Nov 2026, a coordinated threat hunt was conducted across simulated enterprise environments to investigate adversarial behaviors that mimic advanced persistent threat (APT) tactics. The scenario focused on tracking malicious actions across one Windows virtual machines(Endpoint), designed to replicate real-world intrusion patterns: covert PowerShell usage, registry manipulation, scheduled task abuse, all executed without triggering traditional alerts.

The adversary’s playbook was methodical: from initial PowerShell-based execution on a short-lived system to persistence via registry keys and scheduled tasks, culminating in credential dumping, internal reconnaissance, and data staging for exfiltration. Each technique was a breadcrumb and our task was to follow them all.

This report includes:

- 📅 Timeline reconstruction of adversarial activity across **`Endpoint`** and **desktop-6235pr2**
- 📜 Detailed queries using Microsoft 365 Defender Advanced Hunting (KQL)
- 🧠 MITRE ATT&CK mapping to understand TTP alignment
- 🧪 Evidence-based summaries supporting each flag and behavior discovered**

                                                               **Lab Architecture**
  
<img width="1846" height="2898" alt="image" src="https://github.com/user-attachments/assets/0ddec8ac-ecf8-40eb-943d-52e173feaef8" />


---

## 🧰 Platforms and Tools

**Analysis Environment:**
- Microsoft Defender for Endpoint

**Techniques Used:**
- Kusto Query Language (KQL)
- Behavioral analysis of endpoint logs (DeviceProcessEvents, DeviceNetworkEvents, DeviceRegistryEvents)

**Attack Simulation Patform:**
-Miter Caldera

<img width="1899" height="943" alt="image" src="https://github.com/user-attachments/assets/a3b56d29-d91e-4cae-9a36-020134e92379" />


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
Identify a device that may be a starting point for the investigation. We look for devices with unusually low process activity, as they may indicate limited or short-lived activity.

**Flag Value:**  
`desktop-6235pr2`

**Detection Strategy:**  
We checked the number of process events recorded for each device during the last 24 hours. Devices with fewer process events were reviewed as potential starting points for further investigation.
A low process count does not confirm that a device is compromised or newly created. It is only an initial indicator that helps us decide which devices to investigate further.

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


### 🕵️‍♂️ Flag 1: First suspicious Encoded PowerShell activity(PowerShell Invoke MimiKats)

**Objective:**  
Identify the earliest suspicious PowerShell activity on the entry device that may indicate the beginning of adversary activity.

**What to Hunt:**  
Look for unusual PowerShell execution, such as encoded commands, execution policy bypasses, suspicious download activity, or commands that may indicate the use of tools like Mimikatz.

**Detection Strategy:**  
We filtered PowerShell-related process events on the suspected entry device desktop-6235pr2.
We searched for suspicious command-line arguments, including -EncodedCommand, -ExecutionPolicy Bypass, download-related commands, URLs, and references to Mimikatz.
We then sorted the results by timestamp to identify the earliest suspicious activity.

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



### 🔐 Flag 2: Suspicious PowerShell Functions – Possible LSASS Credential Accesss

**Objective:**  
Identify suspicious PowerShell functions that may indicate in-memory loading of a DLL or executable during an attempt to access sensitive process memory, such as LSASS.

**Flag Value:**  
Suspicious PowerShell functions:

**Get-Win32Functions**

**Get-ProcAddress**

**Get-Win32Types**

**Get-Win32Constants**

**Invoke-MemoryLoadLibrary**

**What to Hunt:**  
Look for unusual PowerShell functions associated with loading executable code directly into memory. These functions may be used to load DLLs without writing them to disk.
Such activity can be suspicious when combined with other indicators of credential access, particularly attempts to access LSASS memory.

**Detection Strategy:**  
We filtered PowerShell command events from the DeviceEvents table on the suspected entry device.
We searched for function names associated with in-memory loading and Windows API interaction. The results were grouped to identify which functions were observed and how frequently they appeared.
These findings provide indicators for further investigation. They do not independently confirm LSASS memory dumping or credential theft.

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



### 🛠️ Flag 3: System Discovery ---> System Owner/User Discovery,Process Discovry,View admin sharing,Discover Antivirus Program

**A. System Owner/User Discovery**

**Objective:**  
Identify whether the adversary performed user or system owner discovery to understand which account was being used on the compromised device.

**Flag Value:**  
` $env:USERNAME`

**What to Hunt:**
Look for commands commonly used to identify the current logged-in user or discover local user accounts, such as:

$env:USERNAME

whoami

Get-LocalUser

**Detection Strategy:**  
Detection Strategy:
We reviewed DeviceProcessEvents on the suspected entry device desktop-6235pr2.
We searched for PowerShell commands that could reveal the current username or list local user accounts. This helps identify possible user discovery activity performed by the adversary.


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



**B. Process Discovery**

**Objective:**
Identify whether the adversary attempted to discover running processes on the compromised device.

**Flag Value:**

Win32_Process

GetOwner

Get-Process

**What to Hunt:**
Look for PowerShell commands or Windows Management Instrumentation (WMI) queries used to list running processes and retrieve information about process owners.

**Detection Strategy:**
We reviewed DeviceProcessEvents on the suspected entry device desktop-6235pr2.
We searched for PowerShell commands containing process discovery indicators such as Win32_Process, GetOwner, and Get-Process. These commands may help an adversary identify running applications, security tools, and other processes on the system.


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


**C. Network Share Discovery – View Administrative Shares**

**Objective:**
Identify whether the adversary attempted to discover SMB network shares on the compromised device, including shares that may be used for administrative access.

**Flag Value:**
Get-SmbShare | ConvertTo-Json

**What to Hunt:**
Look for PowerShell commands used to list SMB shares on a Windows system. Attackers may perform this activity to identify shared folders and possible paths for accessing other systems.

**Detection Strategy:**
We reviewed DeviceProcessEvents on the suspected entry device desktop-6235pr2.
We searched for PowerShell commands containing Get-SmbShare to identify activity related to SMB share discovery. The results can help us understand whether the adversary was checking available network shares.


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


**D. Security Software Discovery – Antivirus Discovery**

**Objective:**
Identify whether the adversary attempted to discover antivirus software installed on the compromised device.

**Flag Value:**

SecurityCenter2
AntiVirusProduct

**What to Hunt:**
Look for commands used to query Windows Security Center and retrieve information about installed antivirus products. Attackers may perform this activity to identify security software running on the system.

**Detection Strategy:**
We reviewed DeviceProcessEvents on the suspected entry device desktop-6235pr2.
We searched for WMIC commands containing SecurityCenter2 and AntiVirusProduct. These indicators may suggest that someone attempted to identify antivirus products registered with Windows Security Center.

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

**Registry-based persistence remains a common and effective technique for attackers to maintain access without needing login sessions. This PowerShell invocation matches known malicious patterns and directly ties back to the previously discovered .lnk artifact further confirming system compromise and attacker foothold.
**---

## 🎯 MITRE ATT&CK Technique Mapping

| **Flag** | **MITRE Technique** | **ID** | **Description** |
| -------- | ------------------- | ------ | --------------- |
| 0 | Initial Access – Undetermined | TBD | `desktop-6235pr2` was identified as the first targeted endpoint. The actual initial access vector could not be determined from the available telemetry. |
| 1 | Command and Scripting Interpreter: PowerShell | [T1059.001](https://attack.mitre.org/techniques/T1059/001/) | Encoded PowerShell execution was observed, indicating suspicious command execution through PowerShell. |
| 1 | Obfuscated Files or Information | [T1027](https://attack.mitre.org/techniques/T1027/) | Encoded PowerShell commands may indicate an attempt to obfuscate command content and evade straightforward inspection. |
| 2 | OS Credential Dumping: LSASS Memory | [T1003.001](https://attack.mitre.org/techniques/T1003/001/) | Mimikatz-related function references, including `Get-ProcAddress`, `Get-Win32Functions`, and `Invoke-MemoryLoadLibrary`, suggest potential credential dumping activity targeting LSASS. |
| 2 | Reflective Code Loading | [T1620](https://attack.mitre.org/techniques/T1620/) | The `Invoke-MemoryLoadLibrary` function reference suggests potential in-memory loading of executable code. |
| 3 | System Owner/User Discovery | [T1033](https://attack.mitre.org/techniques/T1033/) | Discovery activity involving system owner and logged-in user information. |
| 3 | Process Discovery | [T1057](https://attack.mitre.org/techniques/T1057/) | Enumeration of running processes to identify processes and understand endpoint activity. |
| 3 | Network Share Discovery | [T1135](https://attack.mitre.org/techniques/T1135/) | Discovery of available network shares, including administrative shares. |
| 3 | Security Software Discovery | [T1518.001](https://attack.mitre.org/techniques/T1518/001/) | Enumeration of installed antivirus and security products to identify endpoint defensive capabilities. |
| 4 | Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder | [T1547.001](https://attack.mitre.org/techniques/T1547/001/) | Modification of the current user's Registry Run key to establish persistence across subsequent logons. |
| 5 | Scheduled Task/Job: Scheduled Task | [T1053.005](https://attack.mitre.org/techniques/T1053/005/) | Creation of a scheduled task named `IntelSvc` with an `ONLOGON` trigger to execute the specified payload during user logon. |




- This scenario mapped to over a dozen ATT&CK techniques, build detections and analytics to continuously validate defenses against these behaviors.
