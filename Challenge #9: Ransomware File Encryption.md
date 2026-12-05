## Attack Log

```bash
{
  "CreationUtcTime": "2022-08-29 14:21:47.976",
  "EventID": 11,
  "Image": "C:/Users/victim/ransom.exe",
  "ProcessGuid": "{4bbef3ae-ccee-630c-3310-000000000e00}",
  "ProcessId": "1364",
  "RuleName": "-",
  "TargetFilename": "C:/Users/victim/Documents/Confidential Files/Finance Records.xlsx.huntme",
  "User": "NT AUTHORITY/SYSTEM",
  "UtcTime": "2022-08-29 14:27:58.336",
  "id": "evt_ransom_preview"
}
```
##  Sigma Rule (Static Header)
```bash
title: Impact
description: Detection of unknown file extension created by ransomware encryption
status: experimental
tags:
    - attack.impact
    - attack.t1486
logsource:
    product: windows
    service: sysmon
```
## Detection
```bash
detection:
    selection:
        EventID: '11'
        TargetFileName: 'huntme'
    condition: selection
```

## Flag
```bash
THM{huntm3_pl34s3}
```
