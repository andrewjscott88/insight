"""Original read-only example searches; never interpolate intelligence into query text."""

from textwrap import dedent

from .hunt_guide import GuideQuery


def _text(value: str) -> str:
    return dedent(value).strip()


def _pair(kql: str, spl: str, *, sysmon: bool = False) -> tuple[GuideQuery, ...]:
    return (
        GuideQuery('Microsoft Defender KQL', 'kql', _text(kql)),
        GuideQuery('Splunk SPL - Sysmon' if sysmon else 'Splunk SPL - CIM', 'spl', _text(spl)),
    )


def _process(kql: str, scope: str, spl: str) -> tuple[GuideQuery, ...]:
    return _pair(
        'DeviceProcessEvents\n'
        '| where Timestamp >= ago(7d)\n'
        f'| where {_text(kql)}\n'
        '| project Timestamp, DeviceId, DeviceName, AccountName, FileName, FolderPath,\n'
        '    ProcessCommandLine, ProcessId, ProcessCreationTime,\n'
        '    InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId\n'
        '| top 200 by Timestamp desc',
        '| tstats summariesonly=false fillnull_value="unknown"\n'
        '    count min(_time) as first_seen max(_time) as last_seen\n'
        '    from datamodel=Endpoint.Processes\n'
        f'    where earliest=-7d latest=now {_text(scope)}\n'
        '    by Processes.dest Processes.user Processes.process_name Processes.process\n'
        '       Processes.parent_process_name Processes.process_guid\n'
        '| rename Processes.* AS *\n'
        f'| where {_text(spl)}\n'
        '| sort 200 - last_seen\n'
        '| convert ctime(first_seen) ctime(last_seen)',
    )


def _registry(kql: str, spl: str) -> tuple[GuideQuery, ...]:
    return _pair(
        'DeviceRegistryEvents\n'
        '| where Timestamp >= ago(7d)\n'
        '| where ActionType == "RegistryValueSet"\n'
        f'{_text(kql)}\n'
        '| project Timestamp, DeviceId, DeviceName, RegistryKey, RegistryValueName,\n'
        '    RegistryValueData, PreviousRegistryValueData, InitiatingProcessAccountName,\n'
        '    InitiatingProcessFileName, InitiatingProcessCommandLine, ReportId\n'
        '| top 200 by Timestamp desc',
        '| tstats summariesonly=false fillnull_value="unknown"\n'
        '    count min(_time) as first_seen max(_time) as last_seen\n'
        '    from datamodel=Endpoint.Registry\n'
        '    where earliest=-7d latest=now Registry.action IN ("created","modified")\n'
        '    by Registry.dest Registry.user Registry.action Registry.image\n'
        '       Registry.process_guid Registry.registry_path\n'
        '       Registry.registry_value_name Registry.registry_value_data\n'
        '| rename Registry.* AS *\n'
        f'| where {_text(spl)}\n'
        '| sort 200 - last_seen\n'
        '| convert ctime(first_seen) ctime(last_seen)',
    )


QUERY_PAIRS: dict[str, tuple[GuideQuery, ...]] = {
    'encoded-powershell': _process(
        r'''FileName in~ ("powershell.exe", "pwsh.exe")
and ProcessCommandLine matches regex @"(?i)(^|\s)-(e|ec|enc|encodedcommand)\s+"''',
        'Processes.process_name IN ("powershell.exe","pwsh.exe")',
        r"""in(lower(process_name),"powershell.exe","pwsh.exe")
AND match(process,"(?i)(^|\\s)-(e|ec|enc|encodedcommand)\\s+")""",
    ),
    'wmi-child-process': _process(
        """InitiatingProcessFileName =~ "wmiprvse.exe"
and FileName in~ ("cmd.exe", "powershell.exe", "pwsh.exe",
    "wscript.exe", "cscript.exe", "rundll32.exe")""",
        'Processes.parent_process_name="wmiprvse.exe"',
        """lower(parent_process_name)="wmiprvse.exe"
AND in(lower(process_name),"cmd.exe","powershell.exe","pwsh.exe",
    "wscript.exe","cscript.exe","rundll32.exe")""",
    ),
    'lsass-dump-command': _process(
        """(FileName in~ ("procdump.exe", "procdump64.exe", "procdump64a.exe")
    and ProcessCommandLine contains "lsass")
or (FileName =~ "rundll32.exe"
    and ProcessCommandLine contains "comsvcs"
    and ProcessCommandLine contains "minidump")""",
        'Processes.process_name IN\n'
        '        ("procdump.exe","procdump64.exe","procdump64a.exe","rundll32.exe")',
        """(in(lower(process_name),"procdump.exe","procdump64.exe","procdump64a.exe")
    AND like(lower(process),"%lsass%"))
OR (lower(process_name)="rundll32.exe"
    AND like(lower(process),"%comsvcs%")
    AND like(lower(process),"%minidump%"))""",
    ),
    'scheduled-task': _process(
        r'''FileName =~ "schtasks.exe"
and ProcessCommandLine matches regex @"(?i)(^|\s)/create(\s|$)"''',
        'Processes.process_name="schtasks.exe"',
        r"""lower(process_name)="schtasks.exe"
AND match(process,"(?i)(^|\\s)/create(\\s|$)")""",
    ),
    'run-key': _registry(
        r'''| where RegistryKey contains @"\Software\"
| where RegistryKey matches regex @"(?i)\\microsoft\\windows\\currentversion\\run(once)?$"''',
        r"""match(registry_path,"(?i)\\\\software\\\\")
AND match(registry_path,
    "(?i)\\\\microsoft\\\\windows\\\\currentversion\\\\run(once)?(\\\\[^\\\\]+)?$")""",
    ),
    'password-filter': _registry(
        r'''| where RegistryKey contains @"\SYSTEM\"
| where RegistryKey endswith @"\Control\Lsa"
| where RegistryValueName =~ "Notification Packages"''',
        r'''match(registry_path,"(?i)\\\\system\\\\")
AND match(registry_path,"(?i)\\\\control\\\\lsa(\\\\notification packages)?$")
AND lower(registry_value_name)="notification packages"''',
    ),
    'dll-user-path': _pair(
        r"""DeviceImageLoadEvents
| where Timestamp >= ago(7d)
| where FileName endswith ".dll"
| where FolderPath contains @"\Users\"
    or FolderPath contains @"\ProgramData\"
    or FolderPath contains @"\Windows\Temp\"
| project Timestamp, DeviceId, DeviceName, FileName, FolderPath, SHA1,
    InitiatingProcessFileName, InitiatingProcessFolderPath,
    InitiatingProcessCommandLine, InitiatingProcessId, ReportId
| top 200 by Timestamp desc""",
        r"""index=YOUR_SYSMON_INDEX earliest=-7d latest=now
source="XmlWinEventLog:Microsoft-Windows-Sysmon/Operational" EventCode=7
| where match(ImageLoaded,"(?i)\\.dll$")
    AND (match(ImageLoaded,"(?i)\\\\users\\\\")
      OR match(ImageLoaded,"(?i)\\\\programdata\\\\")
      OR match(ImageLoaded,"(?i)\\\\windows\\\\temp\\\\"))
| table _time host Computer User Image ImageLoaded ProcessGuid Hashes Signed SignatureStatus
| sort 200 - _time""",
        sysmon=True,
    ),
    'archive-utility': _process(
        r"""FileName =~ "makecab.exe"
or (FileName in~ ("7z.exe", "7za.exe", "7zr.exe", "rar.exe", "winrar.exe")
    and ProcessCommandLine matches regex @"(?i)^\s*(""[^""]+""|[^\s""]+)\s+a(\s|$)")""",
        'Processes.process_name IN\n'
        '        ("makecab.exe","7z.exe","7za.exe","7zr.exe","rar.exe","winrar.exe")',
        r"""lower(process_name)="makecab.exe"
OR (in(lower(process_name),"7z.exe","7za.exe","7zr.exe","rar.exe","winrar.exe")
    AND match(process,"(?i)^\\s*(\"[^\"]+\"|[^\\s\"]+)\\s+a(\\s|$)"))""",
    ),
}
