"""Reviewed Windows hunt starters, selected by exact stored technique relationships."""

from dataclasses import dataclass

from .hunt_guide import GuideQuery
from .hunt_query_elastic import QUERY_PAIRS as ELASTIC_QUERIES
from .hunt_query_text import QUERY_PAIRS as DEFENDER_SPLUNK_QUERIES

QUERY_PAIRS = {key: queries + ELASTIC_QUERIES[key] for key, queries in DEFENDER_SPLUNK_QUERIES.items()}


@dataclass(frozen=True, slots=True)
class HuntTemplate:
    key: str
    title: str
    technique_ids: tuple[str, ...]
    family: str
    priority: int
    hypothesis: str
    prerequisites: tuple[str, ...]
    steps: tuple[str, ...]
    false_positives: tuple[str, ...]
    triage: tuple[str, ...]
    limits: str
    sources: tuple[str, ...]
    queries: tuple[GuideQuery, ...]


PROCESS = 'https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table'
REGISTRY = 'https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table'
IMAGE_LOAD = 'https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceimageloadevents-table'
CIM = 'https://help.splunk.com/en/splunk-cloud-platform/common-information-model/6.3/data-models/endpoint'
TSTATS = 'https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/9.4/search-commands/tstats'
SYSMON = 'https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon'
# Reviewed schema names used in the fixed prose below. These are display literals, never query input.
FIELD_IDENTIFIERS = (
    'DeviceProcessEvents',
    'DeviceRegistryEvents',
    'DeviceImageLoadEvents',
    'RegistryValueSet',
    'Endpoint.Processes',
    'Endpoint.Registry',
    'process.name',
    'process.command_line',
    'process.parent.name',
    'process.args',
    'registry.key',
    'registry.value',
    'registry.data.strings',
    'dll.path',
    'YOUR_SYSMON_INDEX',
)
PROCESS_DATA = (
    'Windows process creation with full command lines, parent process, account, host and time.',
    'Defender: DeviceProcessEvents. Splunk: mapped CIM Endpoint.Processes; process is the command line.',
    'Elastic and Security Onion: ECS process start events, with process.name, process.command_line, '
    'process.parent.name and process.args as separate argument values. Check these fields in a known event.',
)
REGISTRY_DATA = (
    'Windows registry value changes, with the full path, value name, new data and writer process.',
    'Defender: DeviceRegistryEvents; confirm RegistryValueSet in your schema. '
    'Splunk: mapped CIM Endpoint.Registry, including value name and data.',
    'Elastic and Security Onion: ECS registry change events, registry.key without the hive or value name, '
    'and registry.value as the value name. Inspect the writing process and registry.data.strings on a match.',
)


TEMPLATES: tuple[HuntTemplate, ...] = (
    HuntTemplate(
        'encoded-powershell',
        'Check encoded PowerShell launches',
        ('T1059.001',),
        'execution',
        10,
        'An encoded PowerShell launch may hide a script that needs review.',
        PROCESS_DATA,
        (
            'Confirm process events exist for an in-scope Windows host during the chosen dates.',
            'Run the matching query. Review the command line, account and parent for each candidate.',
            'Decode the encoded argument as UTF-16LE text in an approved offline tool. '
            'Do not run the script.',
            'Compare the script and parent with approved automation, then inspect child processes '
            'and network events on the same host and time.',
        ),
        ('Software deployment, management agents and approved administration scripts.',),
        (
            'Keep the original command, process tree, decoded text and nearby network events. '
            'Escalate unexplained script activity through your incident process.',
        ),
        'Encoding alone is not malicious. This checks common command-line flags, not all abbreviations, '
        'renamed hosts or PowerShell already running inside another process.',
        (
            PROCESS,
            CIM,
            'https://attack.mitre.org/techniques/T1059/001/',
            'https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/'
            'about/about_powershell_exe?view=powershell-7.4',
        ),
        QUERY_PAIRS['encoded-powershell'],
    ),
    HuntTemplate(
        'lsass-dump-command',
        'Investigate possible credential dump commands',
        ('T1003.001',),
        'credential-access',
        20,
        'A process may be trying to collect memory from the Windows credential service.',
        (*PROCESS_DATA, 'For confirmation, process-access events and file-creation events are useful.'),
        (
            'Search for the command-line candidates, keeping host, time, account and parent process.',
            'Resolve any target process ID at that time. '
            'The comsvcs candidate may target a different process.',
            'Look for process-access events and a new dump file in the same process tree and time range.',
            'Check whether a diagnostics or incident-response team approved the collection.',
        ),
        ('Authorized diagnostics, crash collection and incident-response work.',),
        (
            'Preserve the process timeline and file metadata. Handle any memory dump as sensitive evidence; '
            'have the response team assess credential exposure.',
        ),
        'A command does not prove a successful dump or credential theft. Numeric-ID ProcDump targeting, '
        'renamed tools and other dump methods are outside this starter.',
        (
            PROCESS,
            CIM,
            'https://attack.mitre.org/techniques/T1003/001/',
            'https://learn.microsoft.com/en-us/sysinternals/downloads/procdump',
        ),
        QUERY_PAIRS['lsass-dump-command'],
    ),
    HuntTemplate(
        'password-filter',
        'Review password-filter registration changes',
        ('T1556.002',),
        'persistence',
        25,
        'A new password-filter registration may cause an unapproved module to load during password changes.',
        REGISTRY_DATA,
        (
            'Find changes to the Lsa Notification Packages value on in-scope Windows systems.',
            'Compare the new list with the previous value and an approved baseline for that system role.',
            'Identify each added module and inspect its file path, signature, hash and installation history.',
            'Correlate the registry writer with software deployment records and later module-load events.',
        ),
        ('Approved password policy software and identity management agents.',),
        (
            'Preserve old and new values plus module metadata. Ask the identity and response teams to '
            'assess unapproved registration and possible credential exposure.',
        ),
        'The registry change does not prove the module loaded or captured a password. Missing previous '
        'values and module-load data limit what you can conclude.',
        (
            REGISTRY,
            CIM,
            'https://attack.mitre.org/techniques/T1556/002/',
            'https://learn.microsoft.com/en-us/windows/win32/secmgmt/installing-and-registering-a-password-filter-dll',
        ),
        QUERY_PAIRS['password-filter'],
    ),
    HuntTemplate(
        'scheduled-task',
        'Check new scheduled-task commands',
        ('T1053.005',),
        'persistence',
        30,
        'A new task may launch an unapproved command on a schedule or at sign-in.',
        (*PROCESS_DATA, 'Task Scheduler events and task definitions help confirm creation and execution.'),
        (
            'Search for task creation commands and record the task name, account and requested action.',
            'Inspect the task definition for its trigger, run-as identity, executable and arguments.',
            'Compare the action path and creation time with approved installers and change records.',
            'Find task execution events and the resulting process tree to establish whether it actually ran.',
        ),
        ('Application installers, update agents and scheduled administration.',),
        (
            'Keep the task definition, creator process and execution timeline. Escalate unapproved actions '
            'or unexpected privileged run-as accounts.',
        ),
        'A schtasks command may fail. This query does not cover tasks created through other APIs, '
        'management tools or PowerShell.',
        (
            PROCESS,
            CIM,
            'https://attack.mitre.org/techniques/T1053/005/',
            'https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/schtasks-create',
        ),
        QUERY_PAIRS['scheduled-task'],
    ),
    HuntTemplate(
        'run-key',
        'Review Run and RunOnce persistence',
        ('T1547.001',),
        'persistence',
        35,
        'A changed Run or RunOnce value may launch an unapproved program at sign-in.',
        REGISTRY_DATA,
        (
            'Search for Run and RunOnce value changes. Check which user or machine hive was changed.',
            'Resolve the full target path and arguments; inspect its signature, hash and creation time.',
            'Identify the registry writer and compare it with approved installation or update activity.',
            'Correlate the next sign-in with execution of that target on the same host.',
        ),
        ('Software installation, updater registration and approved startup tools.',),
        (
            'Keep the value, writer process and target file metadata. Escalate unknown targets or startup '
            'commands with unexplained network or script activity.',
        ),
        'This covers Run and RunOnce value writes, not startup-folder files or every autostart method. '
        'A value change alone does not establish later execution.',
        (
            REGISTRY,
            CIM,
            'https://attack.mitre.org/techniques/T1547/001/',
            'https://learn.microsoft.com/en-us/windows/win32/setupapi/run-and-runonce-registry-keys',
        ),
        QUERY_PAIRS['run-key'],
    ),
    HuntTemplate(
        'wmi-child-process',
        'Trace unusual WMI child processes',
        ('T1047',),
        'execution',
        40,
        'A management process may be launching a shell or script host outside approved management work.',
        (*PROCESS_DATA, 'Authentication and WMI activity logs help identify the request origin.'),
        (
            'Search for shell and script processes whose parent is wmiprvse.exe.',
            'Inspect the child command line, account, host and exact time; build its process tree.',
            'Correlate WMI activity and authentication events to identify the caller and source system.',
            'Compare the caller, command and schedule with your approved management tools.',
        ),
        ('Inventory agents, monitoring, configuration management and authorized remote administration.',),
        (
            'Keep the caller identity and process timeline. Pivot to nearby file and network events; '
            'escalate unexplained commands or a source system outside approved management paths.',
        ),
        'A WMI child process does not prove remote execution. Local requests and legitimate management '
        'produce the same parent; missing origin logs leave that question open.',
        (
            PROCESS,
            CIM,
            'https://attack.mitre.org/techniques/T1047/',
            'https://learn.microsoft.com/en-us/windows/win32/cimwin32prov/create-method-in-class-win32-process',
        ),
        QUERY_PAIRS['wmi-child-process'],
    ),
    HuntTemplate(
        'dll-user-path',
        'Check DLLs loaded from user or data folders',
        ('T1574.001',),
        'execution',
        50,
        'A program may load an unexpected DLL from a user or shared data folder.',
        (
            'Defender: DeviceImageLoadEvents with module and loading-process paths.',
            'Splunk exception: raw Sysmon event 7, XML channel and field extraction. '
            'Replace YOUR_SYSMON_INDEX and confirm the source name. Image-load collection must be enabled.',
            'Elastic and Security Onion: ECS library events with dll.path and the loading process fields. '
            'Confirm image-load logs are collected and mapped; process logs alone are not enough.',
        ),
        (
            'Confirm image-load events exist before searching; process events alone cannot show DLL loads.',
            'Review each module and its loading program. Check the actual folder permissions.',
            'Compare module and program signatures, hashes and install paths with a trusted baseline.',
            'Check nearby file creation and process launches to determine how the module reached that path.',
        ),
        (
            'Per-user applications, plug-ins, installers and programs that load modules '
            'from shared data folders.',
        ),
        (
            'Preserve the module and host-program metadata. Have the response team examine unexpected '
            'pairings and confirm whether library search order was abused.',
        ),
        'A path match does not prove it is writable or show side-loading. This query misses other '
        'paths and needs image-load logging; CIM has no Modules dataset in this example.',
        (IMAGE_LOAD, SYSMON, 'https://attack.mitre.org/techniques/T1574/001/'),
        QUERY_PAIRS['dll-user-path'],
    ),
    HuntTemplate(
        'archive-utility',
        'Review archive creation near suspicious activity',
        ('T1560.001',),
        'collection',
        60,
        'An archive utility may be gathering files for a later transfer.',
        (*PROCESS_DATA, 'File creation and network events help confirm the output and any later transfer.'),
        (
            'Search for archive-creation candidates on the systems in scope.',
            'Read the arguments to identify input files, output archive, account and parent process.',
            'Look for the archive on disk and compare its location and timing with approved work.',
            'Correlate later network or file-transfer activity by the same host, account and process tree.',
        ),
        ('Backups, support bundles, software packaging and normal user compression.',),
        (
            'Record the input scope and archive metadata. Escalate unexplained collection of sensitive '
            'files or a linked outbound transfer; the archive command alone is not exfiltration.',
        ),
        'The query covers makecab and common add commands. Other utilities, renamed programs, and '
        'options placed before the add command may be missed; makecab help or failed calls can match. '
        'Elastic and Security Onion archive patterns expect spaces between arguments, not tabs.',
        (
            PROCESS,
            CIM,
            'https://attack.mitre.org/techniques/T1560/001/',
            'https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/makecab',
        ),
        QUERY_PAIRS['archive-utility'],
    ),
)
