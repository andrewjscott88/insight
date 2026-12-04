"""Terms used in the read-only hunt examples and external tool workflows."""

HUNTING_GLOSSARY: tuple[tuple[str, str], ...] = (
    (
        'KQL',
        'Kusto Query Language is used by Microsoft Defender. Kibana also calls its own search '
        'language KQL. They are different languages; check the tool named on the example.',
    ),
    ('SPL', 'Search Processing Language. Splunk uses it to search logs and group results.'),
    ('EQL', 'Event Query Language. Elastic uses it to find events or sequences of events.'),
    (
        'OQL',
        'Onion Query Language. Security Onion uses Lucene search terms with added ways to '
        'group and show results.',
    ),
    ('ECS', 'Elastic Common Schema. Shared field names that help tools search logs from many sources.'),
    ('CIM', 'Common Information Model. Splunk uses shared field names to search logs from many sources.'),
    (
        'XDR',
        'Extended detection and response. Tools that join security events from devices, '
        'accounts and other sources to help teams review threats.',
    ),
    ('DLL', 'Dynamic-link library. A Windows file that holds code another program can load and use.'),
    (
        'LSASS',
        'Local Security Authority Subsystem Service. It helps Windows check who can sign in. '
        'It can hold secrets in memory. A hunt may check for tools that try to read those secrets.',
    ),
    (
        'WMI',
        'Windows Management Instrumentation. A Windows service used to manage devices. '
        'Both admins and attackers can use it to start programs.',
    ),
    (
        'Sysmon',
        'A Windows logging tool from Microsoft. It can record process starts, file changes '
        'and other events when those checks are set up.',
    ),
    (
        'PowerShell',
        'A shell and script language used to manage systems. A PowerShell event alone '
        'does not mean an attack took place.',
    ),
    ('UTF-16LE', 'A way to store text as bytes. Some PowerShell commands use it to encode script text.'),
    (
        'SOC',
        'Security operations center. A team that checks logs and responds to threats. '
        'In Security Onion, SOC also means Security Onion Console. This is the web page used to '
        'view logs, search for threats and open cases.',
    ),
    (
        'PCAP',
        'Packet capture. A file with network packets seen by a sensor. It only covers traffic '
        'the sensor could see and that was kept.',
    ),
    (
        'Zeek, Suricata',
        'Tools that inspect network traffic. Zeek makes logs of network activity. '
        'Suricata can make alerts and logs. Their data depends on what the sensor can see.',
    ),
    (
        'osquery',
        'A tool that reads the current state of a device with SQL queries. Live results '
        'are not a record of everything that happened in the past.',
    ),
    (
        'CyberChef',
        'A tool for decoding and working with data. Treat unknown scripts as text; '
        'do not run them just because they were decoded.',
    ),
)
