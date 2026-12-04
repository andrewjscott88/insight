"""Original static ECS searches for Elastic EQL and Security Onion 2.4 Hunt.

Select the last seven days and a small result limit in the search tool. These need
endpoint process, registry and library events; network-only data is insufficient.
Lucene regular expressions match entire keyword values and have no PCRE flags or
anchors. Explicit letter classes keep Hunt searches independent of case normalizers.
No query is executed here, and no intelligence is interpolated into these examples.
"""

from textwrap import dedent

from .hunt_guide import GuideQuery

EQL_SYNTAX = 'https://www.elastic.co/docs/reference/query-languages/eql/eql-syntax'
LUCENE_SYNTAX = 'https://www.elastic.co/docs/reference/query-languages/query-dsl/regexp-syntax'
ECS_PROCESS = 'https://www.elastic.co/docs/reference/ecs/ecs-process'
ECS_REGISTRY = 'https://www.elastic.co/docs/reference/ecs/ecs-registry'
ECS_DLL = 'https://www.elastic.co/docs/reference/ecs/ecs-dll'
ONION_HUNT = 'https://docs.securityonion.net/en/2.4/hunt.html'
ONION_OQL = 'https://docs.securityonion.net/en/2.4/dashboards.html#oql'


def _case(text: str) -> str:
    """Case-independent ASCII literal for Lucene regex; catalog constants only."""
    return ''.join(
        f'[{char.upper()}{char.lower()}]' if char.isalpha() else r'\.' if char == '.' else char
        for char in text
    )


def _names(field: str, names: tuple[str, ...]) -> str:
    return field + ':(\n    ' + '\n    OR '.join(f'/{_case(name)}/' for name in names) + '\n  )'


def _pair(category: str, eql: str, onion: str) -> tuple[GuideQuery, ...]:
    eql_prefix = f'{category} where '
    onion_prefix = f'event.category:{category}\n'
    if category == 'process':
        eql_prefix += 'event.type == "start" and\n  '
        onion_prefix += 'AND event.type:start\n'
    elif category == 'registry':
        eql_prefix += 'event.type == "change" and\n  '
        onion_prefix += 'AND event.type:change\n'
    return (
        GuideQuery('Elastic EQL - ECS', 'elastic-eql', eql_prefix + dedent(eql).strip()),
        GuideQuery(
            'Security Onion Hunt - OQL',
            'security-onion',
            onion_prefix + 'AND (\n' + dedent(onion).strip() + '\n)\n| sortby @timestamp',
        ),
    )


_RUN_SOFTWARE = rf'registry.key:/([^\\]+\\)*{_case("software")}\\.*/'
_RUN_VENDOR = rf'registry.key:/.*\\{_case("microsoft")}\\[^\\]+\\[^\\]+\\[^\\]+/'
_RUN_WINDOWS = rf'registry.key:/.*\\{_case("windows")}\\[^\\]+\\[^\\]+/'
_RUN_VERSION = rf'registry.key:/.*\\{_case("currentversion")}\\[^\\]+/'
_RUN_VALUE = rf'registry.key:/.*\\{_case("run")}({_case("once")})?/'
# Lucene matches the full term. Each anchored suffix constrains the same key;
# together these require Microsoft\Windows\CurrentVersion\Run or RunOnce.
_RUN_ONION = '\nAND '.join((_RUN_SOFTWARE, _RUN_VENDOR, _RUN_WINDOWS, _RUN_VERSION, _RUN_VALUE))
_ARCHIVE_COMMAND = r' *(\"[^\"]+\"|[^\" ]+) +[aA]( +.*)?'
_ARCHIVE_QUOTED = r' *\"[^\"]+\" +[aA]( +.*)?'
_ARCHIVE_BARE = r' *[^\" ]+ +[aA]( +.*)?'
_ARCHIVERS = ('7z.exe', '7za.exe', '7zr.exe', 'rar.exe', 'winrar.exe')

QUERY_PAIRS: dict[str, tuple[GuideQuery, ...]] = {
    'encoded-powershell': _pair(
        'process',
        """process.name : ("powershell.exe", "pwsh.exe")
  and process.args : ("-e", "-ec", "-enc", "-encodedcommand")""",
        _names('process.name', ('powershell.exe', 'pwsh.exe'))
        + '\nAND '
        + _names('process.args', ('-e', '-ec', '-enc', '-encodedcommand')),
    ),
    'wmi-child-process': _pair(
        'process',
        """process.parent.name : "wmiprvse.exe"
  and process.name : ("cmd.exe", "powershell.exe", "pwsh.exe",
    "wscript.exe", "cscript.exe", "rundll32.exe")""",
        f'process.parent.name:/{_case("wmiprvse.exe")}/\nAND '
        + _names(
            'process.name',
            ('cmd.exe', 'powershell.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'rundll32.exe'),
        ),
    ),
    'lsass-dump-command': _pair(
        'process',
        """((process.name : ("procdump.exe", "procdump64.exe", "procdump64a.exe")
    and process.command_line : "*lsass*")
  or (process.name : "rundll32.exe"
    and process.command_line : "*comsvcs*"
    and process.command_line : "*minidump*"))""",
        '('
        + _names('process.name', ('procdump.exe', 'procdump64.exe', 'procdump64a.exe'))
        + f'\n  AND process.command_line:/.*{_case("lsass")}.*/)\n'
        + f'OR (process.name:/{_case("rundll32.exe")}/\n'
        + f'  AND process.command_line:/.*{_case("comsvcs")}.*/\n'
        + f'  AND process.command_line:/.*{_case("minidump")}.*/)',
    ),
    'scheduled-task': _pair(
        'process',
        '''process.name : "schtasks.exe"
  and process.args : "/create"''',
        f'process.name:/{_case("schtasks.exe")}/\n' + rf'AND process.args:/\/{_case("create")}/',
    ),
    'run-key': _pair(
        'registry',
        r'''registry.key regex~
    """(.+\\)?software\\(.*\\)?microsoft\\windows\\currentversion\\run(once)?"""''',
        _RUN_ONION,
    ),
    'password-filter': _pair(
        'registry',
        r'''registry.key regex~ """system\\[^\\]+\\control\\lsa"""
  and registry.value : "Notification Packages"''',
        rf'registry.key:/{_case("system")}\\[^\\]+\\{_case("control")}\\{_case("lsa")}/'
        + '\nAND '
        + _names('registry.value', ('notification packages',)),
    ),
    'dll-user-path': _pair(
        'library',
        r'''dll.path : ("""*\Users\*.dll""", """*\ProgramData\*.dll""",
    """*\Windows\Temp\*.dll""")''',
        'dll.path:(\n'
        + rf'    /.*\\{_case("users")}\\.*\.{_case("dll")}/'
        + '\n'
        + rf'    OR /.*\\{_case("programdata")}\\.*\.{_case("dll")}/'
        + '\n'
        + rf'    OR /.*\\{_case("windows")}\\{_case("temp")}\\.*\.{_case("dll")}/'
        + '\n  )',
    ),
    'archive-utility': _pair(
        'process',
        '((process.name : "makecab.exe")\n'
        '  or (process.name : ("7z.exe", "7za.exe", "7zr.exe", "rar.exe", "winrar.exe")\n'
        f'    and process.command_line regex~ """{_ARCHIVE_COMMAND}"""))',
        f'(process.name:/{_case("makecab.exe")}/\nOR ('
        + _names('process.name', _ARCHIVERS)
        + f'\n  AND process.command_line:(/{_ARCHIVE_QUOTED}/\n'
        + f'    OR /{_ARCHIVE_BARE}/)))',
    ),
}
