"""Closed-subset syntax and field checks for reviewed hunt queries (R21, ADR 0087).

These are Insight's own checkers, not the vendors' parsers. Each accepts only the constructs the packaged
templates use and fails closed on anything else, so an unfamiliar construct can never earn a tier. A pass
means: the text tokenizes, brackets balance, every command is in the allowed subset, every regular expression
compiles, and every field exists in the pinned schema profile. It says nothing about results on real data.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

#: Bumped whenever a checker's accepted subset or rules change; part of every evidence hash.
CHECKER_VERSION = 'insight-query-check-1'


@dataclass(frozen=True, slots=True)
class Token:
    kind: str  # ident, string, regex, number, op, pipe, lparen, rparen, comma
    value: str


@dataclass(slots=True)
class CheckResult:
    problems: list[str] = field(default_factory=list)
    fields: set[str] = field(default_factory=set)

    def fail(self, message: str) -> None:
        if message not in self.problems:
            self.problems.append(message)


class _Lexer:
    def __init__(self, patterns: list[tuple[str, str]]) -> None:
        self.regex = re.compile('|'.join(f'(?P<{name}>{pattern})' for name, pattern in patterns))

    def tokens(self, text: str, result: CheckResult) -> list[Token]:
        tokens: list[Token] = []
        position = 0
        while position < len(text):
            match = self.regex.match(text, position)
            if not match or match.end() == position:
                result.fail(f'unrecognized text at offset {position}: {text[position : position + 12]!r}')
                return []
            kind = match.lastgroup or ''
            if kind != 'space':
                tokens.append(Token(kind, match.group()))
            position = match.end()
        depth = 0
        for token in tokens:
            depth += {'lparen': 1, 'rparen': -1}.get(token.kind, 0)
            if depth < 0:
                result.fail('unbalanced parentheses')
                return []
        if depth:
            result.fail('unbalanced parentheses')
            return []
        return tokens


def _segments(tokens: list[Token]) -> list[list[Token]]:
    segments: list[list[Token]] = [[]]
    for token in tokens:
        if token.kind == 'pipe':
            segments.append([])
        else:
            segments[-1].append(token)
    return segments


def _compile(pattern: str, language: str, result: CheckResult) -> None:
    try:
        re.compile(pattern)
    except re.error as exc:
        result.fail(f'{language} regular expression does not compile: {exc}')


def _unquote(value: str) -> str:
    if value.startswith('@"'):
        return value[2:-1].replace('""', '"')
    if value.startswith('"""'):
        return value[3:-3]
    return re.sub(r'\\(.)', r'\1', value[1:-1], flags=re.S)


_SPACE = ('space', r'\s+')
_KQL = _Lexer([
    _SPACE, ('string', r'@"(?:[^"]|"")*"|"(?:[^"\\\n]|\\.)*"'), ('number', r'\d+(?:\.\d+)?[a-z]*'),
    ('op', r'=~|!~|==|!=|>=|<=|[<>=]'), ('ident', r'[A-Za-z_][A-Za-z0-9_]*~?'),
    ('pipe', r'\|'), ('lparen', r'\('), ('rparen', r'\)'), ('comma', r','),
])  # fmt: skip
_KQL_KEYWORDS = {
    'and', 'or', 'not', 'in', 'in~', 'contains', 'has', 'endswith', 'startswith', 'matches', 'regex',
    'by', 'asc', 'desc', 'true', 'false',
}  # fmt: skip
_KQL_COMMANDS = {'where', 'project', 'top', 'take', 'sort', 'order'}
_KQL_FUNCTIONS = {'ago', 'now', 'tolower', 'toupper', 'isempty', 'isnotempty'}


def check_kql(text: str, profile: dict[str, Any]) -> CheckResult:
    result = CheckResult()
    segments = _segments(_KQL.tokens(text, result))
    if result.problems:
        return result
    source = segments[0]
    columns = profile['tables'].get(source[0].value) if len(source) == 1 else None
    if columns is None:
        result.fail('KQL must start with one table from the schema profile')
        return result
    for segment in segments[1:]:
        if not segment or segment[0].value not in _KQL_COMMANDS:
            result.fail(f'KQL command outside the checked subset: {segment[0].value if segment else "empty"}')
            continue
        for index, token in enumerate(segment[1:], start=1):
            following = segment[index + 1] if index + 1 < len(segment) else None
            if token.kind == 'string' and segment[index - 1].value == 'regex':
                _compile(_unquote(token.value), 'KQL', result)
            if token.kind != 'ident' or token.value in _KQL_KEYWORDS:
                continue
            if following and following.kind == 'lparen':
                if token.value not in _KQL_FUNCTIONS:
                    result.fail(f'KQL function outside the checked subset: {token.value}')
                continue
            result.fields.add(token.value)
            if token.value not in columns:
                result.fail(f'{token.value} is not a column of {source[0].value}')
    return result


_SPL = _Lexer([
    _SPACE, ('string', r'"(?:[^"\\\n]|\\.)*"'), ('number', r'-?\d+[a-z]*(?![A-Za-z_.])'),
    ('op', r'!=|[=<>+-]'), ('ident', r'[A-Za-z_*][A-Za-z0-9_.*]*'),
    ('pipe', r'\|'), ('lparen', r'\('), ('rparen', r'\)'), ('comma', r','),
])  # fmt: skip
_SPL_KEYWORDS = {'AND', 'OR', 'NOT', 'IN', 'as', 'AS', 'by', 'BY', 'from', 'where', 'true', 'false', 'now'}
_SPL_ARGUMENTS = {
    'summariesonly',
    'fillnull_value',
    'allow_old_summaries',
    'earliest',
    'latest',
    'timeformat',
}
_SPL_FUNCTIONS = {
    'in',
    'lower',
    'upper',
    'match',
    'like',
    'isnull',
    'isnotnull',
    'len',
    'ctime',
    'min',
    'max',
}
_SPL_COMMANDS = {'rename', 'where', 'sort', 'convert', 'table'}


def check_spl(text: str, profile: dict[str, Any]) -> CheckResult:
    result = CheckResult()
    tokens = _SPL.tokens(text, result)
    if result.problems:
        return result
    segments = _segments(tokens)
    known: set[str] = set(profile.get('builtin', ())) | set(profile.get('fields', ()))
    node = ''
    if tokens and tokens[0].kind == 'pipe':
        segments = segments[1:]
        head = segments[0]
        if not head or head[0].value != 'tstats' or profile['kind'] != 'datamodels':
            result.fail('A leading pipe must start a tstats search over a CIM data model')
            return result
        model = next((head[i + 2].value for i, t in enumerate(head[:-2]) if t.value == 'datamodel'), '')
        dataset = profile['datasets'].get(model)
        if dataset is None:
            result.fail(f'Data model outside the schema profile: {model or "missing"}')
            return result
        node = model.split('.')[-1]
        known |= {f'{node}.{name}' for name in dataset}
    elif profile['kind'] != 'fields':
        result.fail('A raw search needs a field-list schema profile')
        return result
    for position, segment in enumerate(segments):
        command = segment[0].value if segment else ''
        body = segment[1:] if (position or node) else segment
        if position and command not in _SPL_COMMANDS:
            result.fail(f'SPL command outside the checked subset: {command or "empty"}')
            continue
        if command == 'rename' and node and [t.value for t in body] == [f'{node}.*', 'AS', '*']:
            known |= {name.split('.', 1)[1] for name in known if name.startswith(node + '.')}
            continue
        _spl_fields(body, known, result)
    return result


def _spl_fields(body: list[Token], known: set[str], result: CheckResult) -> None:
    for index, token in enumerate(body):
        previous = body[index - 1] if index else None
        following = body[index + 1] if index + 1 < len(body) else None
        call = [t.value for t in body[index - 4 : index]] if index >= 4 else []
        if token.kind == 'string' and call[:2] == ['match', '('] and call[3:] == [',']:
            _compile(_unquote(token.value), 'SPL', result)
        if token.kind != 'ident' or token.value in _SPL_KEYWORDS:
            continue
        if previous and previous.value in {'as', 'AS'}:
            known.add(token.value)
        elif following and following.kind == 'lparen':
            if token.value not in _SPL_FUNCTIONS:
                result.fail(f'SPL function outside the checked subset: {token.value}')
        elif previous and previous.value == '=':
            continue  # a literal value such as summariesonly=false or index=YOUR_SYSMON_INDEX
        elif token.value in _SPL_ARGUMENTS or token.value in {'count', 'datamodel', 'tstats'}:
            continue
        else:
            result.fields.add(token.value)
            if token.value not in known:
                result.fail(f'{token.value} is not a field in the schema profile')


_EQL = _Lexer([
    _SPACE, ('string', r'"""(?:(?!""").)*"""|"(?:[^"\\\n]|\\.)*"'), ('op', r'regex~|like~|==|!=|[:<>]'),
    ('ident', r'[A-Za-z_@][A-Za-z0-9_.@]*'), ('lparen', r'\('), ('rparen', r'\)'), ('comma', r','),
])  # fmt: skip
_EQL_KEYWORDS = {'and', 'or', 'not', 'where', 'in', 'true', 'false', 'null'}


def check_eql(text: str, profile: dict[str, Any]) -> CheckResult:
    result = CheckResult()
    tokens = _EQL.tokens(text, result)
    if result.problems:
        return result
    allowed = profile['allowed_values']
    if len(tokens) < 3 or tokens[1].value != 'where' or tokens[0].value not in allowed['event.category']:
        result.fail('EQL must start with "<ECS event category> where"')
        return result
    fields = set(profile['fields'])
    for index, token in enumerate(tokens[2:], start=2):
        previous = tokens[index - 1]
        if token.kind == 'string' and previous.value == 'regex~':
            _compile(_unquote(token.value), 'EQL', result)
        name = tokens[index - 2].value
        if token.kind == 'string' and previous.kind == 'op' and name in allowed:
            value = _unquote(token.value)
            if value not in allowed[name]:
                result.fail(f'{value} is not an allowed {name} value')
        if token.kind == 'ident' and token.value not in _EQL_KEYWORDS:
            result.fields.add(token.value)
            if token.value not in fields:
                result.fail(f'{token.value} is not an ECS field')
    return result


_OQL = _Lexer([
    _SPACE, ('regex', r'/(?:[^/\\\n]|\\.)*/'), ('string', r'"(?:[^"\\\n]|\\.)*"'),
    ('ident', r'[A-Za-z0-9_@*][A-Za-z0-9_@.*-]*'), ('op', r':'),
    ('pipe', r'\|'), ('lparen', r'\('), ('rparen', r'\)'),
])  # fmt: skip
_OQL_COMMANDS = {'sortby', 'groupby'}


def check_oql(text: str, profile: dict[str, Any]) -> CheckResult:
    result = CheckResult()
    segments = _segments(_OQL.tokens(text, result))
    if result.problems:
        return result
    fields, allowed = set(profile['fields']), profile['allowed_values']
    query = segments[0]
    for index, token in enumerate(query):
        following = query[index + 1] if index + 1 < len(query) else None
        if token.kind == 'regex':
            _compile(token.value[1:-1].replace('\\/', '/'), 'Lucene', result)
        if token.kind != 'ident' or token.value in {'AND', 'OR', 'NOT'}:
            continue
        if following and following.value == ':':
            result.fields.add(token.value)
            if token.value not in fields:
                result.fail(f'{token.value} is not an ECS field')
            value = query[index + 2] if index + 2 < len(query) else None
            permitted = allowed.get(token.value)
            if permitted is not None and value and value.kind == 'ident' and value.value not in permitted:
                result.fail(f'{value.value} is not an allowed {token.value} value')
        elif not (index >= 2 and query[index - 1].value == ':'):
            result.fail(f'Lucene term without a field: {token.value}')
    for segment in segments[1:]:
        if len(segment) < 2 or segment[0].value not in _OQL_COMMANDS:
            result.fail('OQL pipe command outside the checked subset')
            continue
        for token in segment[1:]:
            result.fields.add(token.value)
            if token.value not in fields:
                result.fail(f'{token.value} is not an ECS field')
    return result


CHECKERS = {'kql': check_kql, 'spl': check_spl, 'elastic-eql': check_eql, 'security-onion': check_oql}
