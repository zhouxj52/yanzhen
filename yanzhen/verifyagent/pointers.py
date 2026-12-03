"""Strict RFC 6901 evaluation, shared by probes and observation tools."""
from __future__ import annotations

import re


def json_pointer(value, pointer: str):
    if not isinstance(pointer, str) or (pointer and not pointer.startswith('/')):
        raise ValueError('JSON Pointer must be empty or start with /')
    if re.search(r'~(?![01])', pointer):
        raise ValueError('JSON Pointer contains an invalid escape')
    for token in pointer.split('/')[1:] if pointer else []:
        token = token.replace('~1', '/').replace('~0', '~')
        if isinstance(value, dict):
            if token not in value:
                raise ValueError('JSON Pointer object field does not exist')
            value = value[token]
        elif isinstance(value, list):
            if not re.fullmatch(r'0|[1-9][0-9]*', token):
                raise ValueError('JSON Pointer array index must be unsigned without leading zeros')
            # Check length before int(): reject huge indices without large-int work.
            if not value or len(token) > len(str(len(value)-1)) or int(token) >= len(value):
                raise ValueError('JSON Pointer array index is out of bounds')
            value = value[int(token)]
        else:
            raise ValueError('JSON Pointer cannot descend into a scalar value')
    return value
