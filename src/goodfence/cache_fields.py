"""Closed GFB1 field layouts for portable engine operations."""

# Each layout has implicit line, offset and trailing flag fields.
_FIELDS = {
    "wg-provider": ("decl", "s", 0x01),
    "wg-item": ("decl", "s", 0x41),
    "cs-ns": ("decl", "s", 0x81),
    "cs-type": ("decl", "s", 0x81),
    "wesl-import": ("layer", "sso", 0x73),
    "wesl-use": ("layer", "sso", 0x03),
    "oil-import": ("layer", "sso", 0x23),
    "hlsl-include": ("layer", "sod", 0x03),
    "gd-include": ("layer", "sod", 0x03),
    "cs-import": ("layer", "sos", 0x8F),
    "cs-static": ("layer", "sos", 0x8F),
    "cs-alias": ("layer", "sos", 0x8F),
    "cs-qualified": ("layer", "sos", 0x8B),
}


def _require(ok):
    if not ok:
        raise ValueError("invalid GFB1 engine operation")


def validate_fields(tag, args, lines, size, section) -> None:
    _require(type(tag) is str and tag in _FIELDS)
    expected, layout, mask = _FIELDS[tag]
    _require(type(section) is str and section == expected)
    _require(type(args) in (list, tuple) and len(args) == len(layout) + 3)
    line, offset, *values, flags = args
    _require(type(lines) is int and type(size) is int)
    _require(type(line) is int and 1 <= line <= min(lines, 0xFFFFFFFF))
    _require(type(offset) is int and line - 1 <= offset < size and offset <= 0xFFFFFFFF)
    _require(type(flags) is int and flags >= 0 and not flags & ~mask)
    _require(not flags & 0x80 or flags & 1)
    for field, value in zip(layout, values):
        if field == "o" and value is None:
            continue
        _require(type(value) is str and 0 < len(value) <= 8192 and len(value.encode()) <= 8192)
        if field == "d":
            _require(value in ("quote", "angle", "none"))
    if layout == "sso" and (flags & 0x20 or tag == "wesl-use"):
        _require(values[2] is None)
    if layout == "sod":
        computed = values[1] is None
        _require(computed == (values[2] == "none") == bool(flags & 2))
