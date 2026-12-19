"""Ecosystems and their version syntax and order.

parse_version(ecosystem, text) returns a Version: it keeps the text as written
and orders (and equals) by a key computed from the ecosystem's rules.
"""
import re

from .errors import invalid

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
MAX_VERSION_LENGTH = 64
NUM = r"(?:0|[1-9][0-9]{0,8})"

PLAIN_RE = re.compile(r"(%s)\.(%s)\.(%s)" % (NUM, NUM, NUM))
IDENT = r"[0-9A-Za-z-]+"
WREN_RE = re.compile(r"(%s)\.(%s)\.(%s)(?:-(%s(?:\.%s)*))?(?:\+(%s(?:\.%s)*))?"
                     % (NUM, NUM, NUM, IDENT, IDENT, IDENT, IDENT))
HERON_RE = re.compile(r"(?:(%s)!)?(%s(?:\.%s){0,4})(?:(a|b|rc)(%s)|\.(post|dev)(%s))?"
                      % (NUM, NUM, NUM, NUM, NUM))
CRANE_RE = re.compile(r"(?:([0-9]+):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
CRANE_PAIR_RE = re.compile(r"([^0-9]*)([0-9]*)")
SUFFIX_RANK = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
CRANE_PAD_LENGTH = 40
CRANE_PAD = ((0,), 0)


class Version:
    def __init__(self, text, key):
        self.text = text
        self.key = key
        self._hash = hash(key)
        self.requires = ()        # [(package name, (introduced, fixed))], set on releases
        self.requires_view = []   # the same, as the API shows it

    def __eq__(self, other):
        return self.key == other.key

    def __lt__(self, other):
        return self.key < other.key

    def __le__(self, other):
        return self.key <= other.key

    def __gt__(self, other):
        return self.key > other.key

    def __ge__(self, other):
        return self.key >= other.key

    def __hash__(self):
        return self._hash


def _plain_key(text):
    match = PLAIN_RE.fullmatch(text)
    return tuple(int(part) for part in match.groups()) if match else None


def _wren_key(text):
    match = WREN_RE.fullmatch(text)
    if not match:
        return None
    major, minor, patch, pre, _build = match.groups()
    if pre is None:
        return (int(major), int(minor), int(patch), (1,))
    idents = []
    for ident in pre.split("."):
        if ident.isdigit():
            if not re.fullmatch(NUM, ident):
                return None
            idents.append((1, int(ident), ""))
        else:
            idents.append((0, 0, ident))
    return (int(major), int(minor), int(patch), (0, tuple(idents)))


def _heron_key(text):
    match = HERON_RE.fullmatch(text)
    if not match:
        return None
    epoch, release, pre_kind, pre_num, dot_kind, dot_num = match.groups()
    numbers = [int(part) for part in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    kind = pre_kind or dot_kind
    number = int(pre_num if pre_kind else dot_num) if kind else 0
    return (int(epoch or 0), tuple(numbers), SUFFIX_RANK[kind], number)


def _crane_char_key(char):
    if char == "~":
        return -1
    if char == ".":
        return 200
    if char == "+":
        return 201
    return ord(char)


def _crane_part_key(part):
    pairs = []
    for non_digits, digits in CRANE_PAIR_RE.findall(part):
        if non_digits == "" and digits == "":
            continue
        if len(digits) > 9:
            return None
        pairs.append((tuple(_crane_char_key(c) for c in non_digits) + (0,), int(digits or 0)))
    if len(pairs) > CRANE_PAD_LENGTH:
        return None
    return tuple(pairs) + (CRANE_PAD,) * (CRANE_PAD_LENGTH - len(pairs))


def _crane_key(text):
    match = CRANE_RE.fullmatch(text)
    if not match:
        return None
    epoch, upstream, revision = match.groups()
    if epoch is not None and not re.fullmatch(NUM, epoch):
        return None
    upstream_key = _crane_part_key(upstream)
    revision_key = _crane_part_key(revision or "0")
    if upstream_key is None or revision_key is None:
        return None
    return (int(epoch or 0), upstream_key, revision_key)


KEY_FUNCTIONS = {"plain": _plain_key, "wren": _wren_key, "heron": _heron_key, "crane": _crane_key}


def parse_version(ecosystem, text, name="version"):
    if not isinstance(text, str) or len(text) > MAX_VERSION_LENGTH:
        raise invalid("%s is not a valid %s version" % (name, ecosystem))
    key = KEY_FUNCTIONS[ecosystem](text)
    if key is None:
        raise invalid("%s is not a valid %s version" % (name, ecosystem))
    return Version(text, key)
