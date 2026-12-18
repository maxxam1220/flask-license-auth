"""Fixed equipment and check items from the three approved pest inspection sheets."""
from typing import NamedTuple


KINDS = {"box": "捕鼠盒", "lamp": "捕蟲燈", "bait": "鼠餌站"}
_BOX_QUESTIONS = ("外觀良好", "整體完整", "盒內清潔", "更換黏鼠板或更換補充鼠餌")
QUESTIONS_BY_KIND = {
    "box": _BOX_QUESTIONS,
    "lamp": ("外觀良好", "整體完整", "清潔", "更換黏蚊紙"),
    "bait": _BOX_QUESTIONS,
}


class PestPoint(NamedTuple):
    kind: str
    code: str
    location: str

    @property
    def label(self):
        return KINDS[self.kind]


# Each entry is (equipment code prefix, printed location, last sequential number).
# The workbook uses B1 and B1F as distinct location labels for the two check cards.
_GROUPS = {
    "box": (("1F", "1F", 14), ("2F", "2F", 14), ("3F", "3F", 12),
            ("4F", "4F", 8), ("B1F", "B1", 2), ("4MF", "4MF", 1)),
    "lamp": (("1F", "1F", 9), ("2F", "2F", 6), ("3F", "3F", 4),
             ("4F", "4F", 2), ("B1F", "B1F", 2), ("4MF", "4MF", 1)),
    "bait": (("1F", "1F", 33),),
}

POINTS = {}
for kind, groups in _GROUPS.items():
    for prefix, location, last in groups:
        for number in range(1, last + 1):
            code = f"{prefix}-{number:02d}"
            POINTS[kind, code] = PestPoint(kind, code, location)
