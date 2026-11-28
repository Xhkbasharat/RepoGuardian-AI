from dataclasses import asdict, dataclass


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    message: str
    path: str
    line: int
    recommendation: str

    def to_dict(self):
        return asdict(self)
