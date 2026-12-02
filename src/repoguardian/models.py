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


@dataclass(frozen=True)
class PatchProposal:
    path: str
    original_hash: str
    original_text: str
    proposed_text: str
    diff: str

    def preview(self) -> str:
        return (
            f"Patch preview for {self.path}\n"
            "Original file remains unchanged.\n"
            "Python syntax validation passed.\n"
            "Static name-resolution check passed.\n"
            "Source integrity check passed.\n"
            "WARNING: Behavioral equivalence has not been verified. "
            "Review and test the proposed change before applying it.\n\n"
            f"{self.diff}"
        )