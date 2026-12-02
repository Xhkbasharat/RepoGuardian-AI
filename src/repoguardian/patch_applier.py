
import ast
import hashlib
import os
import tempfile
from pathlib import Path

from .models import PatchProposal


class PatchApplierError(Exception):
    """Raised when a proposed patch cannot be applied safely."""


def _sha256(content: bytes) -> str:
    return hashlib.sha256(content).hexdigest()


def _create_backup(source: Path, original_bytes: bytes) -> Path:
    """Create a unique backup without overwriting an existing file."""

    index = 0

    while True:
        if index == 0:
            backup_name = f"{source.name}.repoguardian.bak"
        else:
            backup_name = (
                f"{source.name}.repoguardian.{index}.bak"
            )

        backup = source.with_name(backup_name)

        try:
            descriptor = os.open(
                backup,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                0o600,
            )
            break
        except FileExistsError:
            index += 1
        except OSError as error:
            raise PatchApplierError(
                f"Could not create backup: {error}"
            ) from error

    try:
        with os.fdopen(descriptor, "wb") as backup_file:
            backup_file.write(original_bytes)
            backup_file.flush()
            os.fsync(backup_file.fileno())
    except OSError as error:
        try:
            backup.unlink(missing_ok=True)
        except OSError:
            pass

        raise PatchApplierError(
            f"Could not write backup: {error}"
        ) from error

    return backup


def _write_atomic(source: Path, content: bytes, mode: int) -> None:
    """Write bytes to a temporary file and atomically replace the target."""

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{source.name}.",
        suffix=".tmp",
        dir=str(source.parent),
    )
    temporary_path = Path(temporary_name)

    try:
        os.fchmod(descriptor, mode)

        with os.fdopen(descriptor, "wb") as temporary_file:
            temporary_file.write(content)
            temporary_file.flush()
            os.fsync(temporary_file.fileno())

        os.replace(temporary_path, source)

    finally:
        if temporary_path.exists():
            temporary_path.unlink(missing_ok=True)


def apply_patch(
    proposal: PatchProposal,
    approval: str,
) -> Path:
    """Apply an exact approved proposal after validation and backup."""

    if approval != "APPLY":
        raise PatchApplierError(
            "Explicit approval is required. Type APPLY exactly."
        )

    source = Path(proposal.path)

    if source.suffix != ".py":
        raise PatchApplierError(
            "Patch target must be a Python file."
        )

    try:
        original_bytes = source.read_bytes()
        original_text = original_bytes.decode("utf-8")
        original_mode = source.stat().st_mode & 0o777
    except (OSError, UnicodeError) as error:
        raise PatchApplierError(
            f"Could not read source file: {error}"
        ) from error

    if _sha256(original_bytes) != proposal.original_hash:
        raise PatchApplierError(
            "Source file changed after the proposal was generated."
        )

    if original_text != proposal.original_text:
        raise PatchApplierError(
            "Original source content does not match the proposal."
        )

    try:
        proposed_bytes = proposal.proposed_text.encode("utf-8")
        ast.parse(
            proposal.proposed_text,
            filename=str(source),
        )
    except (UnicodeError, SyntaxError) as error:
        raise PatchApplierError(
            f"Proposed code failed Python syntax validation: {error}"
        ) from error

    backup = _create_backup(source, original_bytes)

    try:
        # Recheck immediately before replacing the source.
        if _sha256(source.read_bytes()) != proposal.original_hash:
            raise PatchApplierError(
                "Source file changed before patch application."
            )

        _write_atomic(source, proposed_bytes, original_mode)

        applied_bytes = source.read_bytes()

        if applied_bytes != proposed_bytes:
            raise PatchApplierError(
                "Applied file does not match the approved proposal."
            )

        ast.parse(
            applied_bytes.decode("utf-8"),
            filename=str(source),
        )

        return backup

    except Exception as error:
        try:
            current_bytes = source.read_bytes()

            if current_bytes != original_bytes:
                _write_atomic(
                    source,
                    original_bytes,
                    original_mode,
                )

        except OSError as rollback_error:
            raise PatchApplierError(
                f"Patch application failed: {error}. "
                f"Rollback also failed: {rollback_error}. "
                f"Original backup is preserved at {backup}."
            ) from rollback_error

        if isinstance(error, PatchApplierError):
            raise

        raise PatchApplierError(
            f"Patch application failed; original file restored: {error}"
        ) from error
