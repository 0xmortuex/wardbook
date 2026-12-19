"""Manual checkpoint custody on a separately controlled verifier."""
import os
from pathlib import Path
import re
import subprocess
import tempfile

from . import journal
from .codec import Invalid, canonical, parse, publish, sha, sync_dir, utc_now
from .config import SIGNATURE_SECONDS, signature, ssh_keygen


def anchor(root, store, key, signers):
    root, store = root.resolve(), store.resolve()
    if root.is_relative_to(store) or store.is_relative_to(root):
        raise Invalid("receipt store must be separate from journal")
    exe = ssh_keygen()
    store.mkdir(mode=0o700, parents=True, exist_ok=True)
    (store / "writer.lock").touch(exist_ok=True)
    with journal.writer(store):
        previous = previous_raw = None
        for number, directory in enumerate(sorted(store.glob("*.receipt")), 1):
            if directory.name != f"{number:012}.receipt" or directory.is_symlink():
                raise Invalid("missing or unexpected retained receipt")
            path = directory / "checkpoint.json"
            raw = path.read_bytes()
            signature(raw, str(path) + ".sig", signers, "wardbook-checkpoint-v1")
            doc = parse(raw)
            predecessor = sha(previous_raw) if previous_raw is not None else None
            if not isinstance(doc, dict) or doc.get("type") != "checkpoint-v1" or doc.get("previous") != predecessor:
                raise Invalid("broken checkpoint succession")
            seq = doc.get("sequence")
            if not isinstance(seq, str) or not re.fullmatch(r"[1-9][0-9]{0,19}", seq):
                raise Invalid("invalid checkpoint sequence")
            if previous and (int(seq) <= int(previous["sequence"]) or
                             any(doc.get(k) != previous.get(k) for k in ("installation", "stream"))):
                raise Invalid("retained receipt changed stream or sequence regressed")
            previous, previous_raw = doc, raw
        state = journal.inspect(root, checkpoint=previous)
        if not state.sequence:
            raise Invalid("cannot anchor an empty journal")
        if previous and str(state.sequence) == previous["sequence"]:
            return {"status": "already anchored", "receipt": str(path), "sequence": previous["sequence"]}
        checkpoint = {**state.identity, "type": "checkpoint-v1", "sequence": str(state.sequence),
                      "segments": state.segments,
                      "digest": state.digest.hex(), "time": utc_now(),
                      "previous": sha(previous_raw) if previous_raw is not None else None}
        # One rename makes the candidate and detached signature visible together.
        stage = Path(tempfile.mkdtemp(prefix="unsigned-", dir=store))
        try:
            path = stage / "checkpoint.json"
            raw = canonical(checkpoint) + b"\n"
            path.write_bytes(raw)
            signed = subprocess.run([exe, "-Y", "sign", "-f", str(key.resolve()), "-n",
                                     "wardbook-checkpoint-v1", str(path)],
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=SIGNATURE_SECONDS)
            if signed.returncode:
                raise Invalid("checkpoint signing failed")
            signature(raw, str(path) + ".sig", signers, "wardbook-checkpoint-v1")
            for item in (path, stage / "checkpoint.json.sig"):
                with item.open("r+b") as src:
                    os.fsync(src.fileno())
            sync_dir(stage)
            next_number = number + 1 if previous else 1
            destination = store / f"{next_number:012}.receipt"
            publish(stage, destination)
        finally:
            if stage.exists():
                (stage / "checkpoint.json.sig").unlink(missing_ok=True)
                (stage / "checkpoint.json").unlink(missing_ok=True)
                stage.rmdir()
        return {"status": "anchored", "receipt": str(destination / "checkpoint.json"),
                "sequence": checkpoint["sequence"], "digest": checkpoint["digest"]}
