"""Command-line interface. Orchestrates the ``prov`` executable via subprocess and
JSON (implementation notes §3.1). The only module that touches files or processes.

Commands:
- ``sign IMAGE``: Charlie witnesses the image, Bob obtains Alice's blind
  signature from a running ``prov alice-serve``, and the outputs are written:
  the image with its sidecar (EXACT) and the watermarked copy (PERCEPTUAL).
  ``--two-pass`` adds a second issuance so the watermarked copy also gets an
  EXACT sidecar (spec §8.2).
- ``verify IMAGE [--sidecar S]``: EXACT, PERCEPTUAL or NONE (spec §9).
- ``transplant SOURCE TARGET``: copy a signed image's watermark payload onto
  another image, then verify the result (a different-looking target gives
  NONE; a light edit of the source gives PERCEPTUAL, spec §11.1).
- ``attack list | run [ID...] [--all]``: Victor's image-level scenarios
  (attacks.py) against an image signed in a temporary local setup
  (``local_world``). The protocol-level scenarios are ``prov attack``.
- ``testvectors``: write testvectors/image.png and image.json.
- ``calibrate DIR``: measure pHash distances and watermark reliability on a
  folder of photos, and recommend τ (see calibrate.py).

The Haskell executable is found through the ``PROV_BIN`` environment
variable, or else with ``cabal list-bin prov`` in the repository.

In this POC one tool plays both Charlie and Bob in ``sign``: it computes
h_I and f (Charlie computes them himself, spec §5) and calls
``prov charlie-sign`` with Charlie's state file, then ``prov bob-issue``.
"""

import argparse
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from PIL import Image

from .canon import canonical_pixels, image_hash, to_rgb_array
from .payload import VER_SINGLE_PASS, VER_TWO_PASS, Payload, Sidecar, encode_payload
from .phash import DEFAULT_TAU, fingerprint
from .synthetic import synthetic_image
from .verify import verify
from .watermark import default_watermarker

REPO = Path(__file__).resolve().parents[2]
SHA256_CIRCUIT = REPO / "circuits" / "sha256.txt"


# The prov executable -------------------------------------------------------------


class ProvError(RuntimeError):
    pass


def find_prov() -> str:
    env = os.environ.get("PROV_BIN")
    if env:
        return env
    try:
        out = subprocess.run(["cabal", "list-bin", "-v0", "prov"], cwd=REPO, capture_output=True, text=True, check=True)
    except (OSError, subprocess.CalledProcessError) as e:
        raise ProvError("cannot find the prov executable: set PROV_BIN or build it with `cabal build prov`") from e
    path = out.stdout.strip()
    if not Path(path).is_file():
        raise ProvError(f"prov is not built yet ({path}); run `cabal build prov`")
    return path


class Prov:
    """Runs ``prov`` subcommands."""

    def __init__(self, binary: Optional[str] = None):
        self.binary = binary or find_prov()

    def run(self, *args: str) -> str:
        r = subprocess.run([self.binary, *args], capture_output=True, text=True)
        if r.returncode != 0:
            raise ProvError(f"prov {args[0]} failed:\n{r.stderr.strip()}")
        return r.stdout

    def checker(self, public: Path) -> "SignatureChecker":
        return SignatureChecker(self.binary, public)


class SignatureChecker:
    """A long-running ``prov verify-sig``: call it with (h_I, f, σ)."""

    def __init__(self, binary: str, public: Path):
        self.proc = subprocess.Popen(
            [binary, "verify-sig", "--public", str(public)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True, bufsize=1,
        )

    def __call__(self, h_i: bytes, f: bytes, sigma: bytes) -> bool:
        self.proc.stdin.write(json.dumps({"h_i": h_i.hex(), "f": f.hex(), "sigma": sigma.hex()}) + "\n")
        self.proc.stdin.flush()
        answer = json.loads(self.proc.stdout.readline())
        if "error" in answer:
            raise ProvError(answer["error"])
        return bool(answer["valid"])

    def close(self):
        if self.proc.poll() is None:
            self.proc.stdin.close()
            self.proc.wait()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()


@dataclass
class AlicePublic:
    profile: str
    k: int

    @staticmethod
    def load(path: Path) -> "AlicePublic":
        obj = json.loads(Path(path).read_text())
        return AlicePublic(obj["profile"], int(obj["public_key"]["k"]))


# Signing ---------------------------------------------------------------------------


@dataclass
class Issuer:
    """Everything needed to witness and issue: Charlie's files and Alice's address."""

    prov: Prov
    public: Path
    tree: Path
    charlie: Path
    host: str = "127.0.0.1"
    port: int = 4070
    iknp: bool = False
    point_permute: bool = False

    def issue(self, h_i: bytes, f: bytes) -> bytes:
        """Charlie signs m for (h_I, f); Bob obtains σ. Returns σ."""
        with tempfile.TemporaryDirectory() as tmp:
            witness, sig = Path(tmp) / "witness.json", Path(tmp) / "sig.json"
            self.prov.run("charlie-sign", "--charlie", str(self.charlie), "--tree", str(self.tree),
                          "--h-i", h_i.hex(), "--f", f.hex(), "--out", str(witness))
            args = ["bob-issue", "--public", str(self.public), "--tree", str(self.tree), "--witness", str(witness),
                    "--host", self.host, "--port", str(self.port), "--out", str(sig), "--sha256-circuit", str(SHA256_CIRCUIT)]
            if self.iknp:
                args.append("--iknp")
            if self.point_permute:
                args.append("--point-permute")
            self.prov.run(*args)
            return bytes.fromhex(json.loads(sig.read_text())["sigma"])


@contextmanager
def local_world(prov: Prov, profile: str = "dev", iknp: bool = True, directory: Optional[Path] = None):
    """Alice's key, one Charlie, the membership tree and a running
    ``prov alice-serve``, in a temporary directory (or the one given).
    Yields an Issuer; the server is stopped on exit."""
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(directory or tmp)
        d.mkdir(parents=True, exist_ok=True)
        prov.run("alice-keygen", "--profile", profile, "--key", str(d / "alice.key.json"), "--public", str(d / "alice.pub.json"))
        root = json.loads(prov.run("charlie-keygen", "--profile", profile, "--out", str(d / "charlie.json")))["root"]
        prov.run("alice-tree", "--profile", profile, "--root", root, "--out", str(d / "tree.json"))
        args = [prov.binary, "alice-serve", "--key", str(d / "alice.key.json"), "--tree", str(d / "tree.json"),
                "--port", "0", "--sha256-circuit", str(SHA256_CIRCUIT)]
        if iknp:
            args.append("--iknp")
        server = subprocess.Popen(args, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
        try:
            line = server.stdout.readline()
            if not line.startswith("listening on "):
                raise ProvError(f"alice-serve did not start: {line!r}")
            port = int(line.rsplit(":", 1)[1])
            yield Issuer(prov, d / "alice.pub.json", d / "tree.json", d / "charlie.json", "127.0.0.1", port, iknp=iknp)
        finally:
            server.terminate()
            server.wait()


def save_png(rgb, path: Path):
    Image.fromarray(rgb).save(path, optimize=False)


def sign_image(image: Path, out_dir: Path, issuer: Issuer, two_pass: bool = False) -> dict:
    """Witness, issue and write the outputs (spec §5, §7, §8). Returns the paths written."""
    out_dir.mkdir(parents=True, exist_ok=True)
    k = AlicePublic.load(issuer.public).k
    rgb = to_rgb_array(Image.open(image))
    h_i, f = image_hash(rgb), fingerprint(rgb)
    ver = VER_TWO_PASS if two_pass else VER_SINGLE_PASS

    # First pass: sigma_1 on m_1 = trunc_n H(06 || h_I || f).
    sigma1 = issuer.issue(h_i, f)
    stem = image.stem
    original = out_dir / image.name
    if original.resolve() != image.resolve():
        shutil.copyfile(image, original)
    sidecar = out_dir / f"{stem}.sidecar.json"
    sidecar.write_text(Sidecar(ver, f, sigma1).to_json())

    # The watermarked copy carries P = ver || h_I || f || sigma_1.
    marked = default_watermarker().embed(rgb, encode_payload(Payload(ver, h_i, f, sigma1), k))
    watermarked = out_dir / f"{stem}.wm.png"
    save_png(marked, watermarked)
    written = {"image": str(original), "sidecar": str(sidecar), "watermarked": str(watermarked)}

    if two_pass:
        # Charlie checks sigma_1, embeds himself (above), and signs m_2 for the
        # watermarked pixels; Bob runs a second issuance (spec §8.2).
        with issuer.prov.checker(issuer.public) as check:
            if not check(h_i, f, sigma1):
                raise ProvError("sigma_1 does not verify; Charlie refuses the second pass")
        marked_back = to_rgb_array(Image.open(watermarked))  # exactly the saved pixels
        sigma2 = issuer.issue(image_hash(marked_back), f)
        wm_sidecar = out_dir / f"{stem}.wm.sidecar.json"
        wm_sidecar.write_text(Sidecar(VER_TWO_PASS, f, sigma2).to_json())
        written["watermarked_sidecar"] = str(wm_sidecar)
    return written


def verify_file(image: Path, public: Path, prov: Prov, sidecar: Optional[Path] = None, tau: int = DEFAULT_TAU):
    rgb = to_rgb_array(Image.open(image))
    k = AlicePublic.load(public).k
    side = Sidecar.from_json(Path(sidecar).read_text()) if sidecar else None
    with prov.checker(public) as check:
        return verify(rgb, check, k, sidecar=side, tau=tau)


def transplant(source: Path, target: Path, out: Path, public: Path, prov: Prov) -> dict:
    """Move the source's watermark payload onto the target and verify the result."""
    k = AlicePublic.load(public).k
    found = verify_file(source, public, prov)
    if found.payload is None:
        raise ProvError(f"{source} carries no verifying watermark")
    rgb = to_rgb_array(Image.open(target))
    save_png(default_watermarker().embed(rgb, encode_payload(found.payload, k)), out)
    return {"source": found, "result": verify_file(out, public, prov)}


def report_dict(r) -> dict:
    return {"outcome": r.outcome.value, "steps": r.steps, "candidate": r.candidate,
            "phash_distance": r.distance, "candidates_tried": r.candidates_tried}

IMAGE_VECTOR_SEED = 1
IMAGE_VECTOR_SIZE = (96, 64)


def cmd_testvectors(args) -> int:
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    w, h = IMAGE_VECTOR_SIZE
    rgb = synthetic_image(IMAGE_VECTOR_SEED, w, h)
    Image.fromarray(rgb).save(out / "image.png", optimize=True)
    rgb_back = to_rgb_array(Image.open(out / "image.png"))
    vector = {
        "description": "h_I and f (spec §3.5) of image.png, a synthetic image (provimg.synthetic)",
        "file": "image.png",
        "synthetic_seed": IMAGE_VECTOR_SEED,
        "width": w,
        "height": h,
        "canonical_pixels_sha256": hashlib.sha256(canonical_pixels(rgb_back)).hexdigest(),
        "h_i": image_hash(rgb_back).hex(),
        "f": fingerprint(rgb_back).hex(),
    }
    (out / "image.json").write_text(json.dumps(vector, indent=2, sort_keys=True) + "\n")
    print(f"wrote {out / 'image.png'} and {out / 'image.json'}")
    return 0


def load_photos(folder: Path, max_side: int) -> dict:
    """Load every JPEG/PNG in a folder as RGB, downscaled so the long side is at most max_side."""
    from .geometry import resize

    photos = {}
    for path in sorted(folder.iterdir()):
        if path.suffix.lower() not in (".jpg", ".jpeg", ".png"):
            continue
        rgb = to_rgb_array(Image.open(path))
        h, w = rgb.shape[:2]
        if max(h, w) > max_side:
            scale = max_side / max(h, w)
            rgb = resize(rgb, round(w * scale), round(h * scale))
        photos[path.name] = rgb
    return photos


def cmd_calibrate(args) -> int:
    from .calibrate import run_calibration

    photos = load_photos(Path(args.photos), args.max_side)
    if len(photos) < 2:
        print(f"need at least two photos in {args.photos} (see scripts/fetch-photos.sh)", file=sys.stderr)
        return 1
    report = run_calibration(photos, log=lambda s: print(s, file=sys.stderr))
    text = json.dumps(report, indent=2, ensure_ascii=False)
    if args.out:
        Path(args.out).write_text(text + "\n")
    print(text)
    return 0


def cmd_sign(args) -> int:
    host, _, port = args.alice.rpartition(":")
    issuer = Issuer(Prov(), Path(args.public), Path(args.tree), Path(args.charlie), host or "127.0.0.1", int(port),
                    iknp=args.iknp, point_permute=args.point_permute)
    print(json.dumps(sign_image(Path(args.image), Path(args.out_dir), issuer, two_pass=args.two_pass), indent=2, ensure_ascii=False))
    return 0


def cmd_verify(args) -> int:
    r = verify_file(Path(args.image), Path(args.public), Prov(), Path(args.sidecar) if args.sidecar else None, args.tau)
    if args.json:
        print(json.dumps(report_dict(r), indent=2, ensure_ascii=False))
    else:
        for step in r.steps:
            print(f"  {step}")
        print(r.outcome.value)
    return 0


def cmd_transplant(args) -> int:
    res = transplant(Path(args.source), Path(args.target), Path(args.out), Path(args.public), Prov())
    print(json.dumps({"source": report_dict(res["source"]), "result": report_dict(res["result"])}, indent=2, ensure_ascii=False))
    return 0


def cmd_attack(args) -> int:
    from . import attacks

    if args.action == "list":
        for s in attacks.SCENARIOS:
            print(f"{s.id:30s} {s.title}" + ("" if s.expected == attacks.DEFENDED else f" ({s.expected})"))
        return 0
    chosen = attacks.SCENARIOS if args.all else [attacks.find(i) for i in args.ids]
    if not chosen:
        print("give scenario ids, or --all (see: python -m provimg attack list)", file=sys.stderr)
        return 1
    prov = Prov()
    print("Setting up a local dev world (Alice, Charlie, T) and signing a test image...", file=sys.stderr)
    with local_world(prov) as issuer, tempfile.TemporaryDirectory() as tmp:
        src = Path(tmp) / "photo.png"
        Image.fromarray(synthetic_image(31, 640, 480)).save(src)
        out = sign_image(src, Path(tmp) / "signed", issuer)
        with prov.checker(issuer.public) as check:
            ctx = attacks.Signed(
                original=to_rgb_array(Image.open(out["image"])),
                sidecar=Sidecar.from_json(Path(out["sidecar"]).read_text()),
                watermarked=to_rgb_array(Image.open(out["watermarked"])),
                other=synthetic_image(32, 640, 480),
                k=AlicePublic.load(issuer.public).k,
                check=check,
            )
            oks = []
            for s in chosen:
                _, ok = attacks.run_scenario(ctx, s, print)
                print()
                oks.append(ok)
    print(f"{sum(oks)} of {len(oks)} scenarios behaved as expected")
    return 0 if all(oks) else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="python -m provimg", description="Image side of blind provenance signatures (see SPEC.md)")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("sign", help="witness an image and obtain Alice's blind signature")
    p.add_argument("image")
    p.add_argument("--public", required=True, help="Alice's public key file")
    p.add_argument("--tree", required=True, help="the membership tree file")
    p.add_argument("--charlie", required=True, help="Charlie's state file")
    p.add_argument("--alice", default="127.0.0.1:4070", help="HOST:PORT of prov alice-serve (default 127.0.0.1:4070)")
    p.add_argument("--out-dir", required=True)
    p.add_argument("--two-pass", action="store_true", help="also give the watermarked copy an EXACT sidecar (spec §8.2)")
    p.add_argument("--iknp", action="store_true", help="use IKNP OT extension (must match alice-serve)")
    p.add_argument("--point-permute", action="store_true", help="4-row garbling (must match alice-serve)")
    p.set_defaults(func=cmd_sign)

    p = sub.add_parser("verify", help="verify an image: EXACT, PERCEPTUAL or NONE")
    p.add_argument("image")
    p.add_argument("--public", required=True, help="Alice's public key file")
    p.add_argument("--sidecar", help="the image's sidecar file, if any")
    p.add_argument("--tau", type=int, default=DEFAULT_TAU, help=f"pHash threshold (default {DEFAULT_TAU})")
    p.add_argument("--json", action="store_true", help="print a JSON report")
    p.set_defaults(func=cmd_verify)

    p = sub.add_parser("transplant", help="copy SOURCE's watermark payload onto TARGET and verify the result")
    p.add_argument("source")
    p.add_argument("target")
    p.add_argument("--public", required=True)
    p.add_argument("--out", required=True, help="where to write the target with the copied watermark (PNG)")
    p.set_defaults(func=cmd_transplant)

    p = sub.add_parser("attack", help="image-level adversary scenarios (Victor's view)")
    p.add_argument("action", choices=["list", "run"])
    p.add_argument("ids", nargs="*", metavar="ID")
    p.add_argument("--all", action="store_true", help="run every scenario")
    p.set_defaults(func=cmd_attack)

    p = sub.add_parser("testvectors", help="write testvectors/image.png and image.json")
    p.add_argument("--out", default=str(REPO / "testvectors"))
    p.set_defaults(func=cmd_testvectors)

    p = sub.add_parser("calibrate", help="measure pHash and watermark behaviour on a photo folder and recommend tau")
    p.add_argument("photos", help="folder of JPEG/PNG photos")
    p.add_argument("--max-side", type=int, default=800, help="downscale photos so the long side is at most this (default 800)")
    p.add_argument("--out", help="also write the JSON report to this file")
    p.set_defaults(func=cmd_calibrate)

    args = parser.parse_args(argv)
    return args.func(args)
