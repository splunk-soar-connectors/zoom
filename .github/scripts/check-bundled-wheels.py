import json
import subprocess
import sys
import venv
from pathlib import Path


def main():
    package_dir, venv_dir = map(Path, sys.argv[1:])
    manifest = json.loads((package_dir / "zoom.json").read_text(encoding="utf-8"))
    major, minor = sys.version_info[:2]
    wheels = manifest[f"pip{major}{minor}_dependencies"]["wheel"]
    wheel_paths = [package_dir / wheel["input_file"] for wheel in wheels]

    venv.create(venv_dir, symlinks=True, with_pip=True)
    python = venv_dir / "bin/python"
    subprocess.run(
        [
            python,
            "-m",
            "pip",
            "--isolated",
            "install",
            "--no-index",
            "-r",
            package_dir / "requirements.txt",
            *wheel_paths,
        ],
        check=True,
    )
    subprocess.run([python, "-m", "pip", "check"], check=True)
    subprocess.run([python, "-I", "-c", "import jwt; from password_generator import PasswordGenerator"], check=True)


if __name__ == "__main__":
    main()
