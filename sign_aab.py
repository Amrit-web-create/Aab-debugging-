import os
import secrets
import shutil
import string
import subprocess
from pathlib import Path


def generate_password(length: int = 20) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def find_aab_file(aab_dir: Path) -> Path:
    if not aab_dir.exists() or not aab_dir.is_dir():
        raise FileNotFoundError(f"Folder '{aab_dir}' nahi mila. Repo ke root mein 'aab' folder banayein.")

    aab_files = sorted(aab_dir.glob("*.aab"))
    if not aab_files:
        raise FileNotFoundError(f"'{aab_dir}' folder ke andar koi .aab file nahi mili. Pehle .aab file upload karein.")

    return aab_files[0]


def run_cmd(cmd: list[str]) -> None:
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(
            f"Command fail ho gaya: {' '.join(cmd)}\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
        )


def main() -> None:
    root_dir = Path.cwd()
    aab_dir = root_dir / "aab"
    output_dir = root_dir / "signed_output"
    output_dir.mkdir(exist_ok=True)

    source_aab = find_aab_file(aab_dir)

    keystore_path = output_dir / "release.jks"
    signed_aab_path = output_dir / f"{source_aab.stem}-signed.aab"

    keystore_password = generate_password(20)
    key_password = generate_password(20)
    key_alias = "bharadwaj_bpc_key"
    dname = "CN=Bharadwaj BPC, OU=Mobile Dev, O=Bharadwaj BPC, L=Lakhisarai, S=Bihar, C=IN"

    # 1. Naya .jks keystore generate karein
    run_cmd([
        "keytool",
        "-genkeypair",
        "-v",
        "-keystore", str(keystore_path),
        "-storetype", "JKS",
        "-keyalg", "RSA",
        "-keysize", "2048",
        "-validity", "10000",
        "-alias", key_alias,
        "-storepass", keystore_password,
        "-keypass", key_password,
        "-dname", dname,
    ])

    # 2. Input .aab ki copy banayein aur sign karein
    shutil.copy2(source_aab, signed_aab_path)
    run_cmd([
        "jarsigner",
        "-verbose",
        "-sigalg", "SHA256withRSA",
        "-digestalg", "SHA-256",
        "-keystore", str(keystore_path),
        "-storepass", keystore_password,
        "-keypass", key_password,
        str(signed_aab_path),
        key_alias,
    ])

    # 3. Signature verify karein
    run_cmd([
        "jarsigner",
        "-verify",
        "-verbose",
        "-certs",
        str(signed_aab_path),
    ])

    repo = os.environ.get("GITHUB_REPOSITORY", "username/repo")
    release_tag = os.environ.get("RELEASE_TAG", "signed-aab-latest")
    download_url = f"https://github.com/{repo}/releases/download/{release_tag}/{signed_aab_path.name}"

    readme_content = f"""# Signed AAB & Keystore Details

## PhonePe Appstore Keystore Popup Details
* **Keystore File:** `release.jks` (GitHub Release asset ya `signed_output/release.jks` se download karein)
* **Keystore Password:** `{keystore_password}`
* **Keystore Alias:** `{key_alias}`
* **Key Password:** `{key_password}`

## Signed AAB Download Link
* **Download Signed AAB:** [{signed_aab_path.name}]({download_url})
* **Source AAB:** `aab/{source_aab.name}`
* **Status:** Signed & Verified (`SHA256withRSA`)
"""

    readme_path = root_dir / "README.md"
    readme_path.write_text(readme_content, encoding="utf-8")
    print("Done! README.md aur signed AAB taiyar hain.")


if __name__ == "__main__":
    main()
  
