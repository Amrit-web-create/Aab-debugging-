import hashlib
import json
import os
import re
import secrets
import shutil
import string
import struct
import subprocess
import urllib.error
import urllib.request
import zipfile
from pathlib import Path


def generate_password(length: int = 20) -> str:
    alphabet = string.ascii_letters + string.digits
    return "".join(secrets.choice(alphabet) for _ in range(length))


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def run_cmd(cmd: list[str]) -> str:
    result = subprocess.run(cmd, capture_output=True, text=True)
    if result.returncode != 0:
        raise RuntimeError(
            f"Command fail ho gaya: {' '.join(cmd)}\nSTDOUT:\n{result.stdout}\nSTDERR:\n{result.stderr}"
        )
    return result.stdout


def ensure_aab_folder(root_dir: Path) -> Path:
    aab_dir = root_dir / "aab"
    aab_dir.mkdir(parents=True, exist_ok=True)
    gitkeep = aab_dir / ".gitkeep"
    if not gitkeep.exists():
        gitkeep.write_text("", encoding="utf-8")
    return aab_dir


def scan_repo_for_aab(root_dir: Path, aab_dir: Path) -> list[Path]:
    skip_dirs = {".git", ".github", "signed_output", "work_aab", "__pycache__"}
    found: list[Path] = []

    for current_root, dirs, files in os.walk(root_dir):
        dirs[:] = [d for d in dirs if d not in skip_dirs]
        for fname in sorted(files):
            if fname.lower().endswith(".aab"):
                fpath = Path(current_root) / fname
                if fpath.parent != aab_dir:
                    target = aab_dir / fname
                    shutil.move(str(fpath), str(target))
                    found.append(target)
                else:
                    found.append(fpath)

    return sorted(found)


def is_valid_jks(keystore_path: Path, storepass: str) -> bool:
    if not keystore_path.exists() or keystore_path.stat().st_size == 0:
        return False
    check = subprocess.run(
        ["keytool", "-list", "-keystore", str(keystore_path), "-storepass", storepass],
        capture_output=True,
        text=True,
    )
    return check.returncode == 0


def create_fresh_keystore(keystore_path: Path, key_alias: str) -> dict:
    if keystore_path.exists():
        keystore_path.unlink()

    keystore_password = os.environ.get("KEYSTORE_PASSWORD") or generate_password(20)
    key_password = os.environ.get("KEY_PASSWORD") or generate_password(20)
    dname = "CN=Bharadwaj BPC, OU=Mobile Dev, O=Bharadwaj BPC, L=Lakhisarai, S=Bihar, C=IN"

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

    return {
        "keystore_password": keystore_password,
        "key_password": key_password,
        "key_alias": key_alias,
        "keystore_sha256": sha256_file(keystore_path),
    }


def try_download_existing_keystore_zip(repo: str, release_tag: str, token: str | None, keystore_path: Path) -> bool:
    if not token or "/" not in repo:
        return False
    url = f"https://api.github.com/repos/{repo}/releases/tags/{release_tag}"
    req = urllib.request.Request(
        url,
        headers={
            "Authorization": f"Bearer {token}",
            "Accept": "application/vnd.github+json",
            "User-Agent": "aab-signer-script",
        },
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            data = json.loads(resp.read().decode("utf-8"))
        for asset in data.get("assets", []):
            name = asset.get("name")
            dl_url = asset.get("browser_download_url")
            if not dl_url:
                continue
            dl_req = urllib.request.Request(
                dl_url,
                headers={"Authorization": f"Bearer {token}", "User-Agent": "aab-signer-script"},
            )
            if name == "release-keystore.zip":
                temp_zip = keystore_path.parent / "temp-keystore.zip"
                with urllib.request.urlopen(dl_req, timeout=60) as dl_resp:
                    temp_zip.write_bytes(dl_resp.read())
                with zipfile.ZipFile(temp_zip, "r") as zf:
                    if "release.jks" in zf.namelist():
                        keystore_path.write_bytes(zf.read("release.jks"))
                temp_zip.unlink(missing_ok=True)
                if keystore_path.exists() and keystore_path.stat().st_size > 0:
                    return True
            elif name == "release.jks":
                with urllib.request.urlopen(dl_req, timeout=60) as dl_resp:
                    data_bytes = dl_resp.read()
                if data_bytes:
                    keystore_path.write_bytes(data_bytes)
                    return True
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError, zipfile.BadZipFile):
        return False
    return False


def create_file_zip(source_file: Path, zip_path: Path) -> None:
    if zip_path.exists():
        zip_path.unlink()
    with zipfile.ZipFile(zip_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.write(source_file, arcname=source_file.name)


def load_or_create_keystore(
    keystore_path: Path,
    keystore_zip_path: Path,
    creds_file: Path,
    repo: str,
    release_tag: str,
    token: str | None,
) -> dict:
    key_alias = os.environ.get("KEY_ALIAS") or "bharadwaj_bpc_key"
    existing_creds = {}
    if creds_file.exists():
        try:
            existing_creds = json.loads(creds_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            existing_creds = {}

    if not keystore_path.exists():
        try_download_existing_keystore_zip(repo, release_tag, token, keystore_path)

    storepass = os.environ.get("KEYSTORE_PASSWORD") or existing_creds.get("keystore_password")
    keypass = os.environ.get("KEY_PASSWORD") or existing_creds.get("key_password")

    if storepass and keypass and is_valid_jks(keystore_path, storepass):
        creds = {
            "keystore_password": storepass,
            "key_password": keypass,
            "key_alias": existing_creds.get("key_alias") or key_alias,
            "keystore_sha256": sha256_file(keystore_path),
        }
    else:
        creds = create_fresh_keystore(keystore_path, key_alias)

    create_file_zip(keystore_path, keystore_zip_path)
    creds_file.write_text(json.dumps(creds, indent=2), encoding="utf-8")
    return creds


def patch_manifest_bytes(manifest_bytes: bytes, new_version_code: int, new_version_name: str) -> bytes:
    """
    Plain XML ya AXML-style 32-bit versionCode value ko safely patch karne ki koshish karta hai.
    """
    # 1. Agar plain XML hai
    try:
        text = manifest_bytes.decode("utf-8")
        if "<manifest" in text:
            updated = re.sub(
                r'(versionCode\s*=\s*["\'])(\d+)(["\'])',
                rf"\g<1>{new_version_code}\g<3>",
                text,
                count=1,
            )
            updated = re.sub(
                r'(versionName\s*=\s*["\'])([^"\']*)(["\'])',
                rf"\g<1>{new_version_name}\g<3>",
                updated,
                count=1,
            )
            return updated.encode("utf-8")
    except UnicodeDecodeError:
        pass

    # 2. Binary AXML attribute value patching (agar 32-bit integer versionCode 1..100000 ke aas-paas store ho)
    data = bytearray(manifest_bytes)
    for old_val in range(1, 5000):
        old_le = struct.pack("<I", old_val)
        new_le = struct.pack("<I", new_version_code)
        idx = data.find(old_le)
        if idx != -1 and idx + 8 <= len(data):
            # AXML attribute entry mein typedValue aksar size(2) + res0(1) + type(1) + data(4) ke roop mein hota hai
            if data[idx - 1] == 0x10 and idx >= 4:
                data[idx : idx + 4] = new_le
                break

    return bytes(data)


def bump_aab_version_and_strip_old_sigs(
    source_aab: Path,
    prepared_aab: Path,
    work_dir: Path,
    new_version_code: int,
    new_version_name: str,
) -> None:
    extract_dir = work_dir / "extracted"
    if extract_dir.exists():
        shutil.rmtree(extract_dir)
    extract_dir.mkdir(parents=True, exist_ok=True)

    with zipfile.ZipFile(source_aab, "r") as zin:
        zin.extractall(extract_dir)

    # Purane META-INF signature files hata dein taaki naya keystore cleanly sign kar sake
    meta_inf = extract_dir / "META-INF"
    if meta_inf.exists() and meta_inf.is_dir():
        for item in meta_inf.iterdir():
            if item.suffix.upper() in {".SF", ".RSA", ".DSA", ".EC"} or item.name.startswith("MANIFEST.MF"):
                item.unlink(missing_ok=True)

    manifest_path = extract_dir / "base" / "manifest" / "AndroidManifest.xml"
    if manifest_path.exists():
        patched = patch_manifest_bytes(manifest_path.read_bytes(), new_version_code, new_version_name)
        manifest_path.write_bytes(patched)

    if prepared_aab.exists():
        prepared_aab.unlink()

    with zipfile.ZipFile(prepared_aab, "w", compression=zipfile.ZIP_DEFLATED) as zout:
        for file_path in sorted(extract_dir.rglob("*")):
            if file_path.is_file():
                rel_arcname = file_path.relative_to(extract_dir).as_posix()
                zout.write(file_path, arcname=rel_arcname)


def sign_single_aab(aab_path: Path, signed_path: Path, keystore_path: Path, creds: dict) -> None:
    if signed_path.exists():
        signed_path.unlink()
    shutil.copy2(aab_path, signed_path)

    run_cmd([
        "jarsigner",
        "-verbose",
        "-sigalg", "SHA256withRSA",
        "-digestalg", "SHA-256",
        "-keystore", str(keystore_path),
        "-storepass", creds["keystore_password"],
        "-keypass", creds["key_password"],
        str(signed_path),
        creds["key_alias"],
    ])

    run_cmd([
        "jarsigner",
        "-verify",
        "-verbose",
        "-certs",
        str(signed_path),
    ])


def main() -> None:
    root_dir = Path.cwd()
    aab_dir = ensure_aab_folder(root_dir)
    output_dir = root_dir / "signed_output"
    work_dir = root_dir / "work_aab"
    output_dir.mkdir(parents=True, exist_ok=True)
    work_dir.mkdir(parents=True, exist_ok=True)

    repo = os.environ.get("GITHUB_REPOSITORY", "username/repo")
    release_tag = os.environ.get("RELEASE_TAG", "signed-aab-latest")
    token = os.environ.get("GITHUB_TOKEN")

    keystore_path = output_dir / "release.jks"
    keystore_zip_path = output_dir / "release-keystore.zip"
    keystore_zip_url = f"https://github.com/{repo}/releases/download/{release_tag}/release-keystore.zip"
    keystore_jks_url = f"https://github.com/{repo}/releases/download/{release_tag}/release.jks"
    creds_file = output_dir / "keystore_creds.json"
    state_file = output_dir / "signed_state.json"

    creds = load_or_create_keystore(keystore_path, keystore_zip_path, creds_file, repo, release_tag, token)
    aab_files = scan_repo_for_aab(root_dir, aab_dir)

    previous_state = {}
    if state_file.exists():
        try:
            previous_state = json.loads(state_file.read_text(encoding="utf-8"))
        except json.JSONDecodeError:
            previous_state = {}

    env_code = (os.environ.get("NEW_VERSION_CODE") or "").strip()
    env_name = (os.environ.get("NEW_VERSION_NAME") or "").strip()

    signed_entries = []
    any_updated = False

    for aab_path in aab_files:
        file_hash = sha256_file(aab_path)
        prev = previous_state.get(aab_path.name) or {}
        last_code = int(prev.get("version_code", 1))

        if env_code.isdigit():
            new_version_code = int(env_code)
        else:
            new_version_code = last_code + 1

        new_version_name = env_name if env_name else f"1.0.{new_version_code}"

        signed_name = f"{aab_path.stem}-v{new_version_code}-signed.aab"
        signed_path = output_dir / signed_name
        prepared_aab = work_dir / f"{aab_path.stem}-v{new_version_code}-unsigned.aab"
        zip_name = f"{aab_path.stem}-v{new_version_code}-signed-aab.zip"
        zip_path = output_dir / zip_name
        zip_download_url = f"https://github.com/{repo}/releases/download/{release_tag}/{zip_name}"

        needs_signing = (
            (not prev)
            or (prev.get("source_sha256") != file_hash)
            or (prev.get("keystore_sha256") != creds["keystore_sha256"])
            or (prev.get("version_code") != new_version_code)
            or (not signed_path.exists())
            or (not zip_path.exists())
        )

        if needs_signing:
            any_updated = True
            bump_aab_version_and_strip_old_sigs(
                aab_path, prepared_aab, work_dir, new_version_code, new_version_name
            )
            try:
                sign_single_aab(prepared_aab, signed_path, keystore_path, creds)
            except RuntimeError as exc:
                if "Keystore was tampered with, or password was incorrect" in str(exc):
                    creds = create_fresh_keystore(keystore_path, creds["key_alias"])
                    create_file_zip(keystore_path, keystore_zip_path)
                    creds_file.write_text(json.dumps(creds, indent=2), encoding="utf-8")
                    sign_single_aab(prepared_aab, signed_path, keystore_path, creds)
                else:
                    raise
            create_file_zip(signed_path, zip_path)

        signed_entries.append({
            "source_name": aab_path.name,
            "source_sha256": file_hash,
            "keystore_sha256": creds["keystore_sha256"],
            "version_code": new_version_code,
            "version_name": new_version_name,
            "signed_name": signed_name,
            "zip_name": zip_name,
            "zip_download_url": zip_download_url,
        })

    new_state = {entry["source_name"]: entry for entry in signed_entries}
    state_file.write_text(json.dumps(new_state, indent=2), encoding="utf-8")

    if signed_entries:
        aab_links_md = "\n".join(
            f"* **{e['source_name']}** (`versionCode: {e['version_code']}`, `versionName: {e['version_name']}`) -> [{e['zip_name']}]({e['zip_download_url']}) *(Extract karne par `{e['signed_name']}` milega)*"
            for e in signed_entries
        )
    else:
        aab_links_md = "* Abhi `aab/` folder mein koi `.aab` file nahi mili. File upload karke commit karein."

    readme_content = f"""# Signed AAB ZIP & Keystore Download Details

## PhonePe Appstore Keystore Popup Details
* **Keystore ZIP Link:** [release-keystore.zip]({keystore_zip_url}) *(Extract karne par `release.jks` milega)*
* **Keystore Direct Link:** [release.jks]({keystore_jks_url})
* **Keystore Password:** `{creds["keystore_password"]}`
* **Keystore Alias:** `{creds["key_alias"]}`
* **Key Password:** `{creds["key_password"]}`

## Updated & Signed AAB ZIP Download Links
{aab_links_md}

## Auto-Scan & Version Status
* **Scanned Folder:** `aab/` (har push/commit ya manual run par scan hota hai)
* **Updated & Signed This Run:** `{"Yes" if any_updated else "No (Already up-to-date)"}`
"""

    readme_path = root_dir / "README.md"
    readme_path.write_text(readme_content, encoding="utf-8")
    shutil.rmtree(work_dir, ignore_errors=True)
    print(f"Done. Total AABs: {len(signed_entries)}, Updated: {any_updated}")


if __name__ == "__main__":
    main()
        
