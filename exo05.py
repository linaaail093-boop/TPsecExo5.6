import hashlib
import hmac
import json
import os
import secrets
import getpass

PASSWORD_FILE = "passwords.json"   # stores salt + hash + iterations (never the password)
MANIFEST_FILE = "manifest.json"    # stores reference SHA-256 digests of files
ITERATIONS = 600_000               # teaching parameter (>= 600,000 required)
CHUNK_SIZE = 8192                  # files are read in chunks, never fully in memory


# ---------------------------------------------------------------- JSON helpers
def load_json(path):
    """Return the JSON content of a file, or an empty dict if missing/corrupted."""
    if not os.path.exists(path):
        return {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    except (json.JSONDecodeError, OSError):
        print(f"[!] Could not read {path}. It will be treated as empty.")
        return {}


def save_json(path, data):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=4)


# ---------------------------------------------------------------- Passwords
def derive_hash(password, salt, iterations):
    """PBKDF2-HMAC-SHA256 -> 32-byte derived key."""
    return hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iterations)


def register_password():
    username = input("Username: ").strip()
    if not username:
        print("[!] Username cannot be empty.")
        return
    password = getpass.getpass("Password (test password only): ")
    confirm = getpass.getpass("Confirm password: ")
    if not password or password != confirm:
        print("[!] Empty password or passwords do not match.")
        return

    salt = secrets.token_bytes(16)                      # unique random salt per registration
    derived = derive_hash(password, salt, ITERATIONS)

    records = load_json(PASSWORD_FILE)
    records[username] = {
        "salt": salt.hex(),
        "hash": derived.hex(),
        "iterations": ITERATIONS,
    }                                                   # the password itself is NOT saved
    save_json(PASSWORD_FILE, records)
    print(f"[+] Password registered for '{username}' (salt, hash and iterations saved).")


def verify_password():
    records = load_json(PASSWORD_FILE)
    if not records:
        print("[!] No password record found. Register a password first (option 1).")
        return
    username = input("Username: ").strip()
    record = records.get(username)
    if record is None:
        print("[!] No record for this user.")
        return

    password = getpass.getpass("Password: ")
    salt = bytes.fromhex(record["salt"])
    stored_hash = bytes.fromhex(record["hash"])
    derived = derive_hash(password, salt, record["iterations"])

    # constant-time comparison (prevents timing attacks)
    if hmac.compare_digest(derived, stored_hash):
        print("[+] Password CORRECT.")
    else:
        print("[-] Password INCORRECT.")


# ---------------------------------------------------------------- File hashing
def sha256_of_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(CHUNK_SIZE)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def calculate_file_hash():
    path = input("File path: ").strip().strip('"')
    if not os.path.isfile(path):
        print("[!] File not found.")
        return
    try:
        digest = sha256_of_file(path)
    except OSError as e:
        print(f"[!] Cannot read file: {e}")
        return
    manifest = load_json(MANIFEST_FILE)
    manifest[path] = {"filename": os.path.basename(path), "sha256": digest}
    save_json(MANIFEST_FILE, manifest)
    print(f"[+] SHA-256: {digest}")
    print(f"[+] Reference saved in {MANIFEST_FILE}.")


def verify_file_integrity():
    manifest = load_json(MANIFEST_FILE)
    if not manifest:
        print("[!] Manifest is empty or missing. Use option 3 first.")
        return
    path = input("File path: ").strip().strip('"')
    if path not in manifest:
        print("[!] No reference digest saved for this file.")
        return
    if not os.path.isfile(path):
        print("[!] File not found.")
        return
    current = sha256_of_file(path)
    reference = manifest[path]["sha256"]
    print(f"Reference : {reference}")
    print(f"Current   : {current}")
    if hmac.compare_digest(current, reference):
        print("[+] File UNCHANGED (integrity verified).")
    else:
        print("[-] File MODIFIED! The digest does not match the reference.")


# ---------------------------------------------------------------- Avalanche effect
def count_different_bits(a, b):
    """Hamming distance between two byte strings of equal length."""
    return bin(int.from_bytes(a, "big") ^ int.from_bytes(b, "big")).count("1")


def avalanche_effect():
    m1 = input("Message 1 [default: Hello World]: ") or "Hello World"
    m2 = input("Message 2 (one character different) [default: Hello World!]: ") or "Hello World!"
    d1 = hashlib.sha256(m1.encode()).digest()
    d2 = hashlib.sha256(m2.encode()).digest()
    diff = count_different_bits(d1, d2)
    print(f"SHA-256('{m1}') = {d1.hex()}")
    print(f"SHA-256('{m2}') = {d2.hex()}")
    print(f"Different bits: {diff} / 256 ({diff / 256 * 100:.1f}%)  (about 50% is expected)")


# ---------------------------------------------------------------- Menu
def menu():
    actions = {
        "1": register_password,
        "2": verify_password,
        "3": calculate_file_hash,
        "4": verify_file_integrity,
        "5": avalanche_effect,
    }
    while True:
        print("\n=== Secure Password and File Integrity Manager ===")
        print("1. Register a password")
        print("2. Verify a password")
        print("3. Calculate file hash")
        print("4. Verify file integrity")
        print("5. Demonstrate the avalanche effect")
        print("0. Exit")
        choice = input("Choice: ").strip()
        if choice == "0":
            print("Goodbye.")
            break
        action = actions.get(choice)
        if action is None:
            print("[!] Invalid choice. Please enter 0-5.")
        else:
            action()


if __name__ == "__main__":
    menu()
