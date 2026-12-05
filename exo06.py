import base64
import json
import os

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

KEY_DIR = "keys"
DOCUMENT = "medical_report.txt"
PACKAGE = "medical_package.json"
# Test-only passphrase used to protect the private keys on disk.
# In a real system it would come from a secret manager / user prompt, never from source code.
TEST_PASSPHRASE = b"test-passphrase-do-not-use-in-real-life"


def b64e(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def b64d(text: str) -> bytes:
    return base64.b64decode(text.encode("ascii"))


# ------------------------------------------------------------ 1. Key generation
def generate_and_save_keys(name):
    """Generate an RSA-3072 pair. Private key is encrypted on disk; public key is shareable."""
    os.makedirs(KEY_DIR, exist_ok=True)
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=3072)

    priv_path = os.path.join(KEY_DIR, f"{name}_private.pem")
    with open(priv_path, "wb") as f:
        f.write(private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(TEST_PASSPHRASE),
        ))
    try:
        os.chmod(priv_path, 0o600)          # owner-only access (no effect on some Windows setups)
    except OSError:
        pass

    pub_path = os.path.join(KEY_DIR, f"{name}_public.pem")
    with open(pub_path, "wb") as f:
        f.write(private_key.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ))


def load_private_key(name):
    with open(os.path.join(KEY_DIR, f"{name}_private.pem"), "rb") as f:
        return serialization.load_pem_private_key(f.read(), password=TEST_PASSPHRASE)


def load_public_key(name):
    with open(os.path.join(KEY_DIR, f"{name}_public.pem"), "rb") as f:
        return serialization.load_pem_public_key(f.read())


# ------------------------------------------------------------ Padding helpers
def pss_padding():
    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.MAX_LENGTH)


def oaep_padding():
    return padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()),
                        algorithm=hashes.SHA256(), label=None)


# ------------------------------------------------------------ Sender side (Alice)
def alice_create_package(document: bytes, alice_private, bob_public) -> dict:
    # 3. Alice signs the ORIGINAL document with RSA-PSS / SHA-256
    signature = alice_private.sign(document, pss_padding(), hashes.SHA256())
    print("[3] Digital signature created by Dr. Alice.")

    # 4. Hybrid encryption: fresh AES-256 key + fresh 96-bit nonce, AES-GCM
    aes_key = AESGCM.generate_key(bit_length=256)
    nonce = os.urandom(12)
    ciphertext = AESGCM(aes_key).encrypt(nonce, document, None)  # ciphertext || 16-byte tag
    print("[4] Document encrypted with AES-256-GCM.")

    # 5. Wrap the AES key with Bob's public key (RSA-OAEP, SHA-256, MGF1-SHA-256)
    wrapped_key = bob_public.encrypt(aes_key, oaep_padding())
    print("[5] AES key encrypted with Dr. Bob's RSA public key.")

    package = {
        "ciphertext": b64e(ciphertext),
        "nonce": b64e(nonce),
        "wrapped_key": b64e(wrapped_key),
        "signature": b64e(signature),
    }
    with open(PACKAGE, "w", encoding="utf-8") as f:
        json.dump(package, f, indent=4)
    print(f"[6] Secure package saved: {PACKAGE}")
    return package


# ------------------------------------------------------------ Recipient side (Bob)
def bob_receive_package(package: dict, bob_private, alice_public, label="") -> bytes | None:
    """Decrypts and verifies. Decryption success and signature validity are reported separately."""
    if label:
        print(f"\n--- {label} ---")
    print("--- Recipient side: Dr. Bob ---")

    # 6. Unwrap the AES key, then decrypt with AES-GCM (the tag is checked automatically)
    try:
        aes_key = bob_private.decrypt(b64d(package["wrapped_key"]), oaep_padding())
        print("AES key recovered successfully.")
    except ValueError:
        print("AES key recovery FAILED (wrapped key invalid).")
        return None

    try:
        document = AESGCM(aes_key).decrypt(b64d(package["nonce"]), b64d(package["ciphertext"]), None)
        print("Document decrypted successfully (GCM authentication tag OK).")
    except InvalidTag:
        print("Decryption FAILED: authentication tag invalid -> the encrypted payload was modified!")
        return None

    # 7. Verify Alice's signature on the recovered document
    try:
        alice_public.verify(b64d(package["signature"]), document, pss_padding(), hashes.SHA256())
        print("Signature verification: VALID")
        print("The document is authentic and has not been modified.")
    except InvalidSignature:
        print("Signature verification: INVALID")
        print("The document is NOT authentic or has been modified.")
    return document


# ------------------------------------------------------------ 8. Tampering tests
def tamper_ciphertext(package: dict) -> dict:
    tampered = dict(package)
    data = bytearray(b64d(package["ciphertext"]))
    data[0] ^= 0x01                       # flip one bit of one byte
    tampered["ciphertext"] = b64e(bytes(data))
    return tampered


def main():
    # Fictitious document
    if not os.path.exists(DOCUMENT):
        with open(DOCUMENT, "w", encoding="utf-8") as f:
            f.write("FICTITIOUS MEDICAL REPORT (synthetic data)\n"
                    "Patient ID: TEST-0001\nDiagnosis: Example condition\n"
                    "Prescription: Example medicine 10 mg, once daily\n")

    # 1. Key generation
    generate_and_save_keys("alice")
    generate_and_save_keys("bob")
    print("[1] Key pairs generated successfully.")

    alice_private, alice_public = load_private_key("alice"), load_public_key("alice")
    bob_private, bob_public = load_private_key("bob"), load_public_key("bob")

    # 2. Load document
    with open(DOCUMENT, "rb") as f:
        document = f.read()
    print("[2] Original medical document loaded.")

    # Alice side
    package = alice_create_package(document, alice_private, bob_public)

    # Bob side (normal case)
    recovered = bob_receive_package(package, bob_private, alice_public)
    assert recovered == document

    # Tampering test A: one bit of the encrypted payload modified
    bob_receive_package(tamper_ciphertext(package), bob_private, alice_public,
                        label="TAMPERING TEST A: encrypted payload modified")

    # Tampering test B: recovered document modified -> signature must fail
    print("\n--- TAMPERING TEST B: recovered document modified after decryption ---")
    modified = recovered.replace(b"10 mg", b"90 mg")
    try:
        alice_public.verify(b64d(package["signature"]), modified, pss_padding(), hashes.SHA256())
        print("Signature verification: VALID")
    except InvalidSignature:
        print("Signature verification: INVALID (modification detected)")

    # Tampering test C: attacker substitutes the public key used for verification
    print("\n--- TEST C: attacker replaces Alice's public key ---")
    fake_public = rsa.generate_private_key(65537, 3072).public_key()
    try:
        fake_public.verify(b64d(package["signature"]), recovered, pss_padding(), hashes.SHA256())
        print("Signature verification: VALID")
    except InvalidSignature:
        print("Signature verification: INVALID (wrong public key -> sender not authenticated)")


if __name__ == "__main__":
    main()