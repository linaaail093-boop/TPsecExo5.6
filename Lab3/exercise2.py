import hashlib
import hmac
import secrets

# -------------------- PART A: PASSWORD AUTHENTICATION --------------------

USERNAME = "student_demo"
TEST_PASSWORD = "Lab3_Demo_Pass_123"  # Never use a real password here.
ITERATIONS = 200_000

# Generate a random salt and derive a password hash.
salt = secrets.token_bytes(16)
stored_hash = hashlib.pbkdf2_hmac(
    "sha256", TEST_PASSWORD.encode("utf-8"), salt, ITERATIONS
)

def verify_password(password):
    """Hash the entered password with the same salt and compare safely."""
    candidate_hash = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, ITERATIONS
    )
    return hmac.compare_digest(candidate_hash, stored_hash)


print("========== PART A: PASSWORD ==========")
print("Correct password:", verify_password("Lab3_Demo_Pass_123"))
print("Wrong password:", verify_password("wrong_password"))


# -------------------- PART B: ONE-TIME PASSWORD --------------------

otp_state = {"code": None, "used": False}

def verify_otp_code(entered_code):
    """Validate the currently issued OTP and permanently consume it on success."""
    if otp_state["used"] or otp_state["code"] is None:
        return False
    if hmac.compare_digest(entered_code, otp_state["code"]):
        otp_state["used"] = True
        return True
    return False

def verify_otp(max_attempts=3):
    """Generate a six-digit OTP and allow at most three verification attempts."""
    otp_state["code"] = f"{secrets.randbelow(1_000_000):06d}"
    otp_state["used"] = False

    # In a real system this would be delivered through another channel.
    print("\\nDemo OTP (simulated message):", otp_state["code"])

    for attempt in range(1, max_attempts + 1):
        entered = input(f"Enter OTP (attempt {attempt}/{max_attempts}): ").strip()

        if verify_otp_code(entered):
            print("OTP accepted and marked as used.")
            reuse = input("Enter the same OTP again to test one-time use: ").strip()
            if verify_otp_code(reuse):
                print("Unexpected: code accepted twice.")
            else:
                print("Second use rejected: OTP is already used.")
            return True

        print("Incorrect OTP or OTP already used.")

    print("Maximum attempts reached.")
    return False

# -------------------- PART C: MULTI-FACTOR AUTHENTICATION --------------------

def mfa_login(entered_password, otp_input):
    """
    Demonstration helper for the three required MFA test cases.
    OTP is generated here and supplied as an argument for repeatable tests.
    """
    generated_otp = f"{secrets.randbelow(1_000_000):06d}"
    password_ok = verify_password(entered_password)
    otp_ok = hmac.compare_digest(otp_input, generated_otp)

    # The generated code is shown only to make this classroom test reproducible.
    print("Generated demo OTP:", generated_otp)
    print("Password factor:", "OK" if password_ok else "FAILED")
    print("OTP factor:", "OK" if otp_ok else "FAILED")
    return password_ok and otp_ok


print("\n========== PART B: INTERACTIVE OTP ==========")
print("Try the displayed code. It can be accepted only once.")
verify_otp()

print("\n========== PART C: MFA TEST CASES ==========")

# For each test, create a known OTP to demonstrate the decision clearly.
def mfa_test_case(label, entered_password, password_is_correct, otp_is_correct):
    generated_otp = "123456"  # Fixed only for this demonstration test.
    entered_otp = generated_otp if otp_is_correct else "000000"
    password_ok = verify_password(entered_password)
    otp_ok = hmac.compare_digest(entered_otp, generated_otp)
    result = password_ok and otp_ok
    print(f"{label}: {'ACCESS GRANTED' if result else 'ACCESS DENIED'}")

mfa_test_case(
    "Correct password + correct OTP",
    "Lab3_Demo_Pass_123", True, True
)
mfa_test_case(
    "Correct password + incorrect OTP",
    "Lab3_Demo_Pass_123", True, False
)
mfa_test_case(
    "Incorrect password + correct OTP",
    "wrong_password", False, True
)
