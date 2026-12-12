import secrets
import time

# -------------------- PART A: SSO CONCEPT --------------------
# User: the student.
# IdP: the university identity provider that authenticates the student.
# SPs: Moodle and Library Portal, which rely on the IdP's session/token.


# -------------------- PART B: LOCAL SSO SIMULATION --------------------

test_accounts = {"student_demo": "DemoPass123"}
sessions = {}
SESSION_LIFETIME_SECONDS = 60

def idp_authenticate(username, password):
    """IdP checks credentials and creates a random session token."""
    if test_accounts.get(username) != password:
        return None

    token = secrets.token_urlsafe(24)
    sessions[token] = {
        "username": username,
        "expires_at": time.time() + SESSION_LIFETIME_SECONDS
    }
    return token

def validate_session(token):
    """Check that token exists and has not expired."""
    if not token or token not in sessions:
        return False

    if time.time() > sessions[token]["expires_at"]:
        del sessions[token]
        return False

    return True

def service_provider(service_name, token):
    """A service grants access only when the IdP session is valid."""
    if validate_session(token):
        print(f"{service_name}: ACCESS GRANTED")
        return True

    print(f"{service_name}: ACCESS DENIED")
    return False


print("========== PART B: LOCAL SSO ==========")
token = idp_authenticate("student_demo", "DemoPass123")

if token:
    print("IdP: Authentication successful; session created.")
    service_provider("Moodle", token)
    service_provider("Library Portal", token)
else:
    print("IdP: Authentication failed.")

print("\nTesting missing token:")
service_provider("Moodle", None)

print("\nTesting invalid token:")
service_provider("Library Portal", "not-a-real-token")

print("\nTesting expired token:")
expired_token = secrets.token_urlsafe(24)
sessions[expired_token] = {
    "username": "student_demo",
    "expires_at": time.time() - 1
}
service_provider("Moodle", expired_token)


# -------------------- PART C: IDENTITY FEDERATION --------------------

TRUSTED_ISSUERS = {"https://idp.university-a.example"}
EXPECTED_AUDIENCE = "https://service.university-b.example"

def create_assertion(user_id, issuer, audience, expires_at):
    """Create a simplified identity assertion (not a signed real token)."""
    return {
        "user_id": user_id,
        "issuer": issuer,
        "audience": audience,
        "expires_at": expires_at
    }

def validate_assertion(assertion):
    """SP validates issuer, audience and expiration."""
    if assertion.get("issuer") not in TRUSTED_ISSUERS:
        return False
    if assertion.get("audience") != EXPECTED_AUDIENCE:
        return False
    if time.time() >= assertion.get("expires_at", 0):
        return False
    return True

now = time.time()

valid_assertion = create_assertion(
    "student_A_001",
    "https://idp.university-a.example",
    "https://service.university-b.example",
    now + 300
)
unknown_issuer = create_assertion(
    "student_A_001",
    "https://unknown-idp.example",
    "https://service.university-b.example",
    now + 300
)
wrong_audience = create_assertion(
    "student_A_001",
    "https://idp.university-a.example",
    "https://another-service.example",
    now + 300
)
expired_assertion = create_assertion(
    "student_A_001",
    "https://idp.university-a.example",
    "https://service.university-b.example",
    now - 10
)

print("\n========== PART C: FEDERATION ==========")
tests = [
    ("Valid assertion", valid_assertion),
    ("Unknown issuer", unknown_issuer),
    ("Incorrect audience", wrong_audience),
    ("Expired assertion", expired_assertion)
]

for label, assertion in tests:
    result = validate_assertion(assertion)
    print(f"{label}: {'ACCEPTED' if result else 'REJECTED'}")
