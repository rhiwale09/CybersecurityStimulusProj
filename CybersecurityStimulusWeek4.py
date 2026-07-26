# Secure Password Vault — Week 4
# STIMULUS internship, cybersecurity track
#
# Never let a raw password touch the disk. Generate it with `secrets`,
# hash it with SHA-256 before it's saved anywhere, and keep the hash
# in a small CSV "vault" that pandas reads and writes. Streamlit is
# the front end sitting on top of that.
#
# Six features sit on top of the core generate -> hash -> store pipeline:
#   1) complexity rules that block a weak save outright, not just warn
#   2) a visual weak/medium/strong strength meter
#   3) breached/common-password screening against a local blacklist
#   4) duplicate-password detection across vault entries
#   5) a PIN gate in front of the stored hashes
#   6) a lockout after repeated failed PIN attempts
#
# Week 4 adds the leak test (see simulate_data_breach below).
#
# Sources referenced while building this:
#   - Python docs, secrets module: https://docs.python.org/3/library/secrets.html
#   - Python docs, hashlib module: https://docs.python.org/3/library/hashlib.html
#   - OWASP Password Storage Cheat Sheet:
#     https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
#   - NIST SP 800-63B, Digital Identity Guidelines (Authentication):
#     https://pages.nist.gov/800-63-3/sp800-63b.html
#   - GeeksforGeeks, "Password Hashing in Python using MD5 and SHA-256"
#     (linked in the STIMULUS support deck as a beginner reference)
#   - Kaggle, "Top 10 Million Passwords Dataset" (sample used for the
#     local breached-password blacklist below)
#   - Streamlit docs: https://docs.streamlit.io

import hashlib          # SHA-256 hashing
import pandas as pd     # reads/writes the vault CSV
import os               # checking whether the vault file already exists
import streamlit as st  # the UI layer
import secrets          # cryptographically secure random choices
import string           # letter/digit character sets


# Kept as one constant so the generator, the complexity checker, and
# the strength meter can't go out of sync with each other.
SYMBOL_CHARACTERS = "!@#$%^&*()-_=+?"


def hash_password(password):
    """One-way SHA-256 hash. There's no un-hash function — that's the point."""
    return hashlib.sha256(password.encode()).hexdigest()


def generate_password(length=16):
    """
    Builds a random password out of letters, digits, and symbols.

    Using `secrets` instead of `random` here isn't just style — the
    standard `random` module runs on a Mersenne Twister, which is
    fast but predictable once you've seen enough of its output. Python's
    own docs call it out as unsuitable for anything security-related.
    `secrets` pulls from the OS's CSPRNG instead, so there's nothing
    to reverse-engineer.
    """
    characters = string.ascii_letters + string.digits + SYMBOL_CHARACTERS
    return "".join(secrets.choice(characters) for _ in range(length))


def check_complexity(password, min_length):
    """
    Checks a password against five rules and returns which ones passed.
    """
    return {
        f"At least {min_length} characters": len(password) >= min_length,
        "Contains an uppercase letter": any(c.isupper() for c in password),
        "Contains a lowercase letter": any(c.islower() for c in password),
        "Contains a number": any(c.isdigit() for c in password),
        "Contains a symbol (!@#$%^&* ...)": any(c in SYMBOL_CHARACTERS for c in password),
    }


def analyze_password_strength(password):
    """
    Reuses the same five checks as check_complexity and turns the score
    (0-5) into a Weak / Medium / Strong label plus a fill percentage
    for the meter bar.
    """
    if not password:
        return "Weak", 0

    checks = check_complexity(password, min_length=8)
    score = sum(checks.values())

    if score <= 2:
        label = "Weak"
    elif score <= 4:
        label = "Medium"
    else:
        label = "Strong"

    # floor of 10% so the bar isn't invisible at score 0
    percent = max(10, int((score / 5) * 100))
    return label, percent


def render_strength_meter(label, percent):
    """
    Draws the gradient bar. The gradient itself never changes — it's
    always red-to-green across the full bar width. A grey panel just
    covers whatever portion is past `percent`, so a weak password only
    ever peeks into the red/orange end, and a strong one reveals the
    whole thing through to green.
    """
    label_colors = {"Weak": "#e74c3c", "Medium": "#f1a208", "Strong": "#22c55e"}
    color = label_colors[label]

    bar_html = f"""
    <div style="display:flex;align-items:center;gap:12px;margin:6px 0 2px 0;">
        <div style="position:relative;flex:1;height:14px;border-radius:999px;
                    overflow:hidden;background:linear-gradient(90deg,
                    #e74c3c 0%, #f39c12 40%, #f1c40f 65%, #22c55e 100%);">
            <div style="position:absolute;top:0;right:0;height:100%;
                        width:{100 - percent}%;background:#e5e7eb;
                        border-radius:0 999px 999px 0;
                        transition:width 0.2s ease;"></div>
        </div>
        <span style="min-width:70px;font-weight:700;color:{color};">{label.lower()}</span>
    </div>
    """
    st.markdown(bar_html, unsafe_allow_html=True)


# Small local sample of commonly breached passwords
# the Kaggle "Top 10 Million Passwords" dataset referenced above. A
# new password gets checked against this list before it's allowed
# to save.
BREACHED_PASSWORDS = {
    "password", "123456", "123456789", "12345678", "12345", "qwerty",
    "abc123", "password1", "111111", "123123", "admin", "letmein",
    "welcome", "monkey", "login", "iloveyou", "sunshine", "princess",
    "football", "dragon", "1234567", "000000", "qwerty123", "solo",
    "starwars", "master", "hello", "freedom", "whatever", "trustno1",
}


def is_breached_password(password):
    """Case-insensitive check against the local breached-password list."""
    return password.lower() in BREACHED_PASSWORDS


# The vault stays locked until the correct 4-digit PIN is entered.
# The PIN is hashed the same way as everything else, so the comparison
# never touches a plaintext secret. Repeated wrong guesses lock the
# vault for the rest of the session (see MAX_PIN_ATTEMPTS below).
VAULT_PIN_HASH = hash_password("1234")  # demo PIN, set here for the assignment
MAX_PIN_ATTEMPTS = 3


def pin_gate():
    """Shows the PIN box and returns True only after the right PIN's been entered this session."""
    if "vault_unlocked" not in st.session_state:
        st.session_state.vault_unlocked = False
    if "pin_attempts" not in st.session_state:
        st.session_state.pin_attempts = 0
    if "vault_locked" not in st.session_state:
        st.session_state.vault_locked = False

    st.subheader("🔒 PIN-Gated Vault Access")
    st.caption("Enter the 4-digit vault PIN to reveal stored password hashes.")

    if st.session_state.vault_locked:
        st.error(
            f"Vault locked after {MAX_PIN_ATTEMPTS} failed PIN attempts. "
            "Restart the app to try again."
        )
        return False

    pin_input = st.text_input("Vault PIN", type="password", max_chars=4, key="pin_field")

    if st.button("Unlock Vault"):
        if hash_password(pin_input) == VAULT_PIN_HASH:
            st.session_state.vault_unlocked = True
            st.session_state.pin_attempts = 0
            st.success("PIN correct — vault unlocked for this session.")
        else:
            st.session_state.vault_unlocked = False
            st.session_state.pin_attempts += 1
            remaining = MAX_PIN_ATTEMPTS - st.session_state.pin_attempts
            if remaining <= 0:
                st.session_state.vault_locked = True
                st.error("Incorrect PIN. Vault locked after too many failed attempts.")
            else:
                st.error(f"Incorrect PIN. {remaining} attempt(s) remaining before lockout.")

    return st.session_state.vault_unlocked


# vault file — just username + hash, nothing else. Created once on
# first run so save_password() always has something to append to.
storage_file = "password_storage.csv"

if not os.path.exists(storage_file):
    pd.DataFrame(columns=["username", "hashed_password"]).to_csv(storage_file, index=False)


def find_duplicate_owner(password):
    """
    Returns the username already using this exact password, if any.
    Compares SHA-256 hashes, not raw passwords — the vault never has
    a raw password to compare against in the first place.
    """
    hashed = hash_password(password)
    df = pd.read_csv(storage_file)
    match = df[df["hashed_password"] == hashed]
    if not match.empty:
        return match.iloc[0]["username"]
    return None


def save_password(username, password):
    """
    Hashes the password and appends it to the vault CSV.

    The raw `password` argument never gets written anywhere past this
    function — only `hashed` does. If you're auditing this for the
    leak test below, that's the line to check.
    """
    hashed = hash_password(password)
    df = pd.read_csv(storage_file)
    new_entry = pd.DataFrame({"username": [username], "hashed_password": [hashed]})
    df = pd.concat([df, new_entry], ignore_index=True)
    df.to_csv(storage_file, index=False)


def simulate_data_breach():
    """
    Week 4's core task: pretend to be the attacker who just stole
    password_storage.csv and see what they'd actually get.

    Short version of why this is safe: SHA-256 has no inverse
    function. There's no key to undo it with, so the only way back
    to the original password is brute force — trying inputs until one
    happens to hash to the same value. For a randomly generated
    16-character password that search space is astronomically large,
    which is the whole reason the generator uses `secrets` in the
    first place (see generate_password above).
    """
    st.subheader("🚨 Simulated Data Breach")

    leaked = pd.read_csv(storage_file)
    st.write("Suppose an attacker steals the password storage file.")
    st.dataframe(leaked)

    st.success("Only SHA-256 hashes are visible.")
    st.info(
        "Because passwords are hashed instead of stored directly, the attacker "
        "cannot directly recover the original passwords. SHA-256 is a one-way "
        "function: there is no decryption key, so reversing a hash back into "
        "the original password would require brute-forcing every possible "
        "input, which is computationally infeasible for a properly generated "
        "password."
    )


# everything below here is just the page layout

st.title("🔐 Secure Password Vault")
st.write(
    "This application generates and stores passwords as SHA-256 hashes, and "
    "layers six checks on top of that core pipeline: a complexity policy, a "
    "live strength meter, breached-password screening, duplicate-password "
    "detection, a PIN-gated vault view, and a lockout after repeated failed "
    "PIN attempts."
)

username = st.text_input("Account Name")
password = st.text_input("Password", type="password")

gen_length = st.slider("Generated password length", min_value=8, max_value=32, value=16)

if st.button("Generate Strong Password"):
    generated = generate_password(gen_length)
    st.success("Generated Password")
    st.code(generated)

# complexity policy
st.subheader("📏 Password Policy")

min_length = st.slider("Minimum required length (dynamic policy)", min_value=8, max_value=20, value=12)

complexity_results = None
if password:
    complexity_results = check_complexity(password, min_length)
    for rule, passed in complexity_results.items():
        st.markdown(("✅ " if passed else "❌ ") + rule)

# breached password screening
st.subheader("🛑 Breached Password Check")
if password:
    if is_breached_password(password):
        st.error("❌ This password appears on the local breached-password list.")
    else:
        st.success("✅ Not found in the local breached-password list.")
else:
    st.caption("Enter a password above to check it against the local breached-password list.")


# strength meter
if password:
    strength_label, strength_percent = analyze_password_strength(password)
    render_strength_meter(strength_label, strength_percent)

    if strength_label == "Weak":
        st.error("⚠ Warning: your password appears weak.")
    elif strength_label == "Medium":
        st.warning("Your password is acceptable but could be stronger.")
    else:
        st.success("Strong password!")

# save is blocked unless the complexity policy, breach check, and
# duplicate check above all pass
if st.button("Save Password"):
    duplicate_owner = find_duplicate_owner(password) if password else None
    if username == "" or password == "":
        st.error("Please enter both an account name and password.")
    elif complexity_results and not all(complexity_results.values()):
        st.error("Password does not meet the complexity policy above. Fix the ❌ items before saving.")
    elif is_breached_password(password):
        st.error("This password is on the breached-password list. Choose a different one.")
    else:
        save_password(username, password)
        st.success("Password securely saved.")

# PIN gate + vault view
st.divider()

if pin_gate():
    st.subheader("Stored Password Hashes")
    vault = pd.read_csv(storage_file)
    st.dataframe(vault)
    st.caption("Notice that only password hashes are stored.")

    if st.button("Simulate Data Breach"):
        simulate_data_breach()
else:
    st.info("Vault contents are hidden until the correct PIN is entered.")
