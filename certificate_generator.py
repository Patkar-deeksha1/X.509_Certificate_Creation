import os
import sys
import getpass 
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509 import load_pem_x509_certificate 
from datetime import datetime, timedelta, timezone

SECRET_PASSWORD = "Crypto@123" 
print("🔒 Certificate Generation requires authorization.")
try:
    entered_password = getpass.getpass("Enter Secret Password: ")
except EOFError:
    print("\n❌ Input error.")
    sys.exit(1)

if entered_password != SECRET_PASSWORD:
    print("❌ Authorization Failed: Incorrect password.")
    sys.exit(1)

print("✅ Authorization Successful.\n")

FILENAME = "cert_input.txt"
file_path = Path(FILENAME)

if not file_path.exists():
    downloads_folder = Path.home() / "Downloads" / FILENAME
    if downloads_folder.exists():
        file_path = downloads_folder
    else:
        print("⚠️ 'cert_input.txt' not found.")
        sys.exit(1)

print(f"✅ Using input file: {file_path}")

with open(file_path, "r") as f:
    lines = [line.strip() for line in f.readlines() if line.strip()]

form_data = {}
for line in lines:
    if "=" in line:
        key, value = line.split("=", 1)
        form_data[key.strip()] = value.strip()

common_name = form_data.get("common_name", "localhost")
organization = form_data.get("organization", "MyOrg")
organizational_unit = form_data.get("organizational_unit", "MyUnit")
locality = form_data.get("locality", "City")
state = form_data.get("state", "State")
country = form_data.get("country", "IN")
try:
    validity_days = int(form_data.get("validity_days", "365"))
except ValueError:
    print("❌ Error: Validity days must be an integer.")
    sys.exit(1)

if not all([common_name, organization, state, country]):
    print("❌ Error: Required fields missing (CN, Organization, State, Country).")
    sys.exit(1)

print("🔑 Generating RSA key (2048 bits)...")
key = rsa.generate_private_key(public_exponent=65537, key_size=2048)

print("📜 Creating X.509 self-signed certificate...")

subject = issuer = x509.Name([
    x509.NameAttribute(NameOID.COUNTRY_NAME, country),
    x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, state),
    x509.NameAttribute(NameOID.LOCALITY_NAME, locality),
    x509.NameAttribute(NameOID.ORGANIZATION_NAME, organization),
    x509.NameAttribute(NameOID.ORGANIZATIONAL_UNIT_NAME, organizational_unit),
    x509.NameAttribute(NameOID.COMMON_NAME, common_name),
])

now = datetime.now(timezone.utc)
cert = (
    x509.CertificateBuilder()
    .subject_name(subject)
    .issuer_name(issuer)
    .public_key(key.public_key())
    .serial_number(x509.random_serial_number())
    .not_valid_before(now)
    .not_valid_after(now + timedelta(days=validity_days))
    
    .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
    .sign(key, hashes.SHA256()) 
)

with open("certificate.pem", "wb") as f:
    pem_cert_bytes = cert.public_bytes(serialization.Encoding.PEM) 
    f.write(pem_cert_bytes) 
    print(f"📁 Certificate saved as: certificate.pem")
    
with open("private_key.pem", "wb") as f:
    f.write(key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    ))
    print(f"📁 Private key saved as: private_key.pem")

valid_from = cert.not_valid_before_utc.strftime("%Y-%m-%d %H:%M:%S UTC")
valid_to = cert.not_valid_after_utc.strftime("%Y-%m-%d %H:%M:%S UTC")

print("\n✅ X.509 Certificate successfully created!")
print("\n🔍 Certificate Details:")
print(f"Common Name (CN): {common_name}")
print(f"Organization (O): {organization}")
print(f"Organizational Unit (OU): {organizational_unit}")
print(f"Locality (L): {locality}")
print(f"State (ST): {state}")
print(f"Country (C): {country}")
print(f"Validity: {validity_days} days")
print(f"Valid From: {valid_from}")
print(f"Valid To: {valid_to}")
print("\n-----------------------------------------------------")
print("DECODED CERTIFICATE INFORMATION (from certificate.pem)")
print("-----------------------------------------------------")
try:
    loaded_cert = load_pem_x509_certificate(pem_cert_bytes)
    cn_attrs = loaded_cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
    org_attrs = loaded_cert.subject.get_attributes_for_oid(NameOID.ORGANIZATION_NAME)
    if cn_attrs:
        print(f"Decoded CN: {cn_attrs[0].value}")
    if org_attrs:
        print(f"Decoded Organization: {org_attrs[0].value}")
    print(f"Decoded Valid Before: {loaded_cert.not_valid_before_utc.strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print(f"Decoded Valid After: {loaded_cert.not_valid_after_utc.strftime('%Y-%m-%d %H:%M:%S UTC')}")

    pub_key = loaded_cert.public_key()
    key_size = pub_key.key_size
    print(f"Public Key Algorithm: {pub_key.__class__.__name__} ({key_size} bits)")

    print(f"Serial Number: {loaded_cert.serial_number}")
    
except Exception as e:
    print(f"❌ Error during certificate decoding: {e}")