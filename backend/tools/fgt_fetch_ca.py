"""Fetch the CA certificate that signed a FortiGate's HTTPS certificate, from the FortiGate itself.

For lab firewalls whose admin certificate comes from a private CA (e.g. "SIEM Lab CA") that the MCP server's host
does not trust yet. Run it yourself, once:

    read -rs "FGT_TOKEN?FortiGate API token: "; export FGT_TOKEN
    .venv/bin/python backend/tools/fgt_fetch_ca.py 172.31.255.1 --port 9443 --out backend/siem-lab-ca.pem

What it does:
  1. Reads the certificate the firewall presents on HTTPS.
  2. Reads CA and local certificates from the FortiOS API (GET only: /api/v2/cmdb/vpn.certificate/ca and /local).
  3. Keeps the one whose subject equals the firewall certificate's issuer, is a CA, and whose key verifiably
     signed the firewall certificate.
  4. Prints its SHA-256 fingerprint and saves it only after you confirm.

Trust on first use: steps 1-2 cannot verify the server yet (that is what the CA is for), so a machine-in-the-middle
could hand you its own pair. Compare the printed fingerprint with the one shown in the FortiGate GUI
(System > Certificates > the CA > View/Details) or from whoever runs the lab CA before answering "yes".
The token is read from the FGT_TOKEN environment variable and is never printed.
"""
from __future__ import annotations

import argparse
import os
import socket
import ssl
import sys

import httpx
from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa


def presented_cert(host: str, port: int) -> x509.Certificate:
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE  # deliberately unverified: see "Trust on first use" above
    with socket.create_connection((host, port), timeout=10) as s, ctx.wrap_socket(s, server_hostname=host) as t:
        return x509.load_der_x509_certificate(t.getpeercert(binary_form=True))


def signed_by(leaf: x509.Certificate, ca: x509.Certificate) -> bool:
    pub = ca.public_key()
    try:
        if isinstance(pub, rsa.RSAPublicKey):
            pub.verify(leaf.signature, leaf.tbs_certificate_bytes, padding.PKCS1v15(), leaf.signature_hash_algorithm)
        elif isinstance(pub, ec.EllipticCurvePublicKey):
            pub.verify(leaf.signature, leaf.tbs_certificate_bytes, ec.ECDSA(leaf.signature_hash_algorithm))
        else:
            return False
    except InvalidSignature:
        return False
    return True


def is_ca(cert: x509.Certificate) -> bool:
    try:
        return cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        return False


def fingerprint(cert: x509.Certificate) -> str:
    return cert.fingerprint(hashes.SHA256()).hex(":").upper()


def candidates(host: str, port: int, token: str) -> list[tuple[str, x509.Certificate, str]]:
    out = []
    with httpx.Client(base_url=f"https://{host}:{port}", verify=False, timeout=20,  # noqa: S501 (TOFU, see docstring)
                      headers={"Authorization": f"Bearer {token}", "Accept": "application/json"}) as c:
        for path, field in (("/api/v2/cmdb/vpn.certificate/ca", "ca"),
                            ("/api/v2/cmdb/vpn.certificate/local", "certificate")):
            r = c.get(path)
            if r.status_code == 401:
                sys.exit("authentication failed: check the token and that this machine is a trusted host")
            if r.status_code != 200:
                print(f"  {path}: HTTP {r.status_code} (skipped)")
                continue
            for e in r.json().get("results") or []:
                pem = (e.get(field) or "").strip()
                if "BEGIN CERTIFICATE" in pem:
                    try:
                        out.append((str(e.get("name")), x509.load_pem_x509_certificate(pem.encode()), pem))
                    except ValueError:
                        continue
    return out


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("host")
    ap.add_argument("--port", type=int, default=443)
    ap.add_argument("--out", required=True, help="where to write the CA certificate (PEM)")
    args = ap.parse_args()
    token = os.environ.get("FGT_TOKEN", "").strip()
    if not token:
        sys.exit("set FGT_TOKEN first:  read -rs \"FGT_TOKEN?FortiGate API token: \"; export FGT_TOKEN")

    leaf = presented_cert(args.host, args.port)
    print(f"Firewall certificate: subject={leaf.subject.rfc4514_string()}  issuer={leaf.issuer.rfc4514_string()}")
    if leaf.issuer == leaf.subject:
        sys.exit("The firewall certificate is self-signed: use it directly as ca_bundle, or install a CA-signed one.")

    matches = [(n, c, p) for n, c, p in candidates(args.host, args.port, token)
               if c.subject == leaf.issuer and is_ca(c) and signed_by(leaf, c)]
    if not matches:
        sys.exit(f"No CA named '{leaf.issuer.rfc4514_string()}' on the firewall signed its certificate. "
                 "Get the CA file from whoever runs the lab PKI.")
    name, ca, pem = matches[0]
    print(f"\nFound CA (FortiGate entry '{name}') that signed the firewall certificate:")
    print(f"  subject : {ca.subject.rfc4514_string()}")
    print(f"  expires : {ca.not_valid_after_utc:%Y-%m-%d}")
    print(f"  SHA-256 : {fingerprint(ca)}")
    print("\nCompare this fingerprint with the FortiGate GUI or the lab CA owner before trusting it.")
    if input("Save it? Type 'yes' to confirm: ").strip().lower() != "yes":
        sys.exit("Not saved.")
    with open(args.out, "w") as f:
        f.write(pem + "\n")
    print(f"Saved {args.out}. Add to the inventory entry:  ca_bundle: {os.path.abspath(args.out)}")


if __name__ == "__main__":
    main()
