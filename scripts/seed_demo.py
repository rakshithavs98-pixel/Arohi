"""Optional local demo data seeder for AROHI Zero-Trust IdP Mesh."""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from app.crypto.did import build_did, build_did_document, generate_ed25519_keypair, key_fingerprint
from app.services.container import ServiceContainer


def seed() -> None:
    svc = ServiceContainer()
    for uname, dname in [("rakshitha", "Rakshitha V S"), ("sec_officer", "SOC Analyst")]:
        _priv, pub = generate_ed25519_keypair()
        did = build_did(pub)
        if not svc.repo.get_identity(did):
            doc = build_did_document(did, uname, pub)
            svc.ledger.anchor_did(did, doc, event_type="DID_REGISTER")
            svc.repo.create_identity(did, uname, dname, pub, key_fingerprint(pub))
            svc.repo.record_audit("REGISTER", did, "127.0.0.1", 0, "ALLOW", f"Seeded demo identity {uname}")
            print(f"Seeded {uname} -> {did}")


if __name__ == "__main__":
    seed()
