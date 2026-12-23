# User that requests cert issuance from CA
import botan3 as bt
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives.serialization import load_pem_public_key
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import hashes
import datetime
import CA
# generic class in case we want to create multiple Users
class User:
    def __init__(self):
        self.pubKey = None
        self.privKey = None

def request_cert(x509):
    CA.issue_cert(x509)

def main():
    one_day = datetime.timedelta(1, 0, 0)
    privKey = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    # get corresponding public key
    pubKey = privKey.public_key()

    # typically the user will call the ACME protocol which takes the users details and gives them to the CA to construct
    # the cert, but for our purposes we need those details already in an X.509 structure, so construct the cert on the client side
    # for now for simplicity
    
    # create Cert
    certBuilder = x509.CertificateBuilder()
    # creates Distinguished Name (DN)
    certBuilder = certBuilder.subject_name(x509.Name([ 
        x509.NameAttribute(NameOID.COMMON_NAME, 'Luke'),
    ]))
    certBuilder = certBuilder.issuer_name(x509.Name([ 
        x509.NameAttribute(NameOID.COMMON_NAME, 'CA'),
    ]))
    certBuilder = certBuilder.not_valid_before(datetime.datetime.today() - one_day)
    certBuilder = certBuilder.not_valid_after(datetime.datetime.today() + (one_day * 60))
    certBuilder = certBuilder.public_key(pubKey)
    # hash algorithm defines the algorithm used to generate the signature
    tempCert = certBuilder.sign(private_key = privKey, algorithm=hashes.SHA256())
    request_cert(tempCert)



if __name__ == "__main__":
    main()