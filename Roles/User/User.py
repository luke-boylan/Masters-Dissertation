# User that requests cert issuance from CA
import botan3 as bt
import CA
# generic class in case we want to create multiple Users
class User:
    def __init__(self):
        self.pubKey = None
        self.privKey = None

def request_cert():
    CA.issue_cert()

def main():
    rng = bt.RandomNumberGenerator()
    privKey = bt.PrivateKey.create("RSA", '2048', rng)
    # get corresponding public key
    pubKey = privKey.get_public_key()

    # If pem is True, the result is a PEM encoded string. Otherwise it is a binary DER value.
    pem = privKey.export(True)   # PEM format (default)
    # der = private_key.export(False)  # DER format
    print(pem)
    # Export with encryption. in case we wanted the private keys to be encrypted locally
    #enc_pem = private_key.export_encrypted('password', rng, True)  # PEM
    request_cert()



if __name__ == "__main__":
    main()