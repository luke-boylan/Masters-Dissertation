# botan does not expose X.509 cert creation API's for python, requires cryptography lib
import cryptography
import MTCLogEntry
# CA specific code
class CA:
    def __init__(self):
        return None
    

def issue_cert(cert):
    MTCLogEntry = createMTCLogEntry(cert)

def addLogEntry():
    return None

def createMTCLogEntry(cert):
    TBSCertEntry = MTCLogEntry.TBSCertificateLogEntry.createTBSCertEntry(cert)
    return MTCLogEntry.MTCLogEntry(TBSCertEntry)