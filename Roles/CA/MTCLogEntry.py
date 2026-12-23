from dataclasses import dataclass
from enum import Enum
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from hashlib import sha256
from asn1crypto import core, keys, x509 as asn1_x509
import numpy as np

# mainly used if parties want to extend the format
@dataclass
class MTCLogEntryExtension:
    extension_data: None


class MTCLogEntryType(Enum):
    null_entry = np.uint16(0) # 00 00
    tbs_cert_entry = np.uint16(1) # 00 01

class MTCLogEntry:
    def __init__(self, TBSCertEntry):
        self.extensions = MTCLogEntryExtension
        self.type = MTCLogEntryType
        match type:
            case MTCLogEntryType.null_entry:
                None
            case MTCLogEntryType.tbs_cert_entry:
                self.tbs_cert_entry_data = serialiseTBSCertEntry(TBSCertEntry)

def serialiseTBSCertEntry(TBSCertEntry):
    return TBSCertEntry.dump()

# "To Be Signed" Certificate
class TBSCertificateLogEntry(core.Sequence):
    _fields = [
        ('version', asn1_x509.Version, {'explicit': 0, 'default': 'v1'}),
        ('issuer', asn1_x509.Name),
        ('validity', asn1_x509.Validity),
        ('subject', asn1_x509.Name),
        ('subjectPublicKeyAlgorithm', keys.PublicKeyAlgorithm),
        ('subjectPublicKeyInfoHash', core.OctetString),
        ('issuerUniqueID', core.OctetBitString, {'implicit': 1, 'optional': True}),
        ('subjectUniqueID', core.OctetBitString, {'implicit': 2, 'optional': True}),
        ('extensions', asn1_x509.Extensions, {'explicit': 3, 'optional': True}),
    ]

    @staticmethod
    def createTBSCertEntry(cert):
        parsed_cert = asn1_x509.Certificate.load(cert.public_bytes(Encoding.DER))
        tbs_certificate = parsed_cert['tbs_certificate']
        subject_public_key_info = tbs_certificate['subject_public_key_info']

        def optional_field(name):
            field = tbs_certificate[name]
            return field if field.native is not None else None

        return TBSCertificateLogEntry({
            'version': tbs_certificate['version'],
            'issuer': tbs_certificate['issuer'],
            'validity': tbs_certificate['validity'],
            'subject': tbs_certificate['subject'],
            'subjectPublicKeyAlgorithm': subject_public_key_info['algorithm'],
            'subjectPublicKeyInfoHash': sha256(subject_public_key_info.dump()).digest(),
            'issuerUniqueID': optional_field('issuer_unique_id'),
            'subjectUniqueID': optional_field('subject_unique_id'),
            'extensions': optional_field('extensions'),
        })