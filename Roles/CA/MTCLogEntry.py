from dataclasses import dataclass
from enum import Enum
import numpy as np

# mainly used if parties want to extend the format
@dataclass
class MTCLogEntryExtension:
    extension_data: None


class MTCLogEntryType(Enum):
    null_entry = np.uint16(0) # 00 00
    tbs_cert_entry = np.uint16(1) # 00 01

class MTCLogEntry:
    def __init__(self):
        self.extensions = MTCLogEntryExtension
        self.type = MTCLogEntryType
        match type:
            case MTCLogEntryType.null_entry:
                None
            case MTCLogEntryType.tbs_cert_entry:
                tbs_cert_entry_data = 

def serialiseTBSCertEntry():
    return None