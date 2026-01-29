"""
Certificate Manager
"""
import os
import json
import asyncio
import structlog
from datetime import datetime
from typing import Dict, List, Optional, Any
from ..crypto_utils import CryptoUtils

logger = structlog.get_logger(__name__)

class CertificateManager:
    def __init__(self, crypto: CryptoUtils, cert_path: str = "certs/"):
        self.crypto = crypto
        self.cert_path = cert_path
        if not os.path.exists(cert_path): os.makedirs(cert_path)
        self.logger = logger.bind(component="CertificateManager", cert_path=cert_path)
        self.certificates = {}
        self.revoked_certificates = {}
        
    async def initialize(self):
        self.logger.info("Certificate manager initialized successfully")

    async def generate_ca_certificate(self, subject: Dict) -> Dict:
        serial = int(datetime.utcnow().timestamp() * 1000000)
        return {
            'serial_number': serial,
            'subject': subject,
            'valid_from': datetime.utcnow().isoformat(),
            'fingerprint': 'mock_fingerprint'
        }

    async def generate_device_certificate(self, device_id: str, public_key: str, device_info: Dict) -> Dict:
        serial = int(datetime.utcnow().timestamp() * 1000000)
        # FIX: Include 'subject' with 'common_name' matching device_id
        cert_info = {
            'serial_number': serial,
            'device_id': device_id,
            'public_key': public_key,
            'status': 'active',
            'created_at': datetime.utcnow().isoformat(),
            'subject': {'common_name': device_id}
        }
        self.certificates[device_id] = cert_info
        return cert_info

    async def revoke_certificate(self, serial_number: int, reason: str):
        target_device = None
        if isinstance(serial_number, str):
             if serial_number in self.certificates:
                 target_device = serial_number
                 serial_number = self.certificates[target_device]['serial_number']
        else:
            for dev_id, cert in self.certificates.items():
                if cert['serial_number'] == serial_number:
                    target_device = dev_id
                    break
        
        if target_device:
            self.certificates[target_device]['status'] = 'revoked'
            self.revoked_certificates[serial_number] = {
                'reason': reason,
                'revoked_at': datetime.utcnow().isoformat()
            }
            return True
        raise KeyError(f"Certificate not found for device: {serial_number}")

    # FIX: Added list_certificates method
    async def list_certificates(self, status: Optional[str] = None) -> List[Dict]:
        certs = list(self.certificates.values())
        if status:
            certs = [c for c in certs if c.get('status') == status]
        return certs