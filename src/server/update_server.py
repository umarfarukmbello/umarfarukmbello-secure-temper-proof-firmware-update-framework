"""
Secure Firmware Update Server
"""

import os
import json
import asyncio
import structlog
from datetime import datetime
from typing import Dict, List, Optional, Any

from ..crypto_utils import CryptoUtils
from .firmware_packager import FirmwarePackager
from .key_manager import KeyManager
from .audit_logger import AuditLogger
from .certificate_manager import CertificateManager

logger = structlog.get_logger(__name__)

class UpdateServer:
    def __init__(self, config: Dict[str, Any]):
        self.config = config
        self.crypto = CryptoUtils()
        self.packager = FirmwarePackager(self.crypto)
        self.key_manager = KeyManager(self.crypto, config.get('key_storage_path', 'keys/'))
        self.audit_logger = AuditLogger(config.get('log_path', 'logs/'))
        self.certificate_manager = CertificateManager(self.crypto, config.get('cert_path', 'certs/'))
        self.logger = logger.bind(component="UpdateServer", server_id=config.get('server_id', 'default'))
        self.is_running = False
        self.update_packages: Dict[str, Dict] = {}
        self.device_registrations: Dict[str, Dict] = {}
        self.logger.info("Update server initialized")
    
    async def start(self):
        self.logger.info("Starting update server")
        await self.key_manager.initialize()
        await self.certificate_manager.initialize()
        await self.audit_logger.initialize()
        await self._load_state()
        self.is_running = True
        self.logger.info("Update server started successfully")
    
    async def stop(self):
        self.logger.info("Stopping update server")
        await self._save_state()
        self.is_running = False
        self.logger.info("Update server stopped")
    
    async def create_update_package(self, firmware_file: str, version: str, target_devices: List[str], update_type: str = "full", rollback_version: Optional[str] = None) -> Dict[str, Any]:
        if not self.is_running: raise RuntimeError("Server is not running")
        self.logger.info("Creating update package", firmware_file=firmware_file, version=version)
        
        if not os.path.exists(firmware_file): raise FileNotFoundError(f"Firmware file not found: {firmware_file}")
        if not target_devices: raise ValueError("At least one target device must be specified")
        
        package_id = self._generate_package_id(version, target_devices)
        
        try:
            package_data = await self.packager.create_package(
                firmware_file=firmware_file,
                version=version,
                target_devices=target_devices,
                package_id=package_id,
                update_type=update_type,
                rollback_version=rollback_version
            )
            
            package_metadata = {
                'package_id': package_id,
                'version': version,
                'target_devices': target_devices,
                'file_path': package_data['file_path'],
                'status': 'created'
            }
            # Merge returned data
            package_metadata.update(package_data)
            
            self.update_packages[package_id] = package_metadata
            self.logger.info("Update package created successfully", package_id=package_id, file_path=package_data['file_path'])
            return package_metadata
        except Exception as e:
            self.logger.error("Failed to create update package", error=str(e))
            raise

    async def register_device(self, device_id: str, public_key: str, device_info: Dict[str, Any]) -> Dict[str, Any]:
        self.logger.info("Registering device", device_id=device_id)
        
        if not await self._validate_device(device_id, public_key):
            raise ValueError("Invalid device registration")
        
        certificate = await self.certificate_manager.generate_device_certificate(device_id, public_key, device_info)
        
        registration = {
            'device_id': device_id,
            'public_key': public_key,
            'certificate': certificate,
            'status': 'active',
            'registered_at': datetime.utcnow().isoformat()
        }
        self.device_registrations[device_id] = registration
        await self.audit_logger.log_event("device_registered", {'device_id': device_id, 'device_info': device_info})
        self.logger.info("Device registered successfully", device_id=device_id)
        return registration

    async def revoke_device(self, device_id: str, reason: str) -> bool:
        """Revoke a device's access."""
        self.logger.info("Revoking device", device_id=device_id, reason=reason)
        
        if device_id not in self.device_registrations:
            raise ValueError(f"Device {device_id} not registered")
            
        # Get certificate serial number
        cert_serial = self.device_registrations[device_id]['certificate']['serial_number']
        
        # Revoke certificate
        await self.certificate_manager.revoke_certificate(cert_serial, reason)
        
        # Update registration status
        self.device_registrations[device_id]['status'] = 'revoked'
        self.device_registrations[device_id]['revoked_at'] = datetime.utcnow().isoformat()
        
        await self.audit_logger.log_event("device_revoked", {'device_id': device_id, 'reason': reason})
        return True

    async def _validate_device(self, device_id: str, public_key: str) -> bool:
        if device_id in self.device_registrations: return False
        try:
            self.crypto.load_public_key(public_key.encode())
            return True
        except Exception: return False

    def _generate_package_id(self, version: str, target_devices: List[str]) -> str:
        timestamp = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
        device_hash = self.crypto.calculate_hash(','.join(sorted(target_devices)).encode()).hex()[:8]
        return f"pkg_{version}_{timestamp}_{device_hash}"

    async def _load_state(self): pass
    async def _save_state(self): pass