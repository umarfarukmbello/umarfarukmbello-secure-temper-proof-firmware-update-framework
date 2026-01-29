"""
Tests for server-side components.
"""

import pytest
import asyncio
import tempfile
import shutil
from pathlib import Path
from src.server.update_server import UpdateServer
from src.server.firmware_packager import FirmwarePackager
from src.server.key_manager import KeyManager
from src.server.audit_logger import AuditLogger
from src.server.certificate_manager import CertificateManager
from src.crypto_utils import CryptoUtils


class TestUpdateServer:
    """Test cases for UpdateServer class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self.config = {
            'server_id': 'test_server',
            'key_storage_path': f'{self.temp_dir}/keys',
            'log_path': f'{self.temp_dir}/logs',
            'cert_path': f'{self.temp_dir}/certs'
        }
        self.crypto = CryptoUtils()
        self.server = UpdateServer(self.config)
    
    def teardown_method(self):
        """Clean up test fixtures."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    @pytest.mark.asyncio
    async def test_server_initialization(self):
        """Test server initialization."""
        await self.server.start()
        assert self.server.is_running is True
        await self.server.stop()
    
    @pytest.mark.asyncio
    async def test_create_update_package(self):
        """Test update package creation."""
        await self.server.start()
        
        # Create a test firmware file
        firmware_file = f'{self.temp_dir}/test_firmware.bin'
        with open(firmware_file, 'wb') as f:
            f.write(b'Test firmware content')
        
        # Create update package
        package = await self.server.create_update_package(
            firmware_file=firmware_file,
            version='1.0.0',
            target_devices=['device1', 'device2']
        )
        
        assert package['version'] == '1.0.0'
        assert 'device1' in package['target_devices']
        assert 'device2' in package['target_devices']
        assert package['status'] == 'created'
        
        await self.server.stop()
    
    @pytest.mark.asyncio
    async def test_device_registration(self):
        """Test device registration."""
        await self.server.start()
        
        # Generate a test public key
        private_key, public_key = self.crypto.generate_rsa_key_pair()
        public_key_pem = self.crypto.serialize_public_key(public_key).decode()
        
        device_info = {
            'device_type': 'IoT',
            'organization': 'Test Org'
        }
        
        # Register device
        registration = await self.server.register_device(
            device_id='test_device',
            public_key=public_key_pem,
            device_info=device_info
        )
        
        assert registration['device_id'] == 'test_device'
        assert registration['status'] == 'active'
        
        await self.server.stop()
    
    @pytest.mark.asyncio
    async def test_device_revocation(self):
        """Test device revocation."""
        await self.server.start()
        
        # First register a device
        private_key, public_key = self.crypto.generate_rsa_key_pair()
        public_key_pem = self.crypto.serialize_public_key(public_key).decode()
        
        await self.server.register_device(
            device_id='test_device',
            public_key=public_key_pem,
            device_info={'device_type': 'IoT'}
        )
        
        # Revoke device
        result = await self.server.revoke_device('test_device', 'security_breach')
        assert result is True
        
        await self.server.stop()


class TestFirmwarePackager:
    """Test cases for FirmwarePackager class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.crypto = CryptoUtils()
        self.packager = FirmwarePackager(self.crypto)
        self.temp_dir = tempfile.mkdtemp()
    
    def teardown_method(self):
        """Clean up test fixtures."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    @pytest.mark.asyncio
    async def test_create_package(self):
        """Test firmware package creation."""
        # Create a test firmware file
        firmware_file = f'{self.temp_dir}/test_firmware.bin'
        with open(firmware_file, 'wb') as f:
            f.write(b'Test firmware content for package creation')
        
        # Create package
        package = await self.packager.create_package(
            firmware_file=firmware_file,
            version='1.0.0',
            target_devices=['device1', 'device2'],
            package_id='test_package_001',
            update_type='full'
        )
        
        assert package['package_id'] == 'test_package_001'
        assert package['version'] == '1.0.0'
        assert 'device1' in package['target_devices']
        assert 'device2' in package['target_devices']
        assert package['file_size'] > 0
        assert 'signature' in package
    
    @pytest.mark.asyncio
    async def test_verify_package(self):
        """Test package verification."""
        # Create a test firmware file
        firmware_file = f'{self.temp_dir}/test_firmware.bin'
        with open(firmware_file, 'wb') as f:
            f.write(b'Test firmware content for verification')
        
        # Create package
        package = await self.packager.create_package(
            firmware_file=firmware_file,
            version='1.0.0',
            target_devices=['device1'],
            package_id='test_package_verify'
        )
        
        # Verify package
        verification = await self.packager.verify_package(package['file_path'])
        
        assert verification['package_id'] == 'test_package_verify'
        assert verification['version'] == '1.0.0'
        assert verification['overall_valid'] is True
        assert verification['manifest_valid'] is True
        assert verification['signature_valid'] is True
        assert verification['files_valid'] is True
    
    @pytest.mark.asyncio
    async def test_extract_firmware(self):
        """Test firmware extraction from package."""
        # Create a test firmware file
        firmware_file = f'{self.temp_dir}/test_firmware.bin'
        original_content = b'Test firmware content for extraction'
        with open(firmware_file, 'wb') as f:
            f.write(original_content)
        
        # Create package
        package = await self.packager.create_package(
            firmware_file=firmware_file,
            version='1.0.0',
            target_devices=['device1'],
            package_id='test_package_extract'
        )
        
        # Extract firmware
        output_file = f'{self.temp_dir}/extracted_firmware.bin'
        extraction = await self.packager.extract_firmware(package['file_path'], output_file)
        
        assert extraction['package_id'] == 'test_package_extract'
        assert extraction['version'] == '1.0.0'
        assert extraction['firmware_size'] == len(original_content)
        
        # Verify extracted content
        with open(output_file, 'rb') as f:
            extracted_content = f.read()
        
        assert extracted_content == original_content


class TestKeyManager:
    """Test cases for KeyManager class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.crypto = CryptoUtils()
        self.temp_dir = tempfile.mkdtemp()
        self.key_manager = KeyManager(self.crypto, self.temp_dir)
    
    def teardown_method(self):
        """Clean up test fixtures."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    @pytest.mark.asyncio
    async def test_key_generation(self):
        """Test key pair generation."""
        await self.key_manager.initialize()
        
        # Generate RSA key pair
        key_id = await self.key_manager.generate_key_pair(
            key_type='RSA',
            key_size=2048,
            key_id='test_rsa_key',
            purpose='test'
        )
        
        assert key_id == 'test_rsa_key'
        
        # Retrieve key
        private_key = await self.key_manager.get_key(key_id, 'private')
        public_key = await self.key_manager.get_key(key_id, 'public')
        
        assert private_key.key_size == 2048
        assert public_key.key_size == 2048
    
    @pytest.mark.asyncio
    async def test_key_rotation(self):
        """Test key rotation."""
        await self.key_manager.initialize()
        
        # Generate initial key
        old_key_id = await self.key_manager.generate_key_pair(
            key_type='RSA',
            key_size=2048,
            key_id='test_key',
            purpose='test'
        )
        
        # Rotate key
        new_key_id = await self.key_manager.rotate_key(old_key_id)
        
        assert new_key_id != old_key_id
        
        # Check old key status
        old_metadata = self.key_manager.key_metadata[old_key_id]
        assert old_metadata['status'] == 'rotated'
        
        # Check new key status
        new_metadata = self.key_manager.key_metadata[new_key_id]
        assert new_metadata['status'] == 'active'
        assert new_metadata['rotation_count'] == 1
    
    @pytest.mark.asyncio
    async def test_key_revocation(self):
        """Test key revocation."""
        await self.key_manager.initialize()
        
        # Generate key
        key_id = await self.key_manager.generate_key_pair(
            key_type='RSA',
            key_size=2048,
            key_id='test_key',
            purpose='test'
        )
        
        # Revoke key
        result = await self.key_manager.revoke_key(key_id, 'security_breach')
        
        assert result is True
        
        # Check key status
        metadata = self.key_manager.key_metadata[key_id]
        assert metadata['status'] == 'revoked'
        assert metadata['revocation_reason'] == 'security_breach'
    
    @pytest.mark.asyncio
    async def test_list_keys(self):
        """Test key listing."""
        await self.key_manager.initialize()
        
        # Generate multiple keys
        await self.key_manager.generate_key_pair(
            key_type='RSA', key_id='key1', purpose='test1'
        )
        await self.key_manager.generate_key_pair(
            key_type='RSA', key_id='key2', purpose='test2'
        )
        
        # List all keys
        keys = await self.key_manager.list_keys()
        assert len(keys) == 2
        
        # List by purpose
        test1_keys = await self.key_manager.list_keys(purpose='test1')
        assert len(test1_keys) == 1
        assert test1_keys[0]['key_id'] == 'key1'
        
        # List by status
        active_keys = await self.key_manager.list_keys(status='active')
        assert len(active_keys) == 2


class TestAuditLogger:
    """Test cases for AuditLogger class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self.audit_logger = AuditLogger(self.temp_dir)
    
    def teardown_method(self):
        """Clean up test fixtures."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    @pytest.mark.asyncio
    async def test_log_event(self):
        """Test event logging."""
        await self.audit_logger.initialize()
        
        # Log an event
        result = await self.audit_logger.log_event(
            event_type='TEST_EVENT',
            details={'test': 'data', 'number': 42},
            severity='INFO',
            user_id='test_user',
            device_id='test_device'
        )
        
        assert result is True
        
        # Get logs
        logs = await self.audit_logger.get_logs()
        assert len(logs) == 1
        
        log_entry = logs[0]
        assert log_entry['event_type'] == 'TEST_EVENT'
        assert log_entry['severity'] == 'INFO'
        assert log_entry['user_id'] == 'test_user'
        assert log_entry['device_id'] == 'test_device'
        assert log_entry['details']['test'] == 'data'
        assert log_entry['details']['number'] == 42
    
    @pytest.mark.asyncio
    async def test_security_event_logging(self):
        """Test security event logging."""
        await self.audit_logger.initialize()
        
        # Log security event
        result = await self.audit_logger.log_security_event(
            event_type='AUTH_FAILED',
            details={'attempted_user': 'hacker'},
            threat_level='HIGH',
            user_id='hacker',
            device_id='test_device'
        )
        
        assert result is True
        
        # Get security events
        security_events = await self.audit_logger.get_security_events()
        assert len(security_events) == 1
        
        event = security_events[0]
        assert event['event_type'] == 'SECURITY_AUTH_FAILED'
        assert event['details']['threat_level'] == 'HIGH'
    
    @pytest.mark.asyncio
    async def test_event_statistics(self):
        """Test event statistics."""
        await self.audit_logger.initialize()
        
        # Log multiple events
        await self.audit_logger.log_event('EVENT1', {'data': 1})
        await self.audit_logger.log_event('EVENT1', {'data': 2})
        await self.audit_logger.log_event('EVENT2', {'data': 3})
        await self.audit_logger.log_security_event('SECURITY_EVENT', {'data': 4})
        
        # Get statistics
        stats = await self.audit_logger.get_event_statistics()
        
        assert stats['total_events'] == 4
        assert stats['event_types']['EVENT1'] == 2
        assert stats['event_types']['EVENT2'] == 1
        assert stats['security_events'] == 1
        assert stats['error_events'] == 0
        assert stats['warning_events'] == 0


class TestCertificateManager:
    """Test cases for CertificateManager class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.crypto = CryptoUtils()
        self.temp_dir = tempfile.mkdtemp()
        self.cert_manager = CertificateManager(self.crypto, self.temp_dir)
    
    def teardown_method(self):
        """Clean up test fixtures."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    @pytest.mark.asyncio
    async def test_ca_certificate_generation(self):
        """Test CA certificate generation."""
        await self.cert_manager.initialize()
        
        # Generate CA certificate
        ca_info = await self.cert_manager.generate_ca_certificate({
            'country': 'US',
            'state': 'CA',
            'locality': 'San Francisco',
            'organization': 'Test CA',
            'common_name': 'Test Root CA'
        })
        
        assert ca_info['serial_number'] is not None
        assert ca_info['subject']['organization'] == 'Test CA'
        assert ca_info['subject']['common_name'] == 'Test Root CA'
    
    @pytest.mark.asyncio
    async def test_device_certificate_generation(self):
        """Test device certificate generation."""
        await self.cert_manager.initialize()
        
        # Generate CA certificate first
        await self.cert_manager.generate_ca_certificate({
            'country': 'US',
            'organization': 'Test CA',
            'common_name': 'Test Root CA'
        })
        
        # Generate device certificate
        private_key, public_key = self.crypto.generate_rsa_key_pair()
        public_key_pem = self.crypto.serialize_public_key(public_key).decode()
        
        device_info = {
            'organization': 'Test Device Org',
            'device_type': 'IoT'
        }
        
        cert_info = await self.cert_manager.generate_device_certificate(
            device_id='test_device',
            public_key=public_key_pem,
            device_info=device_info
        )
        
        assert cert_info['device_id'] == 'test_device'
        assert cert_info['serial_number'] is not None
        assert cert_info['subject']['common_name'] == 'test_device'
        assert cert_info['status'] == 'active'
    
    @pytest.mark.asyncio
    async def test_certificate_revocation(self):
        """Test certificate revocation."""
        await self.cert_manager.initialize()
        
        # Generate CA certificate
        await self.cert_manager.generate_ca_certificate({
            'country': 'US',
            'organization': 'Test CA',
            'common_name': 'Test Root CA'
        })
        
        # Generate device certificate
        private_key, public_key = self.crypto.generate_rsa_key_pair()
        public_key_pem = self.crypto.serialize_public_key(public_key).decode()
        
        await self.cert_manager.generate_device_certificate(
            device_id='test_device',
            public_key=public_key_pem,
            device_info={'organization': 'Test'}
        )
        
        # Revoke certificate
        result = await self.cert_manager.revoke_certificate('test_device', 'key_compromise')
        
        assert result is True
        
        # Check certificate status
        revoked_certs = await self.cert_manager.list_certificates(status='revoked')
        assert len(revoked_certs) == 1
        assert revoked_certs[0]['device_id'] == 'test_device'
        assert revoked_certs[0]['status'] == 'revoked'