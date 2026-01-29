"""
Tests for client-side components.
"""

import json
import pytest
import asyncio
import tempfile
import shutil
from pathlib import Path
from unittest.mock import Mock, patch, AsyncMock
from src.client.firmware_client import FirmwareClient
from src.client.update_verifier import UpdateVerifier
from src.client.secure_storage import SecureStorage
from src.client.rollback_manager import RollbackManager
from src.crypto_utils import CryptoUtils


class TestFirmwareClient:
    """Test cases for FirmwareClient class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.temp_dir = tempfile.mkdtemp()
        self.crypto = CryptoUtils()
        self.device_id = 'test_device_001'
        self.server_url = 'https://test-server.example.com'
        
        self.config = {
            'current_version': '1.0.0',
            'storage_path': f'{self.temp_dir}/client_storage',
            'backup_path': f'{self.temp_dir}/backup'
        }
    
    def teardown_method(self):
        """Clean up test fixtures."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    @pytest.mark.asyncio
    async def test_client_initialization(self):
        """Test client initialization."""
        client = FirmwareClient(
            device_id=self.device_id,
            server_url=self.server_url,
            config=self.config
        )
        
        assert client.device_id == self.device_id
        assert client.server_url == self.server_url
        assert client.current_version == '1.0.0'
        assert client.update_available is False
        assert client.update_status == 'idle'
    
    @pytest.mark.asyncio
    async def test_get_device_info(self):
        """Test getting device information."""
        client = FirmwareClient(
            device_id=self.device_id,
            server_url=self.server_url,
            config=self.config
        )
        
        await client.initialize()
        
        device_info = await client.get_device_info()
        
        assert device_info['device_id'] == self.device_id
        assert device_info['current_version'] == '1.0.0'
        assert 'capabilities' in device_info
        assert 'storage_info' in device_info
        assert 'rollback_info' in device_info
    
    @pytest.mark.asyncio
    async def test_get_update_status(self):
        """Test getting update status."""
        client = FirmwareClient(
            device_id=self.device_id,
            server_url=self.server_url,
            config=self.config
        )
        
        await client.initialize()
        
        status = await client.get_update_status()
        
        assert status['device_id'] == self.device_id
        assert status['current_version'] == '1.0.0'
        assert status['update_available'] is False
        assert status['update_status'] == 'idle'
        assert 'available_backups' in status
    
    @pytest.mark.asyncio
    async def test_check_for_updates(self):
        """Test checking for updates."""
        client = FirmwareClient(
            device_id=self.device_id,
            server_url=self.server_url,
            config=self.config
        )
        
        await client.initialize()
        
        # Mock the server response
        mock_response = {
            'update_available': True,
            'latest_version': '1.1.0',
            'update_metadata': {
                'package_id': 'pkg_1.1.0_20230101_12345678',
                'version': '1.1.0'
            },
            'signature': 'mock_signature'
        }
        
        with patch('aiohttp.ClientSession.post') as mock_post:
            mock_post.return_value.__aenter__.return_value.status = 200
            mock_post.return_value.__aenter__.return_value.json = AsyncMock(return_value=mock_response)
            
            with patch.object(client, '_verify_server_response', return_value=True):
                result = await client.check_for_updates()
                
                assert result['update_available'] is True
                assert result['latest_version'] == '1.1.0'
                assert client.update_available is True
                assert client.update_metadata is not None
    
    @pytest.mark.asyncio
    async def test_download_update(self):
        """Test downloading update."""
        client = FirmwareClient(
            device_id=self.device_id,
            server_url=self.server_url,
            config=self.config
        )
        
        await client.initialize()
        
        # Set up update metadata
        client.update_metadata = {
            'package_id': 'test_package_001',
            'version': '1.1.0'
        }
        client.update_available = True
        
        with patch.object(client, '_download_package') as mock_download:
            mock_download.return_value = f'{self.temp_dir}/downloads/test_package_001/package.json'
            
            with patch.object(client.verifier, 'verify_package') as mock_verify:
                mock_verify.return_value = {
                    'overall_valid': True,
                    'package_size': 1024
                }
                
                result = await client.download_update()
                
                assert result['package_id'] == 'test_package_001'
                assert result['verification_result']['overall_valid'] is True
                assert client.download_progress == 100
                assert client.update_status == 'verified'
    
    @pytest.mark.asyncio
    async def test_install_update(self):
        """Test installing update."""
        client = FirmwareClient(
            device_id=self.device_id,
            server_url=self.server_url,
            config=self.config
        )
        
        await client.initialize()
        
        # Mock the package finding and installation
        with patch.object(client, '_find_package') as mock_find:
            mock_find.return_value = f'{self.temp_dir}/downloads/test_package_001/package.json'
            
            with patch.object(client, '_install_firmware') as mock_install:
                mock_install.return_value = {
                    'success': True,
                    'old_version': '1.0.0',
                    'new_version': '1.1.0'
                }
                
                with patch.object(client.rollback_manager, 'backup_current_firmware'):
                    result = await client.install_update()
                    
                    assert result['success'] is True
                    assert result['old_version'] == '1.0.0'
                    assert result['new_version'] == '1.1.0'
                    assert client.current_version == '1.1.0'
                    assert client.update_available is False
                    assert client.update_status == 'completed'
    
    @pytest.mark.asyncio
    async def test_rollback_update(self):
        """Test rolling back update."""
        client = FirmwareClient(
            device_id=self.device_id,
            server_url=self.server_url,
            config=self.config
        )
        
        await client.initialize()
        
        with patch.object(client.rollback_manager, 'rollback_to_version') as mock_rollback:
            mock_rollback.return_value = {
                'success': True,
                'current_version': '1.1.0',
                'restored_version': '1.0.0'
            }
            
            result = await client.rollback_update()
            
            assert result['success'] is True
            assert result['rolled_back_from'] == '1.1.0'
            assert result['rolled_back_to'] == '1.0.0'
            assert client.current_version == '1.0.0'
            assert client.update_status == 'rolled_back'


class TestUpdateVerifier:
    """Test cases for UpdateVerifier class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.crypto = CryptoUtils()
        self.verifier = UpdateVerifier(self.crypto)
        self.temp_dir = tempfile.mkdtemp()
    
    def teardown_method(self):
        """Clean up test fixtures."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    @pytest.mark.asyncio
    async def test_verify_package(self):
        """Test package verification."""
        # Create a test package structure
        package_dir = Path(self.temp_dir) / 'test_package'
        package_dir.mkdir()
        
        # Create metadata
        metadata = {
            'package_id': 'test_package_001',
            'version': '1.0.0',
            'created_at': '2023-01-01T00:00:00Z',
            'target_devices': ['device1'],
            'encryption': {
                'algorithm': 'AES-256-GCM',
                'key_size': 256,
                'nonce_size': 96
            },
            'signature': {
                'algorithm': 'RSA-2048-PSS',
                'hash_algorithm': 'SHA-256'
            }
        }
        
        with open(package_dir / 'metadata.json', 'w') as f:
            json.dump(metadata, f)
        
        # Create encrypted firmware
        encrypted_firmware = {
            'ciphertext': 'test_ciphertext',
            'nonce': 'test_nonce'
        }
        
        with open(package_dir / 'firmware.json', 'w') as f:
            json.dump(encrypted_firmware, f)
        
        # Create signature
        with open(package_dir / 'signature.bin', 'wb') as f:
            f.write(b'test_signature')
        
        # Create manifest
        manifest = {
            'package_id': 'test_package_001',
            'version': '1.0.0',
            'files': {
                'metadata.json': {
                    'size': 100,
                    'hash': 'test_hash'
                }
            },
            'integrity': {
                'package_hash': 'test_package_hash'
            }
        }
        
        with open(package_dir / 'manifest.json', 'w') as f:
            json.dump(manifest, f)
        
        # Verify package
        verification = await self.verifier.verify_package(str(package_dir))
        
        assert verification['package_id'] == 'test_package_001'
        assert verification['version'] == '1.0.0'
        assert 'checks' in verification
        assert 'overall_valid' in verification
    
    @pytest.mark.asyncio
    async def test_verify_firmware_integrity(self):
        """Test firmware integrity verification."""
        # Create a test firmware file
        firmware_file = f'{self.temp_dir}/test_firmware.bin'
        test_content = b'Test firmware content for integrity verification'
        
        with open(firmware_file, 'wb') as f:
            f.write(test_content)
        
        # Calculate expected hash
        expected_hash = self.crypto.calculate_hash(test_content).hex()
        
        # Verify integrity
        result = await self.verifier.verify_firmware_integrity(firmware_file, expected_hash)
        
        assert result['firmware_path'] == firmware_file
        assert result['expected_hash'] == expected_hash
        assert result['actual_hash'] == expected_hash
        assert result['hash_match'] is True
        assert result['verification_time'] is not None
    
    @pytest.mark.asyncio
    async def test_verify_signature_chain(self):
        """Test signature chain verification."""
        # Create a test package
        package_dir = Path(self.temp_dir) / 'test_package'
        package_dir.mkdir()
        
        metadata = {
            'package_id': 'test_package_001',
            'version': '1.0.0',
            'created_at': '2023-01-01T00:00:00Z',
            'target_devices': ['device1'],
            'signature': {
                'public_key': 'test_public_key'
            }
        }
        
        with open(package_dir / 'metadata.json', 'w') as f:
            json.dump(metadata, f)
        
        # Verify signature chain
        result = await self.verifier.verify_signature_chain(str(package_dir), 'test_ca_cert')
        
        assert 'valid' in result
        assert 'verification_time' in result
    
    @pytest.mark.asyncio
    async def test_extract_firmware(self):
        """Test firmware extraction."""
        # Create a test package
        package_dir = Path(self.temp_dir) / 'test_package'
        package_dir.mkdir()
        
        metadata = {
            'package_id': 'test_package_001',
            'version': '1.0.0',
            'created_at': '2023-01-01T00:00:00Z',
            'target_devices': ['device1']
        }
        
        with open(package_dir / 'metadata.json', 'w') as f:
            json.dump(metadata, f)
        
        encrypted_firmware = {
            'ciphertext': 'test_ciphertext',
            'nonce': 'test_nonce'
        }
        
        with open(package_dir / 'firmware.json', 'w') as f:
            json.dump(encrypted_firmware, f)
        
        # Mock the verification
        with patch.object(self.verifier, 'verify_package') as mock_verify:
            mock_verify.return_value = {'overall_valid': True}
            
            with patch.object(self.crypto, 'decrypt_data') as mock_decrypt:
                mock_decrypt.return_value = b'Extracted firmware content'
                
                output_path = f'{self.temp_dir}/extracted_firmware.bin'
                result = await self.verifier.extract_firmware(str(package_dir), output_path)
                
                assert result['package_id'] == 'test_package_001'
                assert result['version'] == '1.0.0'
                assert result['output_path'] == output_path
                assert result['success'] is True
                
                # Verify extracted file was created
                assert Path(output_path).exists()


class TestSecureStorage:
    """Test cases for SecureStorage class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.crypto = CryptoUtils()
        self.temp_dir = tempfile.mkdtemp()
        self.storage = SecureStorage(self.crypto, self.temp_dir)
    
    def teardown_method(self):
        """Clean up test fixtures."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    @pytest.mark.asyncio
    async def test_storage_initialization(self):
        """Test secure storage initialization."""
        await self.storage.initialize()
        
        assert self.storage.storage_path.exists()
        assert self.storage.salt_file.exists()
        assert self.storage.encryption_key is not None
    
    @pytest.mark.asyncio
    async def test_store_and_retrieve_secret(self):
        """Test storing and retrieving secrets."""
        await self.storage.initialize()
        
        # Store a secret
        result = await self.storage.store_secret(
            key='test_secret',
            value='secret_value',
            category='test'
        )
        
        assert result is True
        
        # Retrieve the secret
        retrieved_value = await self.storage.retrieve_secret('test_secret')
        
        assert retrieved_value == 'secret_value'
    
    @pytest.mark.asyncio
    async def test_store_and_retrieve_dict_secret(self):
        """Test storing and retrieving dictionary secrets."""
        await self.storage.initialize()
        
        # Store a dictionary secret
        test_dict = {'key1': 'value1', 'key2': 42, 'key3': [1, 2, 3]}
        
        result = await self.storage.store_secret(
            key='test_dict',
            value=test_dict,
            category='test'
        )
        
        assert result is True
        
        # Retrieve the secret
        retrieved_value = await self.storage.retrieve_secret('test_dict')
        
        assert retrieved_value == test_dict
    
    @pytest.mark.asyncio
    async def test_store_and_retrieve_key(self):
        """Test storing and retrieving cryptographic keys."""
        await self.storage.initialize()
        
        # Generate a test key
        private_key, public_key = self.crypto.generate_rsa_key_pair()
        
        # Store private key
        result = await self.storage.store_key(
            key_id='test_private_key',
            key_data=private_key,
            key_type='private'
        )
        
        assert result is True
        
        # Store public key
        result = await self.storage.store_key(
            key_id='test_public_key',
            key_data=public_key,
            key_type='public'
        )
        
        assert result is True
        
        # Retrieve private key
        retrieved_private = await self.storage.retrieve_key('test_private_key', 'private')
        assert retrieved_private is not None
        assert retrieved_private.key_size == 2048
        
        # Retrieve public key
        retrieved_public = await self.storage.retrieve_key('test_public_key', 'public')
        assert retrieved_public is not None
        assert retrieved_public.key_size == 2048
    
    @pytest.mark.asyncio
    async def test_store_and_retrieve_config(self):
        """Test storing and retrieving configuration."""
        await self.storage.initialize()
        
        # Store configuration
        config = {
            'server_url': 'https://test-server.example.com',
            'timeout': 30,
            'retries': 3,
            'features': ['ota', 'rollback']
        }
        
        result = await self.storage.store_config(config)
        assert result is True
        
        # Retrieve configuration
        retrieved_config = await self.storage.retrieve_config()
        assert retrieved_config == config
    
    @pytest.mark.asyncio
    async def test_list_secrets_and_keys(self):
        """Test listing secrets and keys."""
        await self.storage.initialize()
        
        # Store some secrets
        await self.storage.store_secret('secret1', 'value1', 'category1')
        await self.storage.store_secret('secret2', 'value2', 'category2')
        await self.storage.store_secret('secret3', 'value3', 'category1')
        
        # Store some keys
        private_key, public_key = self.crypto.generate_rsa_key_pair()
        await self.storage.store_key('key1', private_key, 'private')
        await self.storage.store_key('key2', public_key, 'public')
        
        # List all secrets
        secrets = await self.storage.list_secrets()
        assert len(secrets) == 3
        assert 'secret1' in secrets
        assert 'secret2' in secrets
        assert 'secret3' in secrets
        
        # List secrets by category
        category1_secrets = await self.storage.list_secrets('category1')
        assert len(category1_secrets) == 2
        assert 'secret1' in category1_secrets
        assert 'secret3' in category1_secrets
        
        # List all keys
        keys = await self.storage.list_keys()
        assert len(keys) == 2
        assert 'key1' in keys
        assert 'key2' in keys
        
        # List keys by type
        private_keys = await self.storage.list_keys('private')
        assert len(private_keys) == 1
        assert 'key1' in private_keys
        
        public_keys = await self.storage.list_keys('public')
        assert len(public_keys) == 1
        assert 'key2' in public_keys
    
    @pytest.mark.asyncio
    async def test_delete_secret_and_key(self):
        """Test deleting secrets and keys."""
        await self.storage.initialize()
        
        # Store a secret and key
        await self.storage.store_secret('test_secret', 'test_value')
        private_key, _ = self.crypto.generate_rsa_key_pair()
        await self.storage.store_key('test_key', private_key, 'private')
        
        # Delete secret
        result = await self.storage.delete_secret('test_secret')
        assert result is True
        
        # Verify secret is deleted
        retrieved = await self.storage.retrieve_secret('test_secret')
        assert retrieved is None
        
        # Delete key
        result = await self.storage.delete_key('test_key')
        assert result is True
        
        # Verify key is deleted
        retrieved = await self.storage.retrieve_key('test_key', 'private')
        assert retrieved is None
    
    @pytest.mark.asyncio
    async def test_get_storage_info(self):
        """Test getting storage information."""
        await self.storage.initialize()
        
        # Store some data
        await self.storage.store_secret('test_secret', 'test_value')
        private_key, _ = self.crypto.generate_rsa_key_pair()
        await self.storage.store_key('test_key', private_key, 'private')
        
        # Get storage info
        info = await self.storage.get_storage_info()
        
        assert 'storage_path' in info
        assert 'secrets_count' in info
        assert 'keys_count' in info
        assert 'file_sizes' in info
        assert info['secrets_count'] >= 1
        assert info['keys_count'] >= 1


class TestRollbackManager:
    """Test cases for RollbackManager class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.crypto = CryptoUtils()
        self.temp_dir = tempfile.mkdtemp()
        self.rollback_manager = RollbackManager(self.crypto, self.temp_dir)
    
    def teardown_method(self):
        """Clean up test fixtures."""
        shutil.rmtree(self.temp_dir, ignore_errors=True)
    
    @pytest.mark.asyncio
    async def test_rollback_manager_initialization(self):
        """Test rollback manager initialization."""
        await self.rollback_manager.initialize()
        
        assert self.rollback_manager.backup_path.exists()
        assert self.rollback_manager.backup_metadata_file.exists()
    
    @pytest.mark.asyncio
    async def test_backup_current_firmware(self):
        """Test backing up current firmware."""
        await self.rollback_manager.initialize()
        
        # Create a test firmware file
        firmware_dir = Path(self.temp_dir) / 'firmware'
        firmware_dir.mkdir()
        current_firmware = firmware_dir / 'current.bin'
        
        test_content = b'Test firmware content for backup'
        with open(current_firmware, 'wb') as f:
            f.write(test_content)
        
        # Backup firmware
        result = await self.rollback_manager.backup_current_firmware('1.0.0')
        
        assert result['backup_id'] is not None
        assert result['version'] == '1.0.0'
        assert result['firmware_size'] == len(test_content)
        assert result['success'] is True
        
        # Verify backup was created
        backup_dir = self.rollback_manager.backup_path / result['backup_id']
        assert backup_dir.exists()
        assert (backup_dir / 'metadata.json').exists()
        assert (backup_dir / 'firmware.enc').exists()
    
    @pytest.mark.asyncio
    async def test_list_backups(self):
        """Test listing backups."""
        await self.rollback_manager.initialize()
        
        # Create a test firmware file
        firmware_dir = Path(self.temp_dir) / 'firmware'
        firmware_dir.mkdir()
        current_firmware = firmware_dir / 'current.bin'
        
        test_content = b'Test firmware content for backup'
        with open(current_firmware, 'wb') as f:
            f.write(test_content)
        
        # Create multiple backups
        await self.rollback_manager.backup_current_firmware('1.0.0')
        await self.rollback_manager.backup_current_firmware('1.1.0')
        
        # List backups
        backups = await self.rollback_manager.list_backups()
        
        assert len(backups) == 2
        
        # Check backup details
        for backup in backups:
            assert 'version' in backup
            assert 'backup_id' in backup
            assert 'backup_time' in backup
            assert 'firmware_hash' in backup
            assert 'backup_exists' in backup
            assert 'files_complete' in backup
    
    @pytest.mark.asyncio
    async def test_get_rollback_info(self):
        """Test getting rollback information."""
        await self.rollback_manager.initialize()
        
        # Create a test firmware file
        firmware_dir = Path(self.temp_dir) / 'firmware'
        firmware_dir.mkdir()
        current_firmware = firmware_dir / 'current.bin'
        
        test_content = b'Test firmware content for backup'
        with open(current_firmware, 'wb') as f:
            f.write(test_content)
        
        # Create a backup
        await self.rollback_manager.backup_current_firmware('1.0.0')
        
        # Get rollback info
        info = await self.rollback_manager.get_rollback_info()
        
        assert 'current_version' in info
        assert 'available_backups' in info
        assert 'latest_backup' in info
        assert 'backup_path' in info
        assert 'max_backups' in info
        assert 'backups' in info
        assert info['available_backups'] == 1
    
    @pytest.mark.asyncio
    async def test_delete_backup(self):
        """Test deleting a backup."""
        await self.rollback_manager.initialize()
        
        # Create a test firmware file
        firmware_dir = Path(self.temp_dir) / 'firmware'
        firmware_dir.mkdir()
        current_firmware = firmware_dir / 'current.bin'
        
        test_content = b'Test firmware content for backup'
        with open(current_firmware, 'wb') as f:
            f.write(test_content)
        
        # Create a backup
        backup_result = await self.rollback_manager.backup_current_firmware('1.0.0')
        backup_id = backup_result['backup_id']
        
        # Delete backup
        result = await self.rollback_manager.delete_backup(backup_id)
        assert result is True
        
        # Verify backup was deleted
        backup_dir = self.rollback_manager.backup_path / backup_id
        assert not backup_dir.exists()
        
        # Verify backup is not in registry
        backups = await self.rollback_manager.list_backups()
        assert len(backups) == 0
    
    @pytest.mark.asyncio
    async def test_cleanup_old_backups(self):
        """Test cleaning up old backups."""
        await self.rollback_manager.initialize()
        
        # Create a test firmware file
        firmware_dir = Path(self.temp_dir) / 'firmware'
        firmware_dir.mkdir()
        current_firmware = firmware_dir / 'current.bin'
        
        test_content = b'Test firmware content for backup'
        with open(current_firmware, 'wb') as f:
            f.write(test_content)
        
        # Create more backups than the retention limit
        for i in range(7):  # More than max_backups (5)
            await self.rollback_manager.backup_current_firmware(f'1.0.{i}')
        
        # Clean up old backups
        stats = await self.rollback_manager.cleanup_old_backups()
        
        assert stats['total_backups'] == 7
        assert stats['backups_kept'] == 5
        assert stats['backups_deleted'] == 2
        
        # Verify only 5 backups remain
        backups = await self.rollback_manager.list_backups()
        assert len(backups) == 5
    
    @pytest.mark.asyncio
    async def test_verify_backup_integrity(self):
        """Test verifying backup integrity."""
        await self.rollback_manager.initialize()
        
        # Create a test firmware file
        firmware_dir = Path(self.temp_dir) / 'firmware'
        firmware_dir.mkdir()
        current_firmware = firmware_dir / 'current.bin'
        
        test_content = b'Test firmware content for backup'
        with open(current_firmware, 'wb') as f:
            f.write(test_content)
        
        # Create a backup
        backup_result = await self.rollback_manager.backup_current_firmware('1.0.0')
        backup_id = backup_result['backup_id']
        
        # Verify backup integrity
        verification = await self.rollback_manager.verify_backup_integrity(backup_id)
        
        assert verification['valid'] is True
        assert 'firmware_hash' in verification
        assert 'size' in verification
    
    @pytest.mark.asyncio
    async def test_rollback_to_version(self):
        """Test rolling back to a specific version."""
        await self.rollback_manager.initialize()
        
        # Create a test firmware file
        firmware_dir = Path(self.temp_dir) / 'firmware'
        firmware_dir.mkdir()
        current_firmware = firmware_dir / 'current.bin'
        
        # Create initial firmware
        initial_content = b'Initial firmware content'
        with open(current_firmware, 'wb') as f:
            f.write(initial_content)
        
        # Backup initial version
        await self.rollback_manager.backup_current_firmware('1.0.0')
        
        # Update firmware
        updated_content = b'Updated firmware content'
        with open(current_firmware, 'wb') as f:
            f.write(updated_content)
        
        # Backup updated version
        await self.rollback_manager.backup_current_firmware('1.1.0')
        
        # Rollback to initial version
        result = await self.rollback_manager.rollback_to_version('1.0.0')
        
        assert result['success'] is True
        assert result['rolled_back_to'] == '1.0.0'
        
        # Verify firmware was restored
        with open(current_firmware, 'rb') as f:
            restored_content = f.read()
        
        assert restored_content == initial_content