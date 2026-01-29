"""
Secure Storage

This module provides secure storage capabilities for the firmware update client,
including encrypted key storage, secure configuration, and data protection.
"""

import os
import json
import asyncio
import structlog
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any, Union
from pathlib import Path
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec
from cryptography.exceptions import InvalidSignature

from ..crypto_utils import CryptoUtils

logger = structlog.get_logger(__name__)


class SecureStorage:
    """Provides secure storage for client data and keys."""
    
    def __init__(self, crypto: CryptoUtils, storage_path: str = "client_storage/"):
        """
        Initialize secure storage.
        
        Args:
            crypto: CryptoUtils instance for cryptographic operations
            storage_path: Path for secure storage
        """
        self.crypto = crypto
        self.storage_path = Path(storage_path)
        self.storage_path.mkdir(parents=True, exist_ok=True)
        
        self.logger = logger.bind(component="SecureStorage", storage_path=str(self.storage_path))
        
        # Storage configuration
        self.encryption_key = None
        self.salt_file = self.storage_path / "salt.bin"
        self.config_file = self.storage_path / "config.json"
        self.keys_file = self.storage_path / "keys.json"
        self.secrets_file = self.storage_path / "secrets.json"
        
        # Key derivation parameters
        self.kdf_iterations = 100000
        self.salt_size = 32
        
        self.logger.info("Secure storage initialized")
    
    async def initialize(self, password: Optional[str] = None):
        """
        Initialize secure storage.
        
        Args:
            password: Optional password for encryption (will use device-specific key if not provided)
        """
        self.logger.info("Initializing secure storage")
        
        # Generate or load salt
        if self.salt_file.exists():
            with open(self.salt_file, 'rb') as f:
                salt = f.read()
        else:
            salt = os.urandom(self.salt_size)
            with open(self.salt_file, 'wb') as f:
                f.write(salt)
        
        # Derive encryption key
        if password:
            self.encryption_key = self._derive_key_from_password(password, salt)
        else:
            # Use device-specific key derivation
            self.encryption_key = self._derive_device_key(salt)
        
        # Load existing data
        await self._load_storage()
        
        self.logger.info("Secure storage initialized successfully")
    
    async def store_secret(self, key: str, value: Union[str, Dict, List], 
                          category: str = "general") -> bool:
        """
        Store a secret value securely.
        
        Args:
            key: Secret key identifier
            value: Secret value to store
            category: Category for organization
            
        Returns:
            True if successfully stored
        """
        try:
            # Serialize value
            if isinstance(value, (dict, list)):
                value_str = json.dumps(value)
            else:
                value_str = str(value)
            
            # Encrypt value
            encrypted_data = self.crypto.encrypt_data(
                value_str.encode(),
                self.encryption_key
            )
            
            # Store in secrets file
            secrets = await self._load_secrets()
            secrets[key] = {
                'value': encrypted_data,
                'category': category,
                'created_at': datetime.utcnow().isoformat(),
                'updated_at': datetime.utcnow().isoformat()
            }
            
            await self._save_secrets(secrets)
            
            self.logger.debug("Secret stored successfully", key=key, category=category)
            
            return True
            
        except Exception as e:
            self.logger.error("Failed to store secret", key=key, error=str(e))
            return False
    
    async def retrieve_secret(self, key: str) -> Optional[Union[str, Dict, List]]:
        """
        Retrieve a secret value.
        
        Args:
            key: Secret key identifier
            
        Returns:
            Decrypted secret value or None if not found
        """
        try:
            secrets = await self._load_secrets()
            
            if key not in secrets:
                self.logger.warning("Secret not found", key=key)
                return None
            
            secret_data = secrets[key]
            encrypted_data = secret_data['value']
            
            # Decrypt value
            decrypted_data = self.crypto.decrypt_data(encrypted_data)
            value_str = decrypted_data.decode()
            
            # Parse JSON if it's a structured value
            try:
                return json.loads(value_str)
            except json.JSONDecodeError:
                return value_str
            
        except Exception as e:
            self.logger.error("Failed to retrieve secret", key=key, error=str(e))
            return None
    
    async def store_key(self, key_id: str, key_data: Union[rsa.RSAPrivateKey, rsa.RSAPublicKey, 
                                                         ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey],
                       key_type: str = "private") -> bool:
        """
        Store a cryptographic key securely.
        
        Args:
            key_id: Key identifier
            key_data: Cryptographic key object
            key_type: Type of key (private, public)
            
        Returns:
            True if successfully stored
        """
        try:
            # Serialize key
            if key_type == "private":
                key_pem = self.crypto.serialize_private_key(key_data)
            else:
                key_pem = self.crypto.serialize_public_key(key_data)
            
            # Encrypt key
            encrypted_key = self.crypto.encrypt_data(
                key_pem,
                self.encryption_key
            )
            
            # Store in keys file
            keys = await self._load_keys()
            keys[key_id] = {
                'key': encrypted_key,
                'type': key_type,
                'algorithm': type(key_data).__name__,
                'created_at': datetime.utcnow().isoformat()
            }
            
            await self._save_keys(keys)
            
            self.logger.debug("Key stored successfully", key_id=key_id, key_type=key_type)
            
            return True
            
        except Exception as e:
            self.logger.error("Failed to store key", key_id=key_id, error=str(e))
            return False
    
    async def retrieve_key(self, key_id: str, key_type: str = "private") -> Optional[Union[rsa.RSAPrivateKey, rsa.RSAPublicKey, 
                                                                                     ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]]:
        """
        Retrieve a cryptographic key.
        
        Args:
            key_id: Key identifier
            key_type: Type of key to retrieve (private, public)
            
        Returns:
            Cryptographic key object or None if not found
        """
        try:
            keys = await self._load_keys()
            
            if key_id not in keys:
                self.logger.warning("Key not found", key_id=key_id)
                return None
            
            key_data = keys[key_id]
            if key_data['type'] != key_type:
                self.logger.error("Key type mismatch", key_id=key_id, expected=key_type, actual=key_data['type'])
                return None
            
            encrypted_key = key_data['key']
            
            # Decrypt key
            decrypted_key = self.crypto.decrypt_data(encrypted_key)
            
            # Load key object
            if key_type == "private":
                return self.crypto.load_private_key(decrypted_key)
            else:
                return self.crypto.load_public_key(decrypted_key)
            
        except Exception as e:
            self.logger.error("Failed to retrieve key", key_id=key_id, error=str(e))
            return None
    
    async def store_config(self, config: Dict[str, Any]) -> bool:
        """
        Store configuration securely.
        
        Args:
            config: Configuration dictionary
            
        Returns:
            True if successfully stored
        """
        try:
            # Encrypt config
            config_str = json.dumps(config)
            encrypted_config = self.crypto.encrypt_data(
                config_str.encode(),
                self.encryption_key
            )
            
            # Store in config file
            with open(self.config_file, 'w') as f:
                json.dump({
                    'config': encrypted_config,
                    'created_at': datetime.utcnow().isoformat()
                }, f, indent=2)
            
            self.logger.debug("Configuration stored successfully")
            
            return True
            
        except Exception as e:
            self.logger.error("Failed to store configuration", error=str(e))
            return False
    
    async def retrieve_config(self) -> Optional[Dict[str, Any]]:
        """
        Retrieve configuration.
        
        Returns:
            Configuration dictionary or None if not found
        """
        try:
            if not self.config_file.exists():
                return None
            
            with open(self.config_file, 'r') as f:
                data = json.load(f)
            
            encrypted_config = data['config']
            decrypted_config = self.crypto.decrypt_data(encrypted_config)
            
            return json.loads(decrypted_config.decode())
            
        except Exception as e:
            self.logger.error("Failed to retrieve configuration", error=str(e))
            return None
    
    async def delete_secret(self, key: str) -> bool:
        """
        Delete a secret.
        
        Args:
            key: Secret key identifier
            
        Returns:
            True if successfully deleted
        """
        try:
            secrets = await self._load_secrets()
            
            if key in secrets:
                del secrets[key]
                await self._save_secrets(secrets)
                self.logger.debug("Secret deleted successfully", key=key)
                return True
            else:
                self.logger.warning("Secret not found for deletion", key=key)
                return False
            
        except Exception as e:
            self.logger.error("Failed to delete secret", key=key, error=str(e))
            return False
    
    async def delete_key(self, key_id: str) -> bool:
        """
        Delete a key.
        
        Args:
            key_id: Key identifier
            
        Returns:
            True if successfully deleted
        """
        try:
            keys = await self._load_keys()
            
            if key_id in keys:
                del keys[key_id]
                await self._save_keys(keys)
                self.logger.debug("Key deleted successfully", key_id=key_id)
                return True
            else:
                self.logger.warning("Key not found for deletion", key_id=key_id)
                return False
            
        except Exception as e:
            self.logger.error("Failed to delete key", key_id=key_id, error=str(e))
            return False
    
    async def list_secrets(self, category: Optional[str] = None) -> List[str]:
        """
        List stored secrets.
        
        Args:
            category: Optional category filter
            
        Returns:
            List of secret keys
        """
        try:
            secrets = await self._load_secrets()
            
            if category:
                return [key for key, data in secrets.items() if data.get('category') == category]
            else:
                return list(secrets.keys())
            
        except Exception as e:
            self.logger.error("Failed to list secrets", error=str(e))
            return []
    
    async def list_keys(self, key_type: Optional[str] = None) -> List[str]:
        """
        List stored keys.
        
        Args:
            key_type: Optional key type filter (private, public)
            
        Returns:
            List of key IDs
        """
        try:
            keys = await self._load_keys()
            
            if key_type:
                return [key_id for key_id, data in keys.items() if data.get('type') == key_type]
            else:
                return list(keys.keys())
            
        except Exception as e:
            self.logger.error("Failed to list keys", error=str(e))
            return []
    
    async def get_storage_info(self) -> Dict[str, Any]:
        """
        Get storage information.
        
        Returns:
            Storage statistics and information
        """
        try:
            secrets_count = len(await self._load_secrets())
            keys_count = len(await self._load_keys())
            
            # Get file sizes
            storage_info = {
                'storage_path': str(self.storage_path),
                'secrets_count': secrets_count,
                'keys_count': keys_count,
                'file_sizes': {}
            }
            
            for file_path in [self.salt_file, self.config_file, self.keys_file, self.secrets_file]:
                if file_path.exists():
                    storage_info['file_sizes'][file_path.name] = file_path.stat().st_size
            
            return storage_info
            
        except Exception as e:
            self.logger.error("Failed to get storage info", error=str(e))
            return {}
    
    async def backup_storage(self, backup_path: str) -> Dict[str, Any]:
        """
        Backup secure storage to a specified path.
        
        Args:
            backup_path: Path to store backup
            
        Returns:
            Backup results
        """
        backup_path = Path(backup_path)
        backup_path.mkdir(parents=True, exist_ok=True)
        
        self.logger.info("Backing up secure storage", backup_path=str(backup_path))
        
        backup_info = {
            'backup_time': datetime.utcnow().isoformat(),
            'backup_path': str(backup_path),
            'files_backed_up': 0
        }
        
        try:
            # Copy storage files
            import shutil
            
            files_to_backup = [
                self.salt_file,
                self.config_file,
                self.keys_file,
                self.secrets_file
            ]
            
            for file_path in files_to_backup:
                if file_path.exists():
                    backup_file = backup_path / file_path.name
                    shutil.copy2(file_path, backup_file)
                    backup_info['files_backed_up'] += 1
            
            # Create backup manifest
            manifest = {
                'backup_time': backup_info['backup_time'],
                'source_path': str(self.storage_path),
                'files': [f.name for f in files_to_backup if f.exists()]
            }
            
            manifest_file = backup_path / "backup_manifest.json"
            with open(manifest_file, 'w') as f:
                json.dump(manifest, f, indent=2)
            
            backup_info['manifest_file'] = str(manifest_file)
            
            self.logger.info("Secure storage backed up successfully", backup_info=backup_info)
            
            return backup_info
            
        except Exception as e:
            self.logger.error("Failed to backup secure storage", error=str(e))
            raise
    
    async def restore_storage(self, backup_path: str) -> Dict[str, Any]:
        """
        Restore secure storage from a backup.
        
        Args:
            backup_path: Path containing backup files
            
        Returns:
            Restore results
        """
        backup_path = Path(backup_path)
        
        if not backup_path.exists():
            raise FileNotFoundError(f"Backup path not found: {backup_path}")
        
        self.logger.info("Restoring secure storage from backup", backup_path=str(backup_path))
        
        restore_info = {
            'restore_time': datetime.utcnow().isoformat(),
            'backup_path': str(backup_path),
            'files_restored': 0,
            'files_failed': 0
        }
        
        try:
            # Copy backup files to storage path
            import shutil
            
            files_to_restore = ['salt.bin', 'config.json', 'keys.json', 'secrets.json']
            
            for filename in files_to_restore:
                backup_file = backup_path / filename
                if backup_file.exists():
                    storage_file = self.storage_path / filename
                    shutil.copy2(backup_file, storage_file)
                    restore_info['files_restored'] += 1
                else:
                    restore_info['files_failed'] += 1
                    self.logger.warning("Backup file not found", filename=filename)
            
            self.logger.info("Secure storage restored successfully", restore_info=restore_info)
            
            return restore_info
            
        except Exception as e:
            self.logger.error("Failed to restore secure storage", error=str(e))
            raise
    
    def _derive_key_from_password(self, password: str, salt: bytes) -> bytes:
        """Derive encryption key from password."""
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=self.kdf_iterations,
            backend=self.crypto.crypto_backend
        )
        return kdf.derive(password.encode())
    
    def _derive_device_key(self, salt: bytes) -> bytes:
        """Derive device-specific encryption key."""
        # In a real implementation, this would use device-specific entropy
        # For now, use a fixed device identifier
        device_id = "firmware_update_client"
        return self._derive_key_from_password(device_id, salt)
    
    async def _load_storage(self):
        """Load existing storage data."""
        await self._load_secrets()
        await self._load_keys()
    
    async def _load_secrets(self) -> Dict[str, Any]:
        """Load secrets from storage."""
        if self.secrets_file.exists():
            with open(self.secrets_file, 'r') as f:
                return json.load(f)
        return {}
    
    async def _save_secrets(self, secrets: Dict[str, Any]):
        """Save secrets to storage."""
        with open(self.secrets_file, 'w') as f:
            json.dump(secrets, f, indent=2)
    
    async def _load_keys(self) -> Dict[str, Any]:
        """Load keys from storage."""
        if self.keys_file.exists():
            with open(self.keys_file, 'r') as f:
                return json.load(f)
        return {}
    
    async def _save_keys(self, keys: Dict[str, Any]):
        """Save keys to storage."""
        with open(self.keys_file, 'w') as f:
            json.dump(keys, f, indent=2)