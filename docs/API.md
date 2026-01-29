# API Reference

This document provides comprehensive API documentation for the Secure and Tamper-Proof Firmware Update Framework.

## Table of Contents

- [Core Components](#core-components)
  - [CryptoUtils](#cryptoutils)
- [Server Components](#server-components)
  - [UpdateServer](#updateserver)
  - [FirmwarePackager](#firmwarepackager)
  - [KeyManager](#keymanager)
  - [CertificateManager](#certificatemanager)
  - [AuditLogger](#auditlogger)
- [Client Components](#client-components)
  - [FirmwareClient](#firmwareclient)
  - [UpdateVerifier](#updateverifier)
  - [SecureStorage](#securestorage)
  - [RollbackManager](#rollbackmanager)
- [Error Handling](#error-handling)
- [Configuration](#configuration)

## Core Components

### CryptoUtils

Core cryptographic utilities for the framework.

#### Methods

##### `generate_aes_key() -> bytes`
Generates a 256-bit AES key.

**Returns:** 32-byte AES key

**Example:**
```python
crypto = CryptoUtils()
key = crypto.generate_aes_key()
```

##### `generate_nonce() -> bytes`
Generates a 96-bit nonce for AES-GCM encryption.

**Returns:** 12-byte nonce

**Example:**
```python
nonce = crypto.generate_nonce()
```

##### `encrypt_data(data: bytes, key: bytes, nonce: bytes) -> dict`
Encrypts data using AES-256-GCM.

**Parameters:**
- `data`: Data to encrypt
- `key`: AES key (32 bytes)
- `nonce`: Nonce (12 bytes)

**Returns:** Dictionary with encrypted data

**Example:**
```python
encrypted = crypto.encrypt_data(b"secret", key, nonce)
```

##### `decrypt_data(encrypted_data: dict) -> bytes`
Decrypts data using AES-256-GCM.

**Parameters:**
- `encrypted_data`: Dictionary from encrypt_data()

**Returns:** Decrypted data

**Example:**
```python
decrypted = crypto.decrypt_data(encrypted)
```

##### `generate_rsa_key_pair(key_size: int = 2048) -> tuple`
Generates RSA key pair.

**Parameters:**
- `key_size`: Key size in bits (default: 2048)

**Returns:** (private_key, public_key) tuple

**Example:**
```python
private_key, public_key = crypto.generate_rsa_key_pair(2048)
```

##### `generate_ec_key_pair(curve: object = ec.SECP256R1()) -> tuple`
Generates EC key pair.

**Parameters:**
- `curve`: Elliptic curve (default: SECP256R1)

**Returns:** (private_key, public_key) tuple

**Example:**
```python
private_key, public_key = crypto.generate_ec_key_pair()
```

##### `sign_data(data: bytes, private_key: object) -> bytes`
Signs data using private key.

**Parameters:**
- `data`: Data to sign
- `private_key`: Private key object

**Returns:** Digital signature

**Example:**
```python
signature = crypto.sign_data(b"message", private_key)
```

##### `verify_signature(data: bytes, signature: bytes, public_key: object) -> bool`
Verifies digital signature.

**Parameters:**
- `data`: Original data
- `signature`: Digital signature
- `public_key`: Public key object

**Returns:** True if signature is valid

**Example:**
```python
is_valid = crypto.verify_signature(b"message", signature, public_key)
```

##### `calculate_hash(data: bytes) -> bytes`
Calculates SHA-256 hash.

**Parameters:**
- `data`: Data to hash

**Returns:** 32-byte hash

**Example:**
```python
hash_value = crypto.calculate_hash(b"data")
```

##### `serialize_private_key(private_key: object, password: bytes = None) -> bytes`
Serializes private key to PEM format.

**Parameters:**
- `private_key`: Private key object
- `password`: Optional password for encryption

**Returns:** PEM-encoded private key

**Example:**
```python
pem = crypto.serialize_private_key(private_key, b"password")
```

##### `serialize_public_key(public_key: object) -> bytes`
Serializes public key to PEM format.

**Parameters:**
- `public_key`: Public key object

**Returns:** PEM-encoded public key

**Example:**
```python
pem = crypto.serialize_public_key(public_key)
```

##### `load_private_key(pem_data: bytes, password: bytes = None) -> object`
Loads private key from PEM data.

**Parameters:**
- `pem_data`: PEM-encoded private key
- `password`: Optional password for decryption

**Returns:** Private key object

**Example:**
```python
private_key = crypto.load_private_key(pem_data, b"password")
```

##### `load_public_key(pem_data: bytes) -> object`
Loads public key from PEM data.

**Parameters:**
- `pem_data`: PEM-encoded public key

**Returns:** Public key object

**Example:**
```python
public_key = crypto.load_public_key(pem_data)
```

##### `generate_session_key() -> tuple`
Generates session key and nonce.

**Returns:** (session_key, nonce) tuple

**Example:**
```python
session_key, nonce = crypto.generate_session_key()
```

##### `derive_key_from_password(password: str, salt: bytes, iterations: int = 100000) -> bytes`
Derives key from password using PBKDF2.

**Parameters:**
- `password`: User password
- `salt`: Salt bytes
- `iterations`: PBKDF2 iterations (default: 100000)

**Returns:** Derived key

**Example:**
```python
key = crypto.derive_key_from_password("password", salt, 100000)
```

##### `validate_key_strength(key: bytes) -> dict`
Validates key strength.

**Parameters:**
- `key`: Key to validate

**Returns:** Validation results

**Example:**
```python
validation = crypto.validate_key_strength(key)
```

## Server Components

### UpdateServer

Main server component for managing firmware updates.

#### Methods

##### `__init__(config: dict)`
Initializes the update server.

**Parameters:**
- `config`: Server configuration dictionary

**Example:**
```python
config = {
    'server_id': 'update-server',
    'key_storage_path': 'keys/',
    'log_path': 'logs/',
    'cert_path': 'certs/'
}
server = UpdateServer(config)
```

##### `start() -> None`
Starts the server.

**Example:**
```python
await server.start()
```

##### `stop() -> None`
Stops the server.

**Example:**
```python
await server.stop()
```

##### `create_update_package(firmware_file: str, version: str, target_devices: list, package_id: str = None, update_type: str = 'full') -> dict`
Creates an update package.

**Parameters:**
- `firmware_file`: Path to firmware file
- `version`: Firmware version
- `target_devices`: List of target device IDs
- `package_id`: Optional package ID
- `update_type`: Update type ('full', 'delta', 'patch')

**Returns:** Package creation result

**Example:**
```python
package = await server.create_update_package(
    firmware_file='firmware.bin',
    version='1.0.0',
    target_devices=['device1', 'device2']
)
```

##### `register_device(device_id: str, public_key: str, device_info: dict) -> dict`
Registers a new device.

**Parameters:**
- `device_id`: Unique device identifier
- `public_key`: Device public key (PEM format)
- `device_info`: Device information dictionary

**Returns:** Registration result

**Example:**
```python
registration = await server.register_device(
    device_id='device123',
    public_key=public_key_pem,
    device_info={'device_type': 'IoT'}
)
```

##### `revoke_device(device_id: str, reason: str) -> bool`
Revokes a device.

**Parameters:**
- `device_id`: Device identifier
- `reason`: Revocation reason

**Returns:** True if successful

**Example:**
```python
result = await server.revoke_device('device123', 'security_breach')
```

##### `get_device_status(device_id: str) -> dict`
Gets device status.

**Parameters:**
- `device_id`: Device identifier

**Returns:** Device status information

**Example:**
```python
status = await server.get_device_status('device123')
```

##### `get_package_status(package_id: str) -> dict`
Gets package status.

**Parameters:**
- `package_id`: Package identifier

**Returns:** Package status information

**Example:**
```python
status = await server.get_package_status('pkg_123')
```

### FirmwarePackager

Handles firmware package creation and verification.

#### Methods

##### `__init__(crypto: CryptoUtils)`
Initializes the packager.

**Parameters:**
- `crypto`: CryptoUtils instance

**Example:**
```python
packager = FirmwarePackager(crypto)
```

##### `create_package(firmware_file: str, version: str, target_devices: list, package_id: str = None, update_type: str = 'full') -> dict`
Creates a firmware package.

**Parameters:**
- `firmware_file`: Path to firmware file
- `version`: Firmware version
- `target_devices`: List of target device IDs
- `package_id`: Optional package ID
- `update_type`: Update type

**Returns:** Package creation result

**Example:**
```python
package = await packager.create_package(
    firmware_file='firmware.bin',
    version='1.0.0',
    target_devices=['device1']
)
```

##### `verify_package(package_path: str) -> dict`
Verifies a firmware package.

**Parameters:**
- `package_path`: Path to package directory

**Returns:** Verification result

**Example:**
```python
verification = await packager.verify_package('/path/to/package')
```

##### `extract_firmware(package_path: str, output_file: str) -> dict`
Extracts firmware from package.

**Parameters:**
- `package_path`: Path to package directory
- `output_file`: Output file path

**Returns:** Extraction result

**Example:**
```python
result = await packager.extract_firmware('/path/to/package', 'firmware.bin')
```

### KeyManager

Manages cryptographic keys for the server.

#### Methods

##### `__init__(crypto: CryptoUtils, storage_path: str)`
Initializes the key manager.

**Parameters:**
- `crypto`: CryptoUtils instance
- `storage_path`: Key storage directory

**Example:**
```python
key_manager = KeyManager(crypto, 'keys/')
```

##### `initialize() -> None`
Initializes the key manager.

**Example:**
```python
await key_manager.initialize()
```

##### `generate_key_pair(key_type: str, key_size: int, key_id: str, purpose: str) -> str`
Generates a key pair.

**Parameters:**
- `key_type`: Key type ('RSA', 'EC')
- `key_size`: Key size in bits
- `key_id`: Key identifier
- `purpose`: Key purpose

**Returns:** Key identifier

**Example:**
```python
key_id = await key_manager.generate_key_pair(
    key_type='RSA',
    key_size=2048,
    key_id='server_key',
    purpose='signing'
)
```

##### `get_key(key_id: str, key_type: str) -> object`
Retrieves a key.

**Parameters:**
- `key_id`: Key identifier
- `key_type`: Key type ('private', 'public')

**Returns:** Key object

**Example:**
```python
private_key = await key_manager.get_key('server_key', 'private')
```

##### `rotate_key(key_id: str) -> str`
Rotates a key.

**Parameters:**
- `key_id`: Key identifier

**Returns:** New key identifier

**Example:**
```python
new_key_id = await key_manager.rotate_key('server_key')
```

##### `revoke_key(key_id: str, reason: str) -> bool`
Revokes a key.

**Parameters:**
- `key_id`: Key identifier
- `reason`: Revocation reason

**Returns:** True if successful

**Example:**
```python
result = await key_manager.revoke_key('server_key', 'compromise')
```

##### `list_keys(purpose: str = None, status: str = None) -> list`
Lists keys.

**Parameters:**
- `purpose`: Filter by purpose
- `status`: Filter by status

**Returns:** List of key information

**Example:**
```python
keys = await key_manager.list_keys(purpose='signing')
```

### CertificateManager

Manages X.509 certificates.

#### Methods

##### `__init__(crypto: CryptoUtils, cert_path: str)`
Initializes the certificate manager.

**Parameters:**
- `crypto`: CryptoUtils instance
- `cert_path`: Certificate storage directory

**Example:**
```python
cert_manager = CertificateManager(crypto, 'certs/')
```

##### `initialize() -> None`
Initializes the certificate manager.

**Example:**
```python
await cert_manager.initialize()
```

##### `generate_ca_certificate(ca_info: dict) -> dict`
Generates a CA certificate.

**Parameters:**
- `ca_info`: CA information dictionary

**Returns:** CA certificate information

**Example:**
```python
ca_info = {
    'country': 'US',
    'organization': 'My Company',
    'common_name': 'My Root CA'
}
result = await cert_manager.generate_ca_certificate(ca_info)
```

##### `generate_device_certificate(device_id: str, public_key: str, device_info: dict) -> dict`
Generates a device certificate.

**Parameters:**
- `device_id`: Device identifier
- `public_key`: Device public key (PEM format)
- `device_info`: Device information

**Returns:** Certificate information

**Example:**
```python
cert_info = await cert_manager.generate_device_certificate(
    device_id='device123',
    public_key=public_key_pem,
    device_info={'device_type': 'IoT'}
)
```

##### `revoke_certificate(device_id: str, reason: str) -> bool`
Revokes a certificate.

**Parameters:**
- `device_id`: Device identifier
- `reason`: Revocation reason

**Returns:** True if successful

**Example:**
```python
result = await cert_manager.revoke_certificate('device123', 'key_compromise')
```

##### `validate_certificate(device_id: str, certificate_pem: str) -> dict`
Validates a certificate.

**Parameters:**
- `device_id`: Device identifier
- `certificate_pem`: Certificate in PEM format

**Returns:** Validation result

**Example:**
```python
result = await cert_manager.validate_certificate('device123', cert_pem)
```

##### `list_certificates(status: str = None) -> list`
Lists certificates.

**Parameters:**
- `status`: Filter by status

**Returns:** List of certificate information

**Example:**
```python
certs = await cert_manager.list_certificates(status='active')
```

### AuditLogger

Handles security event logging.

#### Methods

##### `__init__(log_path: str)`
Initializes the audit logger.

**Parameters:**
- `log_path`: Log storage directory

**Example:**
```python
audit_logger = AuditLogger('logs/')
```

##### `initialize() -> None`
Initializes the audit logger.

**Example:**
```python
await audit_logger.initialize()
```

##### `log_event(event_type: str, details: dict, severity: str = 'INFO', user_id: str = None, device_id: str = None) -> bool`
Logs a security event.

**Parameters:**
- `event_type`: Type of event
- `details`: Event details
- `severity`: Event severity
- `user_id`: User identifier
- `device_id`: Device identifier

**Returns:** True if logged successfully

**Example:**
```python
result = await audit_logger.log_event(
    event_type='UPDATE_SUCCESS',
    details={'package_id': 'pkg_123'},
    severity='INFO',
    device_id='device123'
)
```

##### `log_security_event(event_type: str, details: dict, threat_level: str = 'MEDIUM', user_id: str = None, device_id: str = None) -> bool`
Logs a security event.

**Parameters:**
- `event_type`: Security event type
- `details`: Event details
- `threat_level`: Threat level
- `user_id`: User identifier
- `device_id`: Device identifier

**Returns:** True if logged successfully

**Example:**
```python
result = await audit_logger.log_security_event(
    event_type='AUTH_FAILED',
    details={'ip_address': '192.168.1.100'},
    threat_level='HIGH',
    device_id='device123'
)
```

##### `get_logs(event_type: str = None, severity_filter: list = None, start_time: datetime = None, end_time: datetime = None) -> list`
Gets logs.

**Parameters:**
- `event_type`: Filter by event type
- `severity_filter`: Filter by severity levels
- `start_time`: Start time filter
- `end_time`: End time filter

**Returns:** List of log entries

**Example:**
```python
logs = await audit_logger.get_logs(
    severity_filter=['HIGH', 'CRITICAL'],
    start_time=datetime.now() - timedelta(hours=24)
)
```

##### `get_security_events(threat_level_filter: list = None, start_time: datetime = None, end_time: datetime = None) -> list`
Gets security events.

**Parameters:**
- `threat_level_filter`: Filter by threat levels
- `start_time`: Start time filter
- `end_time`: End time filter

**Returns:** List of security events

**Example:**
```python
events = await audit_logger.get_security_events(
    threat_level_filter=['HIGH', 'CRITICAL']
)
```

##### `get_event_statistics() -> dict`
Gets event statistics.

**Returns:** Event statistics

**Example:**
```python
stats = await audit_logger.get_event_statistics()
```

## Client Components

### FirmwareClient

Main client component for firmware updates.

#### Methods

##### `__init__(device_id: str, server_url: str, config: dict)`
Initializes the firmware client.

**Parameters:**
- `device_id`: Device identifier
- `server_url`: Server URL
- `config`: Client configuration

**Example:**
```python
config = {
    'current_version': '1.0.0',
    'storage_path': 'client_storage/',
    'backup_path': 'backup/'
}
client = FirmwareClient('device123', 'https://server.example.com', config)
```

##### `initialize() -> None`
Initializes the client.

**Example:**
```python
await client.initialize()
```

##### `get_device_info() -> dict`
Gets device information.

**Returns:** Device information

**Example:**
```python
info = await client.get_device_info()
```

##### `get_update_status() -> dict`
Gets update status.

**Returns:** Update status information

**Example:**
```python
status = await client.get_update_status()
```

##### `check_for_updates() -> dict`
Checks for available updates.

**Returns:** Update availability information

**Example:**
```python
updates = await client.check_for_updates()
```

##### `download_update() -> dict`
Downloads available update.

**Returns:** Download result

**Example:**
```python
result = await client.download_update()
```

##### `install_update() -> dict`
Installs downloaded update.

**Returns:** Installation result

**Example:**
```python
result = await client.install_update()
```

##### `rollback_update(target_version: str = None) -> dict`
Rolls back to previous version.

**Parameters:**
- `target_version`: Target version (optional)

**Returns:** Rollback result

**Example:**
```python
result = await client.rollback_update('1.0.0')
```

### UpdateVerifier

Verifies firmware updates on the client side.

#### Methods

##### `__init__(crypto: CryptoUtils)`
Initializes the update verifier.

**Parameters:**
- `crypto`: CryptoUtils instance

**Example:**
```python
verifier = UpdateVerifier(crypto)
```

##### `verify_package(package_path: str) -> dict`
Verifies a firmware package.

**Parameters:**
- `package_path`: Path to package directory

**Returns:** Verification result

**Example:**
```python
result = await verifier.verify_package('/path/to/package')
```

##### `verify_firmware_integrity(firmware_path: str, expected_hash: str) -> dict`
Verifies firmware integrity.

**Parameters:**
- `firmware_path`: Path to firmware file
- `expected_hash`: Expected hash value

**Returns:** Integrity verification result

**Example:**
```python
result = await verifier.verify_firmware_integrity('firmware.bin', expected_hash)
```

##### `verify_signature_chain(package_path: str, ca_cert_path: str) -> dict`
Verifies signature chain.

**Parameters:**
- `package_path`: Path to package directory
- `ca_cert_path`: Path to CA certificate

**Returns:** Signature verification result

**Example:**
```python
result = await verifier.verify_signature_chain('/path/to/package', 'ca.crt')
```

##### `extract_firmware(package_path: str, output_path: str) -> dict`
Extracts firmware from package.

**Parameters:**
- `package_path`: Path to package directory
- `output_path`: Output file path

**Returns:** Extraction result

**Example:**
```python
result = await verifier.extract_firmware('/path/to/package', 'firmware.bin')
```

### SecureStorage

Manages secure storage of keys and secrets.

#### Methods

##### `__init__(crypto: CryptoUtils, storage_path: str)`
Initializes secure storage.

**Parameters:**
- `crypto`: CryptoUtils instance
- `storage_path`: Storage directory

**Example:**
```python
storage = SecureStorage(crypto, 'storage/')
```

##### `initialize(password: str = None) -> None`
Initializes secure storage.

**Parameters:**
- `password`: Optional password for encryption

**Example:**
```python
await storage.initialize('strong_password')
```

##### `store_secret(key: str, value: Union[str, dict], category: str = 'general') -> bool`
Stores a secret.

**Parameters:**
- `key`: Secret key
- `value`: Secret value (string or dict)
- `category`: Secret category

**Returns:** True if stored successfully

**Example:**
```python
result = await storage.store_secret('api_token', 'secret_value', 'authentication')
```

##### `retrieve_secret(key: str) -> Union[str, dict, None]`
Retrieves a secret.

**Parameters:**
- `key`: Secret key

**Returns:** Secret value or None

**Example:**
```python
value = await storage.retrieve_secret('api_token')
```

##### `store_key(key_id: str, key_data: object, key_type: str) -> bool`
Stores a cryptographic key.

**Parameters:**
- `key_id`: Key identifier
- `key_data`: Key object
- `key_type`: Key type ('private', 'public')

**Returns:** True if stored successfully

**Example:**
```python
result = await storage.store_key('device_key', private_key, 'private')
```

##### `retrieve_key(key_id: str, key_type: str) -> object`
Retrieves a cryptographic key.

**Parameters:**
- `key_id`: Key identifier
- `key_type`: Key type ('private', 'public')

**Returns:** Key object or None

**Example:**
```python
key = await storage.retrieve_key('device_key', 'private')
```

##### `store_config(config: dict) -> bool`
Stores configuration.

**Parameters:**
- `config`: Configuration dictionary

**Returns:** True if stored successfully

**Example:**
```python
result = await storage.store_config({'server_url': 'https://example.com'})
```

##### `retrieve_config() -> dict`
Retrieves configuration.

**Returns:** Configuration dictionary

**Example:**
```python
config = await storage.retrieve_config()
```

##### `list_secrets(category: str = None) -> list`
Lists stored secrets.

**Parameters:**
- `category`: Filter by category

**Returns:** List of secret keys

**Example:**
```python
secrets = await storage.list_secrets('authentication')
```

##### `list_keys(key_type: str = None) -> list`
Lists stored keys.

**Parameters:**
- `key_type`: Filter by key type

**Returns:** List of key identifiers

**Example:**
```python
keys = await storage.list_keys('private')
```

##### `delete_secret(key: str) -> bool`
Deletes a secret.

**Parameters:**
- `key`: Secret key

**Returns:** True if deleted successfully

**Example:**
```python
result = await storage.delete_secret('api_token')
```

##### `delete_key(key_id: str) -> bool`
Deletes a key.

**Parameters:**
- `key_id`: Key identifier

**Returns:** True if deleted successfully

**Example:**
```python
result = await storage.delete_key('device_key')
```

##### `get_storage_info() -> dict`
Gets storage information.

**Returns:** Storage information

**Example:**
```python
info = await storage.get_storage_info()
```

### RollbackManager

Manages firmware rollback functionality.

#### Methods

##### `__init__(crypto: CryptoUtils, backup_path: str = 'backup/')`
Initializes the rollback manager.

**Parameters:**
- `crypto`: CryptoUtils instance
- `backup_path`: Backup storage directory

**Example:**
```python
rollback_manager = RollbackManager(crypto, 'backup/')
```

##### `initialize() -> None`
Initializes the rollback manager.

**Example:**
```python
await rollback_manager.initialize()
```

##### `backup_current_firmware(version: str) -> dict`
Creates a backup of current firmware.

**Parameters:**
- `version`: Current firmware version

**Returns:** Backup creation result

**Example:**
```python
result = await rollback_manager.backup_current_firmware('1.0.0')
```

##### `rollback_to_version(target_version: str = None) -> dict`
Rolls back to a specific version.

**Parameters:**
- `target_version`: Target version (optional)

**Returns:** Rollback result

**Example:**
```python
result = await rollback_manager.rollback_to_version('1.0.0')
```

##### `list_backups() -> list`
Lists available backups.

**Returns:** List of backup information

**Example:**
```python
backups = await rollback_manager.list_backups()
```

##### `get_rollback_info() -> dict`
Gets rollback status information.

**Returns:** Rollback information

**Example:**
```python
info = await rollback_manager.get_rollback_info()
```

##### `delete_backup(backup_id: str) -> bool`
Deletes a specific backup.

**Parameters:**
- `backup_id`: Backup identifier

**Returns:** True if deleted successfully

**Example:**
```python
result = await rollback_manager.delete_backup('backup_123')
```

##### `cleanup_old_backups(keep_count: int = None) -> dict`
Cleans up old backups.

**Parameters:**
- `keep_count`: Number of backups to keep

**Returns:** Cleanup statistics

**Example:**
```python
stats = await rollback_manager.cleanup_old_backups(5)
```

##### `verify_backup_integrity(backup_id: str) -> dict`
Verifies backup integrity.

**Parameters:**
- `backup_id`: Backup identifier

**Returns:** Integrity verification result

**Example:**
```python
result = await rollback_manager.verify_backup_integrity('backup_123')
```

## Error Handling

### Common Exceptions

#### `SecurityError`
Raised for security-related errors.

**Example:**
```python
try:
    # Security-sensitive operation
    result = await secure_operation()
except SecurityError as e:
    print(f"Security error: {e}")
```

#### `ValidationError`
Raised for validation errors.

**Example:**
```python
try:
    # Validation operation
    result = await validate_data(data)
except ValidationError as e:
    print(f"Validation error: {e}")
```

#### `NetworkError`
Raised for network-related errors.

**Example:**
```python
try:
    # Network operation
    result = await network_operation()
except NetworkError as e:
    print(f"Network error: {e}")
```

#### `StorageError`
Raised for storage-related errors.

**Example:**
```python
try:
    # Storage operation
    result = await storage_operation()
except StorageError as e:
    print(f"Storage error: {e}")
```

### Error Response Format

All API methods return standardized error responses:

```python
{
    'success': False,
    'error': {
        'code': 'ERROR_CODE',
        'message': 'Human-readable error message',
        'details': 'Additional error details'
    }
}
```

## Configuration

### Server Configuration

```python
server_config = {
    'server_id': 'unique-server-id',
    'key_storage_path': 'path/to/keys/',
    'log_path': 'path/to/logs/',
    'cert_path': 'path/to/certs/',
    'max_package_size': 100 * 1024 * 1024,  # 100MB
    'session_timeout': 300,  # 5 minutes
    'max_concurrent_updates': 10,
    'tls_config': {
        'cert_file': 'server.crt',
        'key_file': 'server.key',
        'ca_file': 'ca.crt'
    }
}
```

### Client Configuration

```python
client_config = {
    'current_version': '1.0.0',
    'storage_path': 'path/to/client/storage/',
    'backup_path': 'path/to/backup/',
    'max_download_retries': 3,
    'download_timeout': 300,  # 5 minutes
    'verification_timeout': 60,  # 1 minute
    'backup_current_firmware': True,
    'rollback_enabled': True,
    'max_backups': 5
}
```

### Security Configuration

```python
security_config = {
    'tls_version': 'TLSv1.3',
    'cipher_suites': [
        'TLS_AES_256_GCM_SHA384',
        'TLS_CHACHA20_POLY1305_SHA256'
    ],
    'certificate_validation': True,
    'key_rotation_interval': 90,  # days
    'max_failed_attempts': 5,
    'session_timeout': 300  # seconds
}
```

This API reference provides comprehensive documentation for all components of the Secure and Tamper-Proof Firmware Update Framework. For implementation examples and usage patterns, refer to the quick start guide and example code.