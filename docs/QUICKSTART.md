# Quick Start Guide

This guide will help you get started with the Secure and Tamper-Proof Firmware Update Framework.

## Prerequisites

- Python 3.8 or higher
- pip package manager
- Network access for dependencies

## Installation

### 1. Clone or Download the Framework

```bash
# If using git
git clone <repository-url>
cd secure-temper-proof-firmware-update-framework

# Or download and extract the framework files
```

### 2. Install Dependencies

```bash
pip install -r requirements.txt
```

### 3. Verify Installation

```bash
python -c "from src.crypto_utils import CryptoUtils; print('Framework installed successfully')"
```

## Basic Usage

### Server Setup

#### 1. Initialize the Update Server

```python
from src.server.update_server import UpdateServer
import asyncio

async def setup_server():
    # Server configuration
    config = {
        'server_id': 'firmware-update-server',
        'key_storage_path': 'keys/',
        'log_path': 'logs/',
        'cert_path': 'certs/'
    }
    
    # Initialize server
    server = UpdateServer(config)
    await server.start()
    
    print("Server initialized successfully")
    return server

# Run the setup
server = asyncio.run(setup_server())
```

#### 2. Create Your First Update Package

```python
async def create_update_package():
    # Path to your firmware file
    firmware_file = 'path/to/your/firmware.bin'
    
    # Create update package
    package = await server.create_update_package(
        firmware_file=firmware_file,
        version='1.0.0',
        target_devices=['device1', 'device2', 'device3'],
        update_type='full'
    )
    
    print(f"Package created: {package['package_id']}")
    print(f"Package version: {package['version']}")
    print(f"Target devices: {package['target_devices']}")
    
    return package

# Create the package
package = asyncio.run(create_update_package())
```

#### 3. Register Devices

```python
async def register_devices():
    # Generate device keys
    from src.crypto_utils import CryptoUtils
    crypto = CryptoUtils()
    
    # Register multiple devices
    devices = []
    for i in range(3):
        device_id = f'device{i+1}'
        private_key, public_key = crypto.generate_rsa_key_pair()
        public_key_pem = crypto.serialize_public_key(public_key).decode()
        
        device_info = {
            'device_type': 'IoT Sensor',
            'organization': 'Your Company',
            'location': f'Location {i+1}'
        }
        
        registration = await server.register_device(
            device_id=device_id,
            public_key=public_key_pem,
            device_info=device_info
        )
        
        devices.append(registration)
        print(f"Device {device_id} registered successfully")
    
    return devices

# Register devices
devices = asyncio.run(register_devices())
```

### Client Setup

#### 1. Initialize the Firmware Client

```python
from src.client.firmware_client import FirmwareClient

def setup_client():
    # Client configuration
    config = {
        'current_version': '0.9.0',  # Current firmware version on device
        'storage_path': 'client_storage/',
        'backup_path': 'backup/'
    }
    
    # Initialize client
    client = FirmwareClient(
        device_id='device1',
        server_url='https://your-server.example.com',
        config=config
    )
    
    # Initialize client components
    asyncio.run(client.initialize())
    
    print("Client initialized successfully")
    return client

# Setup client
client = setup_client()
```

#### 2. Check for Updates

```python
async def check_for_updates(client):
    # Check for available updates
    update_info = await client.check_for_updates()
    
    if update_info['update_available']:
        print(f"Update available!")
        print(f"Current version: {update_info['current_version']}")
        print(f"Latest version: {update_info['latest_version']}")
        print(f"Package ID: {update_info['update_metadata']['package_id']}")
        
        return True
    else:
        print("No updates available")
        return False

# Check for updates
has_update = asyncio.run(check_for_updates(client))
```

#### 3. Download and Install Update

```python
async def download_and_install_update(client):
    if has_update:
        # Download update
        print("Downloading update...")
        download_result = await client.download_update()
        
        if download_result['verification_result']['overall_valid']:
            print("Update downloaded and verified successfully")
            
            # Install update
            print("Installing update...")
            install_result = await client.install_update()
            
            if install_result['success']:
                print(f"Update installed successfully!")
                print(f"New version: {install_result['new_version']}")
            else:
                print("Update installation failed")
                # Attempt rollback
                print("Attempting rollback...")
                rollback_result = await client.rollback_update()
                if rollback_result['success']:
                    print("Rollback successful")
        else:
            print("Update verification failed")

# Download and install
if has_update:
    asyncio.run(download_and_install_update(client))
```

## Complete Example

Here's a complete example that demonstrates the full update process:

```python
import asyncio
from src.crypto_utils import CryptoUtils
from src.server.update_server import UpdateServer
from src.client.firmware_client import FirmwareClient

async def main():
    # 1. Setup Server
    print("=== Setting up Server ===")
    server_config = {
        'server_id': 'demo-server',
        'key_storage_path': 'demo_keys/',
        'log_path': 'demo_logs/',
        'cert_path': 'demo_certs/'
    }
    
    server = UpdateServer(server_config)
    await server.start()
    
    # 2. Register a test device
    crypto = CryptoUtils()
    private_key, public_key = crypto.generate_rsa_key_pair()
    public_key_pem = crypto.serialize_public_key(public_key).decode()
    
    device_info = {
        'device_type': 'Demo Device',
        'organization': 'Demo Company'
    }
    
    await server.register_device(
        device_id='demo_device',
        public_key=public_key_pem,
        device_info=device_info
    )
    
    # 3. Create a test firmware file
    with open('demo_firmware.bin', 'wb') as f:
        f.write(b'Demo firmware content for testing')
    
    # 4. Create update package
    package = await server.create_update_package(
        firmware_file='demo_firmware.bin',
        version='1.0.0',
        target_devices=['demo_device']
    )
    
    print(f"Created package: {package['package_id']}")
    
    # 5. Setup Client
    print("\n=== Setting up Client ===")
    client_config = {
        'current_version': '0.9.0',
        'storage_path': 'demo_client_storage/',
        'backup_path': 'demo_backup/'
    }
    
    client = FirmwareClient(
        device_id='demo_device',
        server_url='https://demo-server.example.com',
        config=client_config
    )
    await client.initialize()
    
    # 6. Check for updates
    print("\n=== Checking for Updates ===")
    update_info = await client.check_for_updates()
    
    if update_info['update_available']:
        print(f"Update found: {update_info['latest_version']}")
        
        # 7. Download update
        print("\n=== Downloading Update ===")
        download_result = await client.download_update()
        
        if download_result['verification_result']['overall_valid']:
            print("Update verified successfully")
            
            # 8. Install update
            print("\n=== Installing Update ===")
            install_result = await client.install_update()
            
            if install_result['success']:
                print(f"Update installed! New version: {install_result['new_version']}")
            else:
                print("Update installation failed")
        else:
            print("Update verification failed")
    else:
        print("No updates available")
    
    # Cleanup
    await server.stop()

if __name__ == "__main__":
    asyncio.run(main())
```

## Testing the Framework

### Run Unit Tests

```bash
# Run all tests
pytest tests/

# Run specific test categories
pytest tests/test_crypto_utils.py
pytest tests/test_server_components.py
pytest tests/test_client_components.py

# Run with verbose output
pytest tests/ -v

# Run security-specific tests
pytest tests/ -k "security or crypto"
```

### Test Coverage

```bash
# Install coverage tool
pip install coverage

# Run tests with coverage
coverage run -m pytest tests/
coverage report
coverage html  # Generate HTML coverage report
```

## Configuration Options

### Server Configuration

```python
server_config = {
    'server_id': 'your-server-name',
    'key_storage_path': 'path/to/keys/',
    'log_path': 'path/to/logs/',
    'cert_path': 'path/to/certs/',
    'max_package_size': 100 * 1024 * 1024,  # 100MB
    'session_timeout': 300,  # 5 minutes
    'max_concurrent_updates': 10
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
    'backup_current_firmware': True
}
```

## Troubleshooting

### Common Issues

1. **Import Errors**
   ```bash
   # Ensure all dependencies are installed
   pip install -r requirements.txt
   
   # Check Python path
   python -c "import sys; print(sys.path)"
   ```

2. **Permission Errors**
   ```bash
   # Ensure write permissions for storage directories
   chmod 755 keys/ logs/ certs/ client_storage/ backup/
   ```

3. **Network Issues**
   ```python
   # Test network connectivity
   import requests
   response = requests.get('https://httpbin.org/ip')
   print(response.json())
   ```

4. **Cryptographic Errors**
   ```python
   # Test cryptographic functions
   from src.crypto_utils import CryptoUtils
   crypto = CryptoUtils()
   key = crypto.generate_aes_key()
   print(f"Generated key: {len(key)} bytes")
   ```

### Debug Mode

Enable debug logging for troubleshooting:

```python
import structlog
import logging

# Configure logging
logging.basicConfig(level=logging.DEBUG)
structlog.configure(
    processors=[
        structlog.processors.add_log_level,
        structlog.processors.JSONRenderer()
    ]
)

# Now framework logs will include debug information
```

## Next Steps

1. **Explore Advanced Features**:
   - Custom update types (delta, patch)
   - Rollback mechanisms
   - Audit logging
   - Key rotation

2. **Production Deployment**:
   - Set up proper key management
   - Configure monitoring and alerting
   - Implement backup strategies
   - Set up load balancing

3. **Security Hardening**:
   - Use hardware security modules
   - Implement certificate pinning
   - Set up intrusion detection
   - Regular security audits

4. **Integration**:
   - Integrate with existing CI/CD pipelines
   - Set up automated testing
   - Implement monitoring dashboards
   - Create deployment scripts

This quick start guide provides the foundation for using the Secure and Tamper-Proof Firmware Update Framework. For more detailed information, refer to the API documentation and security guide.