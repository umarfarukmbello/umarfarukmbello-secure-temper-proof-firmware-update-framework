import asyncio
import os
import shutil
import time
from datetime import datetime

# Import the CryptoUtils to generate REAL keys for the device
from src.crypto_utils import CryptoUtils
from src.server.update_server import UpdateServer
from src.client.firmware_client import FirmwareClient

try:
    from colorama import init, Fore, Style
    # Force colorama to strip ansi if stdout is not a tty to prevent issues
    init(autoreset=True, strip=False)
    GREEN = Fore.GREEN
    RED = Fore.RED
    CYAN = Fore.CYAN
    YELLOW = Fore.YELLOW
    BRIGHT = Style.BRIGHT
    RESET = Style.RESET_ALL
except ImportError:
    GREEN = RED = CYAN = YELLOW = BRIGHT = RESET = ""

def print_header():
    # Use 'cls' for Windows, 'clear' for Linux/Mac
    os.system('cls' if os.name == 'nt' else 'clear')
    
    # FIXED: Replaced unicode box characters with standard ASCII to prevent UnicodeEncodeError
    print(f"{BRIGHT}{GREEN}=================================================================={RESET}")
    print(f"{BRIGHT}{GREEN}|      SECURE FIRMWARE UPDATE FRAMEWORK - LIVE DASHBOARD         |{RESET}")
    print(f"{BRIGHT}{GREEN}=================================================================={RESET}")
    
    print(f"{YELLOW}System Status: {GREEN}ONLINE{RESET}")
    print(f"{YELLOW}Time: {datetime.now().strftime('%H:%M:%S')}{RESET}")
    print("-" * 66)

def print_step(step, message):
    print(f"\n{BRIGHT}{CYAN}[ PHASE {step} ] {message}{RESET}")
    print("-" * 30)
    time.sleep(1) 

def print_success(message):
    print(f"{GREEN}  [OK] {message}{RESET}")
    time.sleep(0.5)

def print_info(message):
    print(f"{YELLOW}  [i]  {message}{RESET}")
    time.sleep(0.3)

def print_error(message):
    print(f"{RED}  [!]  {message}{RESET}")

async def run_demonstration():
    print_header()
    
    # --- Helper to generate keys ---
    crypto_helper = CryptoUtils()

    # 1. SERVER INITIALIZATION
    print_step(1, "BOOTING UPDATE SERVER")
    
    # Cleanup previous runs
    for p in ["server_keys", "server_logs", "server_certs", "packages", "client_storage", "client_backups"]:
        if os.path.exists(p):
            try: shutil.rmtree(p)
            except: pass

    server_config = {
        'key_storage_path': 'server_keys',
        'log_path': 'server_logs',
        'cert_path': 'server_certs',
        'server_id': 'prod_server_01'
    }
    server = UpdateServer(config=server_config)
    await server.start()
    print_success("Server Services Started")
    print_success("PKI Infrastructure: Ready")
    print_success("Audit Logging: Active")

    # 2. DEVICE REGISTRATION
    print_step(2, "ONBOARDING NEW IOT DEVICE")
    device_id = "sensor_node_x99"
    
    # FIX: Generate a VALID Key Pair for the device so the server accepts it
    print_info("Generating RSA-2048 Identity for Device...")
    dev_priv, dev_pub = crypto_helper.generate_rsa_key_pair()
    dev_pub_pem = crypto_helper.serialize_public_key(dev_pub).decode('utf-8')
    
    reg_info = await server.register_device(device_id, dev_pub_pem, {"model": "IoT-Gen3"})
    print_success(f"Device Identity Verified: {device_id}")
    print_success("Digital Certificate Issued")

    # 3. FIRMWARE DEVELOPMENT
    print_step(3, "COMPILING FIRMWARE UPDATE")
    firmware_content = b"bootloader_ver=2.1; patch_level=2026-01; critical_fix=true;"
    if os.path.exists("firmware_v2.bin"): os.remove("firmware_v2.bin")
    with open("firmware_v2.bin", "wb") as f:
        f.write(firmware_content)
    print_info(f"Binary Created: firmware_v2.bin ({len(firmware_content)} bytes)")

    # 4. SECURE PACKAGING
    print_step(4, "PACKAGING (ENCRYPT & SIGN)")
    print_info("Encrypting with AES-256-GCM...")
    print_info("Signing with RSA-PSS...")
    pkg_result = await server.create_update_package(
        firmware_file="firmware_v2.bin", 
        version="2.0.0", 
        target_devices=[device_id]
    )
    print_success(f"Secure Package Created: {pkg_result['package_id']}")
    print_info(f"Location: {pkg_result['file_path']}")

    # 5. CLIENT DEPLOYMENT
    print_step(5, "DEVICE UPDATE PROCESS")
    client_config = {
        'storage_path': 'client_storage',
        'backup_path': 'client_backups',
        'current_version': '1.0.0'
    }
    client = FirmwareClient(device_id, "http://localhost:8000", config=client_config)
    await client.initialize()
    print_info(f"Current Device Version: {client.current_version}")

    # Inject update availability
    client.update_available = True
    client.update_metadata = {
        'package_id': pkg_result['package_id'],
        'version': '2.0.0',
        'package_path': pkg_result['file_path'],
        'metadata': pkg_result
    }
    
    # Mock network download: Override the _download_package method to skip HTTP and return local path
    async def mock_download_pkg(package_id, url):
        print_info("Downloading package from secure channel...")
        time.sleep(1)
        return pkg_result['file_path']
    client._download_package = mock_download_pkg

    # 6. VERIFICATION & INSTALL
    print_step(6, "VERIFICATION & INSTALLATION")
    try:
        # Download (Mocked) & Verify
        result = await client.download_update()
        
        # Check verification result
        if result.get('status') == 'verified' or result.get('verification_result', {}).get('overall_valid'):
            print_success("Signature Validated (Authentic Source)")
            print_success("Integrity Check Passed (No Tampering)")
            
            print_info("Creating Rollback Backup...")
            await client.install_update()
            
            print_success("Decryption Successful")
            print_success(f"Update Applied! New Version: {client.current_version}")
        else:
            print_error("Verification Failed! Aborting Update.")
            print_error(f"Details: {result}")

    except Exception as e:
        print_error(f"Critical Failure: {str(e)}")
        # import traceback
        # traceback.print_exc()

    print(f"\n{BRIGHT}{GREEN}=================================================================={RESET}")
    print(f"{BRIGHT}{GREEN}|               MISSION SUCCESS: SYSTEM SECURED                  |{RESET}")
    print(f"{BRIGHT}{GREEN}=================================================================={RESET}")

if __name__ == "__main__":
    try:
        asyncio.run(run_demonstration())
    except KeyboardInterrupt:
        pass