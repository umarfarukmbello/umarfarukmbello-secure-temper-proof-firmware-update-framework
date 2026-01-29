"""
Cryptographic utilities for secure firmware updates.

This module provides comprehensive cryptographic functions for:
- AES-256-GCM encryption/decryption
- RSA/ECDSA digital signatures
- Key generation and management
- Secure random number generation
- Hash functions and verification
"""

import os
import hashlib
import base64
import math
from typing import Tuple, Optional, Union, Dict, Any
from datetime import datetime, timedelta
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed
from cryptography.hazmat.primitives import asymmetric
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.backends import default_backend
from cryptography.x509 import Certificate, load_pem_x509_certificate
from cryptography.x509.oid import NameOID
import structlog

logger = structlog.get_logger(__name__)


class CryptoUtils:
    """Comprehensive cryptographic utilities for firmware updates."""
    
    # Constants
    AES_KEY_SIZE = 32  # 256 bits
    AES_NONCE_SIZE = 12  # 96 bits for GCM
    RSA_KEY_SIZE = 2048
    EC_CURVE = ec.SECP256R1()
    HASH_ALGORITHM = hashes.SHA256()
    
    def __init__(self):
        self.logger = logger.bind(component="CryptoUtils")
        # FIX: Expose crypto_backend for SecureStorage
        self.crypto_backend = default_backend()
    
    def generate_aes_key(self) -> bytes:
        """Generate a cryptographically secure AES-256 key."""
        key = os.urandom(self.AES_KEY_SIZE)
        self.logger.info("Generated AES-256 key")
        return key
    
    def generate_nonce(self) -> bytes:
        """Generate a cryptographically secure nonce."""
        nonce = os.urandom(self.AES_NONCE_SIZE)
        self.logger.debug("Generated nonce", nonce_length=len(nonce))
        return nonce
    
    def encrypt_data(self, data: bytes, key: bytes, nonce: Optional[bytes] = None) -> Dict[str, Any]:
        """
        Encrypt data using AES-256-GCM.
        
        Args:
            data: Data to encrypt
            key: AES-256 key
            nonce: Optional nonce (will generate if not provided)
            
        Returns:
            Dictionary containing encrypted data, nonce, and tag
        """
        if nonce is None:
            nonce = self.generate_nonce()
        
        if len(key) != self.AES_KEY_SIZE:
            raise ValueError(f"Key must be {self.AES_KEY_SIZE} bytes")
        
        if len(nonce) != self.AES_NONCE_SIZE:
            raise ValueError(f"Nonce must be {self.AES_NONCE_SIZE} bytes")
        
        aesgcm = AESGCM(key)
        encrypted_data = aesgcm.encrypt(nonce, data, None)
        
        result = {
            'ciphertext': base64.b64encode(encrypted_data).decode('utf-8'),
            'nonce': base64.b64encode(nonce).decode('utf-8'),
            'key': base64.b64encode(key).decode('utf-8')
        }
        
        self.logger.info("Data encrypted successfully", 
                        data_length=len(data),
                        nonce_length=len(nonce))
        
        return result
    
    def decrypt_data(self, encrypted_data: Dict[str, Any]) -> bytes:
        """
        Decrypt data using AES-256-GCM.
        
        Args:
            encrypted_data: Dictionary containing ciphertext, nonce, and key
            
        Returns:
            Decrypted data
        """
        ciphertext = base64.b64decode(encrypted_data['ciphertext'])
        nonce = base64.b64decode(encrypted_data['nonce'])
        key = base64.b64decode(encrypted_data['key'])
        
        aesgcm = AESGCM(key)
        decrypted_data = aesgcm.decrypt(nonce, ciphertext, None)
        
        self.logger.info("Data decrypted successfully", 
                        data_length=len(decrypted_data))
        
        return decrypted_data
    
    def generate_rsa_key_pair(self, key_size: int = RSA_KEY_SIZE) -> Tuple[rsa.RSAPrivateKey, rsa.RSAPublicKey]:
        """
        Generate RSA key pair for digital signatures.
        
        Args:
            key_size: RSA key size in bits
            
        Returns:
            Tuple of (private_key, public_key)
        """
        private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=key_size,
            backend=default_backend()
        )
        public_key = private_key.public_key()
        
        self.logger.info("Generated RSA key pair", key_size=key_size)
        
        return private_key, public_key
    
    def generate_ec_key_pair(self, curve: ec.EllipticCurve = EC_CURVE) -> Tuple[ec.EllipticCurvePrivateKey, ec.EllipticCurvePublicKey]:
        """
        Generate EC key pair for digital signatures.
        
        Args:
            curve: Elliptic curve to use
            
        Returns:
            Tuple of (private_key, public_key)
        """
        private_key = ec.generate_private_key(curve, default_backend())
        public_key = private_key.public_key()
        
        self.logger.info("Generated EC key pair", curve=curve.name)
        
        return private_key, public_key
    
    def sign_data(self, data: bytes, private_key: Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey]) -> bytes:
        """
        Sign data using the provided private key.
        
        Args:
            data: Data to sign
            private_key: Private key for signing
            
        Returns:
            Digital signature
        """
        if isinstance(private_key, rsa.RSAPrivateKey):
            signature = private_key.sign(
                data,
                padding.PSS(
                    mgf=padding.MGF1(self.HASH_ALGORITHM),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                self.HASH_ALGORITHM
            )
        elif isinstance(private_key, ec.EllipticCurvePrivateKey):
            signature = private_key.sign(
                data,
                ec.ECDSA(self.HASH_ALGORITHM)
            )
        else:
            raise ValueError("Unsupported key type")
        
        self.logger.info("Data signed successfully", 
                        key_type=type(private_key).__name__,
                        signature_length=len(signature))
        
        return signature
    
    def verify_signature(self, data: bytes, signature: bytes, public_key: Union[rsa.RSAPublicKey, ec.EllipticCurvePublicKey]) -> bool:
        """
        Verify digital signature.
        
        Args:
            data: Original data
            signature: Digital signature to verify
            public_key: Public key for verification
            
        Returns:
            True if signature is valid, False otherwise
        """
        try:
            if isinstance(public_key, rsa.RSAPublicKey):
                public_key.verify(
                    signature,
                    data,
                    padding.PSS(
                        mgf=padding.MGF1(self.HASH_ALGORITHM),
                        salt_length=padding.PSS.MAX_LENGTH
                    ),
                    self.HASH_ALGORITHM
                )
            elif isinstance(public_key, ec.EllipticCurvePublicKey):
                public_key.verify(
                    signature,
                    data,
                    ec.ECDSA(self.HASH_ALGORITHM)
                )
            else:
                raise ValueError("Unsupported key type")
            
            self.logger.info("Signature verified successfully")
            return True
            
        except InvalidSignature:
            self.logger.warning("Invalid signature detected")
            return False
        except Exception as e:
            self.logger.error("Signature verification failed", error=str(e))
            return False
    
    def calculate_hash(self, data: bytes) -> bytes:
        """
        Calculate SHA-256 hash of data.
        
        Args:
            data: Data to hash
            
        Returns:
            SHA-256 hash digest
        """
        digest = hashes.Hash(self.HASH_ALGORITHM, backend=default_backend())
        digest.update(data)
        hash_value = digest.finalize()
        
        self.logger.debug("Hash calculated", hash_length=len(hash_value))
        
        return hash_value
    
    def verify_hash(self, data: bytes, expected_hash: bytes) -> bool:
        """
        Verify data against expected hash.
        
        Args:
            data: Data to verify
            expected_hash: Expected hash value
            
        Returns:
            True if hash matches, False otherwise
        """
        calculated_hash = self.calculate_hash(data)
        result = calculated_hash == expected_hash
        
        if not result:
            self.logger.warning("Hash verification failed")
        else:
            self.logger.info("Hash verification successful")
        
        return result
    
    def serialize_private_key(self, private_key: Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey], 
                            password: Optional[bytes] = None) -> bytes:
        """
        Serialize private key to PEM format.
        
        Args:
            private_key: Private key to serialize
            password: Optional password for encryption
            
        Returns:
            PEM-encoded private key
        """
        encryption_algorithm = serialization.NoEncryption()
        if password:
            encryption_algorithm = serialization.BestAvailableEncryption(password)
        
        pem_data = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=encryption_algorithm
        )
        
        self.logger.info("Private key serialized", key_type=type(private_key).__name__)
        
        return pem_data
    
    def serialize_public_key(self, public_key: Union[rsa.RSAPublicKey, ec.EllipticCurvePublicKey]) -> bytes:
        """
        Serialize public key to PEM format.
        
        Args:
            public_key: Public key to serialize
            
        Returns:
            PEM-encoded public key
        """
        pem_data = public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
        
        self.logger.info("Public key serialized", key_type=type(public_key).__name__)
        
        return pem_data
    
    def load_private_key(self, pem_data: bytes, password: Optional[bytes] = None) -> Union[rsa.RSAPrivateKey, ec.EllipticCurvePrivateKey]:
        """
        Load private key from PEM data.
        
        Args:
            pem_data: PEM-encoded private key
            password: Optional password if key is encrypted
            
        Returns:
            Loaded private key
        """
        private_key = serialization.load_pem_private_key(
            pem_data,
            password=password,
            backend=default_backend()
        )
        
        self.logger.info("Private key loaded", key_type=type(private_key).__name__)
        
        return private_key
    
    def load_public_key(self, pem_data: bytes) -> Union[rsa.RSAPublicKey, ec.EllipticCurvePublicKey]:
        """
        Load public key from PEM data.
        
        Args:
            pem_data: PEM-encoded public key
            
        Returns:
            Loaded public key
        """
        public_key = serialization.load_pem_public_key(
            pem_data,
            backend=default_backend()
        )
        
        self.logger.info("Public key loaded", key_type=type(public_key).__name__)
        
        return public_key
    
    def generate_session_key(self) -> Tuple[bytes, bytes]:
        """
        Generate a session key and nonce for secure communication.
        
        Returns:
            Tuple of (session_key, nonce)
        """
        session_key = self.generate_aes_key()
        nonce = self.generate_nonce()
        
        self.logger.info("Session key generated")
        
        return session_key, nonce
    
    def create_secure_random(self, length: int) -> bytes:
        """
        Generate cryptographically secure random bytes.
        
        Args:
            length: Number of bytes to generate
            
        Returns:
            Random bytes
        """
        random_bytes = os.urandom(length)
        self.logger.debug("Generated secure random bytes", length=length)
        return random_bytes
    
    def derive_key_from_password(self, password: str, salt: bytes, iterations: int = 100000) -> bytes:
        """
        Derive encryption key from password using PBKDF2.
        
        Args:
            password: User password
            salt: Random salt
            iterations: Number of PBKDF2 iterations
            
        Returns:
            Derived key
        """
        from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
        
        kdf = PBKDF2HMAC(
            algorithm=self.HASH_ALGORITHM,
            length=self.AES_KEY_SIZE,
            salt=salt,
            iterations=iterations,
            backend=default_backend()
        )
        
        key = kdf.derive(password.encode())
        
        self.logger.info("Key derived from password", iterations=iterations)
        
        return key
    
    def validate_key_strength(self, key: bytes) -> Dict[str, Any]:
        """
        Validate cryptographic key strength.
        
        Args:
            key: Key to validate
            
        Returns:
            Validation results
        """
        results = {
            'valid': True,
            'length': len(key),
            'meets_minimum_length': len(key) >= self.AES_KEY_SIZE,
            'is_random': self._check_randomness(key),
            'entropy': self._calculate_entropy(key)
        }
        
        if not results['meets_minimum_length']:
            results['valid'] = False
            self.logger.warning("Key does not meet minimum length requirement")
        
        self.logger.info("Key validation completed", results=results)
        
        return results
    
    def _check_randomness(self, data: bytes) -> bool:
        """Check if data appears random (basic check)."""
        # Simple chi-square test for randomness
        if len(data) < 256:
            return False
        
        # Count byte frequencies
        freq = [0] * 256
        for byte in data:
            freq[byte] += 1
        
        # Calculate chi-square statistic
        expected = len(data) / 256
        chi_square = sum((f - expected)**2 / expected for f in freq)
        
        # For random data, chi-square should be around 256
        return 100 < chi_square < 400
    
    def _calculate_entropy(self, data: bytes) -> float:
        """Calculate Shannon entropy of data."""
        if not data:
            return 0.0
        
        # Count byte frequencies
        freq = {}
        for byte in data:
            freq[byte] = freq.get(byte, 0) + 1
        
        # Calculate entropy
        entropy = 0.0
        data_len = len(data)
        for count in freq.values():
            p = count / data_len
            if p > 0:
                entropy -= p * math.log2(p)
        
        return entropy