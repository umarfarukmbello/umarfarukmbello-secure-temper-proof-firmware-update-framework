"""
Tests for cryptographic utilities.
"""

import pytest
import asyncio
from src.crypto_utils import CryptoUtils


class TestCryptoUtils:
    """Test cases for CryptoUtils class."""
    
    def setup_method(self):
        """Set up test fixtures."""
        self.crypto = CryptoUtils()
    
    def test_generate_aes_key(self):
        """Test AES key generation."""
        key = self.crypto.generate_aes_key()
        assert len(key) == 32  # 256 bits
        assert isinstance(key, bytes)
    
    def test_generate_nonce(self):
        """Test nonce generation."""
        nonce = self.crypto.generate_nonce()
        assert len(nonce) == 12  # 96 bits
        assert isinstance(nonce, bytes)
    
    def test_encrypt_decrypt_data(self):
        """Test data encryption and decryption."""
        test_data = b"Hello, World! This is a test message."
        key = self.crypto.generate_aes_key()
        nonce = self.crypto.generate_nonce()
        
        # Encrypt data
        encrypted = self.crypto.encrypt_data(test_data, key, nonce)
        assert 'ciphertext' in encrypted
        assert 'nonce' in encrypted
        assert 'key' in encrypted
        
        # Decrypt data
        decrypted = self.crypto.decrypt_data(encrypted)
        assert decrypted == test_data
    
    def test_generate_rsa_key_pair(self):
        """Test RSA key pair generation."""
        private_key, public_key = self.crypto.generate_rsa_key_pair()
        
        assert private_key.key_size == 2048
        assert public_key.key_size == 2048
    
    def test_generate_ec_key_pair(self):
        """Test EC key pair generation."""
        private_key, public_key = self.crypto.generate_ec_key_pair()
        
        assert private_key.curve.name == 'secp256r1'
    
    def test_sign_and_verify_data(self):
        """Test data signing and verification."""
        test_data = b"Test message for signing"
        private_key, public_key = self.crypto.generate_rsa_key_pair()
        
        # Sign data
        signature = self.crypto.sign_data(test_data, private_key)
        assert isinstance(signature, bytes)
        
        # Verify signature
        is_valid = self.crypto.verify_signature(test_data, signature, public_key)
        assert is_valid is True
    
    def test_calculate_hash(self):
        """Test hash calculation."""
        test_data = b"Test data for hashing"
        hash_value = self.crypto.calculate_hash(test_data)
        
        assert len(hash_value) == 32  # SHA-256 produces 256-bit hash
        assert isinstance(hash_value, bytes)
    
    def test_verify_hash(self):
        """Test hash verification."""
        test_data = b"Test data for hashing"
        hash_value = self.crypto.calculate_hash(test_data)
        
        # Verify correct hash
        is_valid = self.crypto.verify_hash(test_data, hash_value)
        assert is_valid is True
        
        # Verify incorrect hash
        wrong_hash = b"wrong_hash_value"
        is_valid = self.crypto.verify_hash(test_data, wrong_hash)
        assert is_valid is False
    
    def test_serialize_deserialize_keys(self):
        """Test key serialization and deserialization."""
        private_key, public_key = self.crypto.generate_rsa_key_pair()
        
        # Serialize keys
        private_pem = self.crypto.serialize_private_key(private_key)
        public_pem = self.crypto.serialize_public_key(public_key)
        
        assert isinstance(private_pem, bytes)
        assert isinstance(public_pem, bytes)
        
        # Deserialize keys
        loaded_private = self.crypto.load_private_key(private_pem)
        loaded_public = self.crypto.load_public_key(public_pem)
        
        assert loaded_private.key_size == private_key.key_size
        assert loaded_public.key_size == public_key.key_size
    
    def test_generate_session_key(self):
        """Test session key generation."""
        session_key, nonce = self.crypto.generate_session_key()
        
        assert len(session_key) == 32  # AES-256 key
        assert len(nonce) == 12  # 96-bit nonce
    
    def test_derive_key_from_password(self):
        """Test key derivation from password."""
        password = "test_password"
        salt = b"test_salt_1234567890123456"  # 32 bytes
        
        derived_key = self.crypto.derive_key_from_password(password, salt)
        
        assert len(derived_key) == 32  # AES-256 key
        assert isinstance(derived_key, bytes)
    
    def test_validate_key_strength(self):
        """Test key strength validation."""
        # Test valid key
        valid_key = self.crypto.generate_aes_key()
        validation = self.crypto.validate_key_strength(valid_key)
        
        assert validation['valid'] is True
        assert validation['length'] == 32
        assert validation['meets_minimum_length'] is True
        assert 'entropy' in validation
    
        # Test invalid key (too short)
        invalid_key = b"short_key"
        validation = self.crypto.validate_key_strength(invalid_key)
        
        assert validation['valid'] is False
        assert validation['meets_minimum_length'] is False
    
    def test_create_secure_random(self):
        """Test secure random generation."""
        random_bytes = self.crypto.create_secure_random(16)
        
        assert len(random_bytes) == 16
        assert isinstance(random_bytes, bytes)
    
    def test_ecdsa_signing(self):
        """Test ECDSA signing and verification."""
        test_data = b"Test message for ECDSA signing"
        private_key, public_key = self.crypto.generate_ec_key_pair()
        
        # Sign data
        signature = self.crypto.sign_data(test_data, private_key)
        assert isinstance(signature, bytes)
        
        # Verify signature
        is_valid = self.crypto.verify_signature(test_data, signature, public_key)
        assert is_valid is True
    
    def test_invalid_signature_verification(self):
        """Test invalid signature verification."""
        test_data = b"Test message"
        wrong_data = b"Wrong message"
        private_key, public_key = self.crypto.generate_rsa_key_pair()
        
        # Sign correct data
        signature = self.crypto.sign_data(test_data, private_key)
        
        # Verify with wrong data
        is_valid = self.crypto.verify_signature(wrong_data, signature, public_key)
        assert is_valid is False
    
    def test_encryption_with_different_keys(self):
        """Test that different keys produce different ciphertexts."""
        test_data = b"Test message"
        key1 = self.crypto.generate_aes_key()
        key2 = self.crypto.generate_aes_key()
        nonce = self.crypto.generate_nonce()
        
        encrypted1 = self.crypto.encrypt_data(test_data, key1, nonce)
        encrypted2 = self.crypto.encrypt_data(test_data, key2, nonce)
        
        assert encrypted1['ciphertext'] != encrypted2['ciphertext']
    
    def test_nonce_uniqueness(self):
        """Test that nonces are unique."""
        nonces = [self.crypto.generate_nonce() for _ in range(100)]
        
        # All nonces should be unique
        assert len(set(nonces)) == len(nonces)
    
    def test_key_serialization_with_password(self):
        """Test key serialization with password protection."""
        private_key, public_key = self.crypto.generate_rsa_key_pair()
        password = b"test_password"
        
        # Serialize with password
        encrypted_private = self.crypto.serialize_private_key(private_key, password)
        
        # Deserialize with correct password
        loaded_private = self.crypto.load_private_key(encrypted_private, password)
        assert loaded_private.key_size == private_key.key_size
        
        # Try to deserialize with wrong password
        with pytest.raises(ValueError):
            self.crypto.load_private_key(encrypted_private, b"wrong_password")