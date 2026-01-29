"""
Key Manager
"""
# ... (imports and __init__ same as before) ...
import os
import json
import asyncio
import structlog
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any
from pathlib import Path
from ..crypto_utils import CryptoUtils

logger = structlog.get_logger(__name__)

class KeyManager:
    # ... (__init__, initialize, generate_key_pair, get_key, list_keys, rotate_key, internal helpers same as before) ...
    def __init__(self, crypto: CryptoUtils, storage_path: str = "keys/"):
        self.crypto = crypto
        self.storage_path = Path(storage_path)
        self.storage_path.mkdir(parents=True, exist_ok=True)
        self.logger = logger.bind(component="KeyManager", storage_path=str(self.storage_path))
        self.keys = {}
        self.key_metadata = {}
        self.rotation_interval = timedelta(days=90)
        self.backup_count = 3

    async def initialize(self):
        self.logger.info("Initializing key manager")
        await self._load_keys()
        if not self.keys: await self._generate_default_keys()

    async def generate_key_pair(self, key_type="RSA", key_size=2048, key_id=None, purpose="general"):
        if key_id is None: key_id = f"{key_type.lower()}_{purpose}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
        
        priv, pub = self.crypto.generate_rsa_key_pair(key_size)
        
        key_data = {
            'private_key': self.crypto.serialize_private_key(priv).decode('utf-8'),
            'public_key': self.crypto.serialize_public_key(pub).decode('utf-8'),
            'key_type': key_type, 'key_size': key_size,
            'created_at': datetime.utcnow().isoformat(),
            'purpose': purpose, 'status': 'active'
        }
        self.keys[key_id] = key_data
        
        metadata = {
            'key_id': key_id, 'key_type': key_type, 'key_size': key_size,
            'purpose': purpose, 'created_at': key_data['created_at'],
            'status': 'active', 'rotation_count': 0, 'last_rotation': key_data['created_at']
        }
        self.key_metadata[key_id] = metadata
        
        await self._save_key(key_id, key_data)
        await self._save_metadata(key_id, metadata)
        return key_id

    async def get_key(self, key_id, key_type="private"):
        if key_id not in self.keys: raise KeyError(f"Key not found: {key_id}")
        data = self.keys[key_id]
        if key_type == "private": return self.crypto.load_private_key(data['private_key'].encode('utf-8'))
        return self.crypto.load_public_key(data['public_key'].encode('utf-8'))

    async def list_keys(self, purpose=None, status=None):
        keys = []
        for key_id, meta in self.key_metadata.items():
            if key_id.startswith('server_'): continue
            if purpose and meta['purpose'] != purpose: continue
            if status and meta['status'] != status: continue
            keys.append(meta)
        return keys

    async def rotate_key(self, key_id):
        old_meta = self.key_metadata[key_id]
        old_key = self.keys[key_id]
        
        old_key['status'] = 'rotated'
        old_key['rotated_at'] = datetime.utcnow().isoformat()
        old_meta['status'] = 'rotated'
        
        new_id = f"{old_meta['key_type'].lower()}_{old_meta['purpose']}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}"
        await self.generate_key_pair(old_meta['key_type'], old_meta['key_size'], new_id, old_meta['purpose'])
        
        self.key_metadata[new_id]['rotation_count'] = old_meta.get('rotation_count', 0) + 1
        
        await self._save_key(key_id, old_key)
        await self._save_metadata(key_id, old_meta)
        return new_id

    async def revoke_key(self, key_id, reason):
        if key_id not in self.keys: raise KeyError(f"Key {key_id} not found")
        
        revocation_time = datetime.utcnow().isoformat()
        
        # Update actual key data
        self.keys[key_id]['status'] = 'revoked'
        self.keys[key_id]['revoked_at'] = revocation_time
        self.keys[key_id]['revocation_reason'] = reason
        
        # Update metadata (this is what list_keys checks)
        self.key_metadata[key_id]['status'] = 'revoked'
        self.key_metadata[key_id]['revoked_at'] = revocation_time
        self.key_metadata[key_id]['revocation_reason'] = reason # FIX: Added this field
        
        await self._save_key(key_id, self.keys[key_id])
        await self._save_metadata(key_id, self.key_metadata[key_id])
        
        return True

    # ... (Helpers _load_keys, _save_key, _save_metadata, _generate_default_keys same as before) ...
    async def _load_keys(self):
        if (self.storage_path / "metadata.json").exists():
            with open(self.storage_path / "metadata.json", 'r') as f: self.key_metadata = json.load(f)
        for f in self.storage_path.glob("*.key"):
            with open(f, 'r') as kf: self.keys[f.stem] = json.load(kf)

    async def _save_key(self, kid, data):
        with open(self.storage_path / f"{kid}.key", 'w') as f: json.dump(data, f, indent=2)

    async def _save_metadata(self, kid, meta):
        with open(self.storage_path / "metadata.json", 'w') as f: json.dump(self.key_metadata, f, indent=2)

    async def _generate_default_keys(self):
        await self.generate_key_pair(key_id="server_signing_key", purpose="firmware_signing")
        await self.generate_key_pair(key_id="server_encryption_key", purpose="firmware_encryption")