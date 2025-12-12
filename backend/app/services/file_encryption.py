"""
File encryption service for secure storage
"""
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.backends import default_backend
import base64
import os
from config.settings import settings


class FileEncryption:
    """Service for encrypting and decrypting files"""
    
    def __init__(self):
        # Generate or load encryption key
        key_file = getattr(settings, "ENCRYPTION_KEY_FILE", "encryption.key")
        if os.path.exists(key_file):
            with open(key_file, "rb") as f:
                self.key = f.read()
        else:
            self.key = Fernet.generate_key()
            with open(key_file, "wb") as f:
                f.write(self.key)
            os.chmod(key_file, 0o600)  # Secure permissions
        
        self.cipher = Fernet(self.key)
    
    def encrypt_file(self, file_path: str, output_path: str | None = None) -> str:
        """Encrypt a file"""
        if output_path is None:
            output_path = file_path + ".encrypted"
        
        with open(file_path, "rb") as f:
            data = f.read()
        
        encrypted_data = self.cipher.encrypt(data)
        
        with open(output_path, "wb") as f:
            f.write(encrypted_data)
        
        return output_path
    
    def decrypt_file(self, encrypted_path: str, output_path: str | None = None) -> str:
        """Decrypt a file"""
        if output_path is None:
            output_path = encrypted_path.replace(".encrypted", "")
        
        with open(encrypted_path, "rb") as f:
            encrypted_data = f.read()
        
        decrypted_data = self.cipher.decrypt(encrypted_data)
        
        with open(output_path, "wb") as f:
            f.write(decrypted_data)
        
        return output_path
    
    def encrypt_data(self, data: bytes) -> bytes:
        """Encrypt data in memory"""
        return self.cipher.encrypt(data)
    
    def decrypt_data(self, encrypted_data: bytes) -> bytes:
        """Decrypt data in memory"""
        return self.cipher.decrypt(encrypted_data)

