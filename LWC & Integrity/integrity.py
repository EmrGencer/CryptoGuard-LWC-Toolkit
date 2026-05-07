import struct
import os
from lwc_crypto import ascon_permutation, CBCMode, OFBMode, AsconBlockCipher, ElephantBlockCipher

def ascon_hash(data):
    """
    Custom 256-bit Hash function using ASCON permutation (Sponge construction).
    Rate = 64 bits, Capacity = 256 bits.
    """
    # Initial state for hashing
    state = [
        0xee9398aadb67f03d, 0x8bb21831c60f1002,
        0xb48a92db98d5da62, 0x43189921b8f8e3e8,
        0x348fa5c9d525e140
    ]
    
    # Padding data: append 0x80, then 0x00 until len is multiple of 8
    padded_data = bytearray(data)
    padded_data.append(0x80)
    while len(padded_data) % 8 != 0:
        padded_data.append(0x00)
        
    # Absorb phase
    for i in range(0, len(padded_data), 8):
        block = padded_data[i:i+8]
        val = struct.unpack('>Q', block)[0]
        state[0] ^= val
        state = ascon_permutation(state, rounds=12)
        
    # Squeeze phase (256 bits = 4 * 64 bits)
    hash_bytes = b''
    for _ in range(4):
        hash_bytes += struct.pack('>Q', state[0])
        state = ascon_permutation(state, rounds=12)
        
    return hash_bytes

class FileSealer:
    def __init__(self, key, user_id, cipher_type='ASCON', mode_type='OFB'):
        self.key = key.encode('utf-8')
        if len(self.key) < 16:
            self.key = self.key.ljust(16, b'\0')
        elif len(self.key) > 16:
            self.key = self.key[:16]
            
        self.user_id = user_id.encode('utf-8')
        
        if cipher_type == 'ASCON':
            self.cipher = AsconBlockCipher(self.key)
        else:
            self.cipher = ElephantBlockCipher(self.key)
            
        if mode_type == 'CBC':
            self.mode = CBCMode(self.cipher)
        else:
            self.mode = OFBMode(self.cipher)

    def seal_file(self, file_path):
        with open(file_path, 'rb') as f:
            content = f.read()
            
        # Calculate Hash of original content
        file_hash = ascon_hash(content)
        
        # Payload = Hash (32 bytes) + UserID Length (1 byte) + UserID
        payload = file_hash + bytes([len(self.user_id)]) + self.user_id
        
        # Encrypt payload
        iv = os.urandom(16)
        encrypted_payload = self.mode.encrypt(payload, iv)
        
        # Mühür Yapısı: [MAGIC (4)] + [IV (16)] + [Encrypted Payload Length (4)] + [Encrypted Payload]
        magic = b'SEAL'
        enc_len = struct.pack('>I', len(encrypted_payload))
        seal_data = magic + iv + enc_len + encrypted_payload
        
        with open(file_path, 'ab') as f:
            f.write(seal_data)
            
    def verify_file(self, file_path):
        with open(file_path, 'rb') as f:
            content = f.read()
            
        # Mühür arayalım
        magic_idx = content.rfind(b'SEAL')
        if magic_idx == -1:
            raise ValueError("Bütünlük İhlali: Mühür bulunamadı! Dosya orijinal veya mühür silinmiş.")
            
        original_content = content[:magic_idx]
        seal_data = content[magic_idx:]
        
        if len(seal_data) < 24: # MAGIC(4) + IV(16) + LEN(4)
            raise ValueError("Bütünlük İhlali: Bozuk mühür formatı!")
            
        iv = seal_data[4:20]
        enc_len = struct.unpack('>I', seal_data[20:24])[0]
        encrypted_payload = seal_data[24:24+enc_len]
        
        try:
            payload = self.mode.decrypt(encrypted_payload, iv)
        except Exception:
            raise ValueError("Bütünlük İhlali: Mühür deşifre edilemedi (Yanlış anahtar kullanılmış olabilir)!")
            
        if len(payload) < 33: # Hash(32) + Len(1)
            raise ValueError("Bütünlük İhlali: Yetersiz mühür verisi!")
            
        stored_hash = payload[:32]
        user_id_len = payload[32]
        stored_user_id = payload[33:33+user_id_len]
        
        if stored_user_id != self.user_id:
            raise ValueError(f"Bütünlük İhlali: Yetkisiz Kullanıcı (Beklenen: {self.user_id.decode('utf-8')}, Bulunan: {stored_user_id.decode('utf-8')})!")
            
        # Re-calculate hash of the original content
        current_hash = ascon_hash(original_content)
        
        if current_hash != stored_hash:
            raise ValueError("Bütünlük İhlali: Dosya içeriği değiştirilmiş! (Hash eşleşmiyor)")
            
        return True, original_content
