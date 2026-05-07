import struct
import os

def xor_bytes(b1, b2):
    return bytes(x ^ y for x, y in zip(b1, b2))

def pad(data, block_size=16):
    padding_len = block_size - (len(data) % block_size)
    return data + bytes([padding_len] * padding_len)

def unpad(data):
    padding_len = data[-1]
    if padding_len == 0 or padding_len > 16:
        raise ValueError("Invalid padding")
    return data[:-padding_len]

# ==========================================
# ASCON PERMUTATION & BLOCK CIPHER
# ==========================================

def rotr64(val, r):
    return ((val >> r) | (val << (64 - r))) & 0xFFFFFFFFFFFFFFFF

def ascon_permutation(state, rounds=12):
    """
    ASCON's core permutation (p^a). Operates on a 320-bit state (5x 64-bit words).
    """
    x0, x1, x2, x3, x4 = state
    constants = [
        0xf0, 0xe1, 0xd2, 0xc3, 0xb4, 0xa5, 0x96, 0x87,
        0x78, 0x69, 0x5a, 0x4b
    ]
    start_idx = 12 - rounds
    
    for i in range(rounds):
        # Addition of Constants
        x2 ^= constants[start_idx + i]
        
        # Substitution Layer (S-Box)
        x0 ^= x4
        x4 ^= x3
        x2 ^= x1
        
        t0 = (~x0) & x1 & 0xFFFFFFFFFFFFFFFF
        t1 = (~x1) & x2 & 0xFFFFFFFFFFFFFFFF
        t2 = (~x2) & x3 & 0xFFFFFFFFFFFFFFFF
        t3 = (~x3) & x4 & 0xFFFFFFFFFFFFFFFF
        t4 = (~x4) & x0 & 0xFFFFFFFFFFFFFFFF
        
        x0 ^= t1
        x1 ^= t2
        x2 ^= t3
        x3 ^= t4
        x4 ^= t0
        
        x1 ^= x0
        x0 ^= x4
        x3 ^= x2
        x2 = (~x2) & 0xFFFFFFFFFFFFFFFF
        
        # Linear Diffusion Layer
        x0 ^= rotr64(x0, 19) ^ rotr64(x0, 28)
        x1 ^= rotr64(x1, 61) ^ rotr64(x1, 39)
        x2 ^= rotr64(x2, 1) ^ rotr64(x2, 6)
        x3 ^= rotr64(x3, 10) ^ rotr64(x3, 17)
        x4 ^= rotr64(x4, 7) ^ rotr64(x4, 41)
        
    return [x0, x1, x2, x3, x4]

def ascon_f_function(key_bytes, right_half_bytes, round_idx):
    """
    Feistel network F-function using ASCON permutation.
    Ensures that the block cipher is completely invertible.
    """
    k0, k1 = struct.unpack('>QQ', key_bytes)
    r = struct.unpack('>Q', right_half_bytes)[0]
    
    state = [0x80400c0600000000 ^ round_idx, k0, k1, r, 0]
    state = ascon_permutation(state, rounds=12)
    
    return struct.pack('>Q', state[4] ^ state[3])

class AsconBlockCipher:
    """
    128-bit Block Cipher constructed using ASCON permutation within a Feistel Network.
    """
    def __init__(self, key):
        if len(key) != 16:
            raise ValueError("Key must be 16 bytes")
        self.key = key
        
    def encrypt_block(self, block):
        if len(block) != 16:
            raise ValueError("Block must be 16 bytes")
        L, R = block[:8], block[8:]
        for i in range(4):
            F = ascon_f_function(self.key, R, i)
            L_new = R
            R_new = xor_bytes(L, F)
            L, R = L_new, R_new
        return R + L
        
    def decrypt_block(self, block):
        if len(block) != 16:
            raise ValueError("Block must be 16 bytes")
        R, L = block[:8], block[8:]
        for i in reversed(range(4)):
            R_prev = L
            F = ascon_f_function(self.key, R_prev, i)
            L_prev = xor_bytes(R, F)
            L, R = L_prev, R_prev
        return L + R


# ==========================================
# ELEPHANT LFSR & BLOCK CIPHER
# ==========================================

def lfsr_step(val):
    """
    Simple 64-bit LFSR for Elephant-like masking.
    """
    bit = (val ^ (val >> 60) ^ (val >> 61) ^ (val >> 63)) & 1
    return ((val << 1) | bit) & 0xFFFFFFFFFFFFFFFF

def elephant_f_function(key_bytes, right_half_bytes, round_idx):
    """
    Elephant inspired F-function for Feistel network.
    Uses LFSR masking and simple bitwise permutations.
    """
    k0, k1 = struct.unpack('>QQ', key_bytes)
    r = struct.unpack('>Q', right_half_bytes)[0]
    
    # Masking
    mask = lfsr_step(k0 ^ round_idx)
    r ^= mask
    
    # Simple Permutation
    r ^= rotr64(r, 13) ^ rotr64(r, 29)
    r ^= k1
    r ^= rotr64(r, 5) ^ rotr64(r, 47)
    
    return struct.pack('>Q', r)

class ElephantBlockCipher:
    """
    128-bit Block Cipher constructed using Elephant LFSR masking.
    """
    def __init__(self, key):
        if len(key) != 16:
            raise ValueError("Key must be 16 bytes")
        self.key = key
        
    def encrypt_block(self, block):
        L, R = block[:8], block[8:]
        for i in range(4):
            F = elephant_f_function(self.key, R, i)
            L_new = R
            R_new = xor_bytes(L, F)
            L, R = L_new, R_new
        return R + L
        
    def decrypt_block(self, block):
        R, L = block[:8], block[8:]
        for i in reversed(range(4)):
            R_prev = L
            F = elephant_f_function(self.key, R_prev, i)
            L_prev = xor_bytes(R, F)
            L, R = L_prev, R_prev
        return L + R


# ==========================================
# MODES OF OPERATION (CBC & OFB)
# ==========================================

class CBCMode:
    def __init__(self, cipher):
        self.cipher = cipher
        
    def encrypt(self, data, iv):
        padded_data = pad(data)
        ciphertext = b''
        prev_block = iv
        for i in range(0, len(padded_data), 16):
            block = padded_data[i:i+16]
            xored = xor_bytes(block, prev_block)
            enc_block = self.cipher.encrypt_block(xored)
            ciphertext += enc_block
            prev_block = enc_block
        return ciphertext
        
    def decrypt(self, data, iv):
        plaintext = b''
        prev_block = iv
        for i in range(0, len(data), 16):
            block = data[i:i+16]
            dec_block = self.cipher.decrypt_block(block)
            plaintext += xor_bytes(dec_block, prev_block)
            prev_block = block
        try:
            return unpad(plaintext)
        except Exception:
            raise ValueError("Bütünlük veya Padding hatası! Veri bozulmuş olabilir.")

class OFBMode:
    def __init__(self, cipher):
        self.cipher = cipher
        
    def encrypt(self, data, iv):
        # OFB mode turns a block cipher into a stream cipher
        ciphertext = b''
        prev_block = iv
        for i in range(0, len(data), 16):
            block = data[i:i+16]
            stream_block = self.cipher.encrypt_block(prev_block)
            
            if len(block) < 16:
                stream_block = stream_block[:len(block)]
                
            ciphertext += xor_bytes(block, stream_block)
            prev_block = self.cipher.encrypt_block(prev_block) # Standard OFB logic
        return ciphertext
        
    def decrypt(self, data, iv):
        # In OFB, encryption and decryption are exactly the same
        return self.encrypt(data, iv)
