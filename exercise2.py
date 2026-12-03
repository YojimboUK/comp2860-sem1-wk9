from saes import SimplifiedAES
from Cryptodome.Random import get_random_bytes
from Cryptodome.Util.strxor import strxor
from Cryptodome.Util.Padding import pad, unpad
# Student Name: Nehir Kurumahmut
# Student ID: 201984143
class SAES_CBC:
    '''
    This class should implement CBC mode of encryption/decryption for the Simplified AES cipher (saes.py)

    Attributes:
        key (bytes): key for encryption/decryption (must be 2 bytes long)
        iv (bytes): initialisation vector (must be 2 bytes long)
        block_cipher (SimplifiedAES): an instance of the SimplifiedAES cipher class using key
    '''
    
    def __init__(self, key : bytes, iv : bytes = None) -> None:
        self.blocksize=2
        if len(key) == self.blocksize:
            self.key = key
        else:
            raise ValueError('Key size must be equal to Simplified AES blocksize (2 bytes)')
        if iv is None:
            self.iv = get_random_bytes(self.blocksize)
        else:
            if len(iv) == self.blocksize:
                self.iv = iv
            else:
                raise ValueError('Initialisation vector size must be equal to Simplified AES blocksize (2 bytes)')
        self.block_cipher = SimplifiedAES(self.key)

    def encrypt(self, plaintext: bytes) -> bytes:
        '''
        This function should implement CBC mode of encryption for ``self.block_cipher``

        Parameters:
            plaintext (bytes): plaintext to be encrypted
        Returns:
            bytes: the ciphertext
        '''
        # Encryption
        # 𝑅1 = IV
        # 𝐶𝑖 = 𝐸 𝐾, 𝑅𝑖 ⊕ 𝑃𝑖
        # 𝑅𝑖+1 = 𝐶𝑖

        ciphertext = b''
        #TODO: Your code should go here
        first_text = self.iv
        for i in range(0, len(plaintext),  self.blocksize):
            block = plaintext[i:i + self.blocksize]
            # XOR the first plaintext block and the IV.
            xor_plaintext = strxor(block, first_text)
            # Encrypt the XORed value using the block cipher with key K. The result is 
            # the first ciphertext block 𝐶1
            encrypted_value = self.block_cipher.encrypt(xor_plaintext)
            # Repeat steps 2-4 but substituting 𝐶1 for IV. We have fed back the output
            # ciphertext as an input to the next step of the process 5
            ciphertext += encrypted_value
            first_text = encrypted_value
        return ciphertext

    def decrypt(self, ciphertext: bytes) -> bytes:
        '''
        This function should implement CBC mode of decryption for ``self.block_cipher``

        Parameters:
            ciphertext (bytes): ciphertext to be decrypted
        Returns:
            bytes: the plaintext
        '''
        # Decryption
        # 𝑅1 = IV
        # 𝑃𝑖 = 𝑅𝑖 ⊕ 𝐷 𝐾, 𝐶𝑖
        # 𝑅𝑖+1 = 𝐶𝑖
        
        plaintext = b''
        #TODO: Your code should go here
        first_text = self.iv
        for i in range(0, len(ciphertext),  self.blocksize):
            block = ciphertext[i:i + self.blocksize]
            decrypted_value = self.block_cipher.decrypt(block)
            # XOR decryption output with register to get 𝑃
            xor_decryption = strxor(decrypted_value, first_text)
            plaintext += xor_decryption
            first_text = block
            
        return plaintext

if __name__ == '__main__':
    key = get_random_bytes(2)
    print(key.hex())
    iv = get_random_bytes(2)
    print(iv.hex())
    saes_cbc = SAES_CBC(key,iv)
    plaintext = b'The quick brown fox jumps over the lazy dog'
    padded_plaintext = pad(plaintext, 2)
    print(padded_plaintext)
    ciphertext = saes_cbc.encrypt(padded_plaintext)
    print(ciphertext.hex())
    decrypted = saes_cbc.decrypt(ciphertext)
    print(decrypted)
    unpadded_decrypted = unpad(decrypted, 2)
    print(unpadded_decrypted)
