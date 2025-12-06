from random import randint, choice
import argparse


def generate_prime(n_bits:int, n_tests:int=3)->int:
    ranged_primes = []
    for i in range(2**(n_bits-1), 2**(n_bits)):
        if is_prime(i, n_tests):
            ranged_primes.append(i)
    
    return choice(ranged_primes)


def generate_prime_in_range(start, stop, n_tests:int=3)->int:
    start = int(start)
    stop = int(stop)
    ranged_primes = []
    for i in range(start, stop):
        if is_prime(i, n_tests):
            ranged_primes.append(i)
    
    return choice(ranged_primes)




def miller_rabin_test(t, num):
    base = 2 + randint(1, num - 4)
    
    all_sequences = []
    while t != num-1:
        all_sequences.append(pow(base, t, num))
        t *= 2
    
    all_sequences.append(pow(base, num-1, num))
    all_sequences.reverse()
    
    for i, seq in enumerate(all_sequences):
        if i == len(all_sequences)-1 and (all_sequences[i] == 1 or all_sequences[i] == num-1): return True
        
        if all_sequences[0] == 1:  #first condition, the first ever number in the sequence must be 1
            if seq == 1:
                if all_sequences[i+1] != num-1 and all_sequences[i+1] != 1: #second condition, if any number is 1, then the number after it must be n-1 or 1
                    return False
        else:
            return False
        
    return True
    
    
def is_prime(num, test_count:int = 3): #following Miller-Rabin primality test
    if num >= 2 and num % 2 == 0:
        return False
    
    s = 0
    t = num-1
    while (t % 2 == 0):
        s += 1
        t = t//2
    
    
    if num == 1:
        return False
    if test_count >= num:
        test_count = num - 1
    
    for _ in range(test_count):
        if miller_rabin_test(t, num) != 1:
            return False
        
    return True



def gcd(a, b):
    """Calculate the Greatest Common Divisor of a and b.

    Unless b==0, the result will have the same sign as b (so that when
    b is divided by it, the result comes out positive).
    """
    if (a <= 0 or b <= 0 or type(a) != int or type(b) != int):
        print("Cannot Calculate the GCD with non-positive integers")
        raise ArithmeticError
    while b:
        a, b = b, a%b
    return a


    
def gen_p_keys(n_bits:int=4096, p:int=0, q:int=0, e:int=0)->list[int, int]:
#     In the context of RSA, when we say an "N bit prime", we mean that it's a prime in the range [2^n−1,2^n)
# .

# In addition, when we say an RSA key is an "N bit key", we mean that it's in the range [2^n−1,2^n)
# . What this means that if you pick two random N/2
#  bit primes, and multiply them together, you'll get an N−1
#  bit modulus about half the time. To avoid this, one common practice is to select the primes from the range (√2 * 2^n/2−1, 2^n/2)
#  - that way, when we multiply the two primes together, we'll always get an N-bit key.

    if(not p): p = generate_prime_in_range(pow(2, 0.5) * 2**((n_bits/2) - 1), 2**(n_bits/2))
    if(not q):  q = generate_prime_in_range(pow(2, 0.5) * 2**((n_bits/2) - 1), 2**(n_bits/2))
    
    if(not (is_prime(p) and is_prime(q)) or p<=0 or q<=0):
        print("The given primes p & q are not primes")
        raise ArithmeticError
        
        
    n = p*q
    
    tot_n = (p-1)*(q-1)
    
    if(e == 0):
        e = generate_prime_in_range(pow(2, 0.5) * 2**((n_bits/2) - 1), 2**(n_bits/2))
        while(gcd(e, tot_n) != 1):
            e = generate_prime_in_range(pow(2, 0.5) * 2**((n_bits/2) - 1), 2**(n_bits/2))
    
    elif(gcd(e, tot_n) != 1):
            print("Public Exponent e must be coprime with Totient(n)")
            raise ArithmeticError
    
    d = pow(e, -1, tot_n)

    return e, d, n


# def serialize(message, n:int, is_bytes:bool=False)->list:
#     if(not is_bytes): message_bytes = bytearray(message, encoding="utf-8")
#     else: message_bytes = message
    
#     n_bits = len(bin(n)[2:])
    
#     bits_arr = [bin(i)[2:].rjust(8, '0') for i in message_bytes]
    
#     bits_arr = ''.join(bits_arr)
    
#     while(len(bits_arr) % (n_bits-1) != 0): #if we need padding
#         bits_arr = '0' + bits_arr
    
#     serial = []
#     i = 0
#     for _ in range(0, len(bits_arr) - n_bits + 1, n_bits - 1):
#         serial.append(bits_arr[i: i + n_bits-1])
#         i += n_bits -1
    
#     serial.append(bits_arr[i:])
#     print(serial)
#     # serial.append(bits_arr[i:].rjust(n_bits-1, '0'))
#     int_serial = [int(i, 2) for i in serial]

    
#     return int_serial






def encrypt(m: int, e: int, n: int) -> int:
    return pow(m, e, n)


def decrypt(c: int, d: int, n: int) -> int:
    return pow(c, d, n)


def split_blocks(data: bytes, n: int):
    rsa_bytes = (n.bit_length() + 7) // 8
    plain_bytes = rsa_bytes - 1   # plaintext block size (ensures int < n)

    blocks = []
    for i in range(0, len(data), plain_bytes):
        block = data[i:i+plain_bytes]
        blocks.append(int.from_bytes(block, 'big'))
    return blocks



def join_blocks(blocks: list, n: int) -> bytes:
    rsa_bytes = (n.bit_length() + 7) // 8
    plain_bytes = rsa_bytes - 1

    output = bytearray()
    for b in blocks:
        output.extend(b.to_bytes(plain_bytes, 'big'))
    return bytes(output).lstrip(b"\x00")


# def deserialize(serial_integers:list, n:int, filepath:str=None)->str:
#     if (filepath):
#         with open(filepath, 'rb') as f:
#             serial_integers = int.from_bytes(f.read(), byteorder='little')
            
#     n_bits = len(bin(n)[2:])
    
#     bits_arr = [bin(i)[2:].rjust(n_bits-1, '0') for i in serial_integers]
    
#     bits_arr = ''.join(bits_arr)
#     while(bits_arr[0] != '1'): #remove the zero padding
#         bits_arr = bits_arr[1:]
    
#     # print(len(bits_arr))
#     # print(bits_arr)
#     while(len(bits_arr) % 8 != 0): #pad again to bytes xD
#         # print(len(bits_arr))
#         bits_arr = '0' + bits_arr
        
#     # print(bits_arr)
#     bytes_arr = []
#     for i in range(0, len(bits_arr), 8):
#         bytes_arr.append(int(bits_arr[i: i+8], 2))
    
#     # print(bytes_arr)
#     bytes_arr = bytearray(bytes_arr)
#     #message = bytes_arr.decode(encoding='utf-8', errors='ignore')
#     print(bytes_arr)
#     return bytes_arr



def encrypt_message(message: str, e: int, n: int):
    data = message.encode("utf-8")
    blocks = split_blocks(data, n)
    encrypted_blocks = [encrypt(b, e, n) for b in blocks]
    return encrypted_blocks


def decrypt_message(cipher_blocks: list, d: int, n: int):
    decrypted_blocks = [decrypt(b, d, n) for b in cipher_blocks]
    plaintext_bytes = join_blocks(decrypted_blocks, n)
    return plaintext_bytes.decode("utf-8")







if __name__ == "__main__":
    
    # parser = argparse.ArgumentParser()

    # parser.add_argument("-e", "--encrypt", action='store_true')
    # parser.add_argument("-d", "--decrypt", action='store_true')
    
    
    # parser.add_argument("-d", "--decrypt", action='store_true')
    

    # args = parser.parse_args()

    # target_dir = Path(args.path)

    # if not target_dir.exists():
    #     print("The target directory doesn't exist")
    #     raise SystemExit(1)

    # for entry in target_dir.iterdir():
    #     print(entry.name)
        
    e, d, n = gen_p_keys(n_bits=20)

    ct = encrypt_message('Hello', e=e, n=n)

    print(ct)

    pt = decrypt_message(ct, d=d, n=n)

    print(pt)