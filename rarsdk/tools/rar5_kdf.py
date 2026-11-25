"""Reference implementation of UnRAR 7.23's RAR5 pbkdf2 (crypt5.cpp).

Mirrors:
    CurCount[] = { Count-1, 16, 16 }
    Key/V1/V2 all continue from the SAME U1/Fn chain.
"""
import hashlib, hmac, sys

def rar5_pbkdf2(password: bytes, salt: bytes, lg2: int):
    count = 1 << lg2
    salt_data = salt + b'\x00\x00\x00\x01'
    u1 = hmac.new(password, salt_data, hashlib.sha256).digest()
    fn = bytearray(u1)
    out = []
    for cur in (count - 1, 16, 16):
        for _ in range(cur):
            u1 = hmac.new(password, u1, hashlib.sha256).digest()
            for k in range(32):
                fn[k] ^= u1[k]
        out.append(bytes(fn))
    key, v1, v2 = out
    pswcheck = bytearray(8)
    for i in range(32):
        pswcheck[i % 8] ^= v2[i]
    return key, v1, bytes(pswcheck)

if __name__ == '__main__':
    pwd = sys.argv[1].encode('utf-8')
    salt = bytes.fromhex(sys.argv[2])
    lg2 = int(sys.argv[3])
    key, v1, psw = rar5_pbkdf2(pwd, salt, lg2)
    print("key      =", key.hex())
    print("hashkey  =", v1.hex())
    print("pswcheck =", psw.hex())
    print("csum     =", hashlib.sha256(psw).digest()[:4].hex())
