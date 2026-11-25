"""Step-by-step comparison of SDK rarsdk_Rar5KDF against the reference.

We compute the reference in Python and print intermediate values; then we
call the SDK and print its outputs. Any mismatch tells us which stage is
wrong.
"""
import hashlib, hmac, subprocess, sys, os

def rar5_pbkdf2(password, salt, lg2):
    count = 1 << lg2
    sd = salt + b'\x00\x00\x00\x01'
    u1 = hmac.new(password, sd, hashlib.sha256).digest()
    fn = bytearray(u1)
    res = []
    for cur in (count - 1, 16, 16):
        for _ in range(cur):
            u1 = hmac.new(password, u1, hashlib.sha256).digest()
            for k in range(32):
                fn[k] ^= u1[k]
        res.append(bytes(fn))
    key, v1, v2 = res
    psw = bytearray(8)
    for i in range(32):
        psw[i % 8] ^= v2[i]
    return key, v1, bytes(psw)

pwd = sys.argv[1].encode('utf-8')
salt = bytes.fromhex(sys.argv[2])
lg2 = int(sys.argv[3])

key, hk, psw = rar5_pbkdf2(pwd, salt, lg2)
print("REF key      =", key.hex())
print("REF hashkey  =", hk.hex())
print("REF pswcheck =", psw.hex())

exe = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'bin', 'kdf_verify.exe')
out = subprocess.run([exe, sys.argv[1], sys.argv[2], sys.argv[3], '00'*8, '00'*4],
                     capture_output=True, text=True).stdout
print(out)
