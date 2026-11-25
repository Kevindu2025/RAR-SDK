import sys

def getv(b, i):
    r = 0; shift = 0
    while i < len(b):
        c = b[i]; i += 1
        r |= (c & 0x7f) << shift
        if not (c & 0x80):
            return r, i
        shift += 7
    raise ValueError("bad vint at %d" % i)

HDR_MAIN, HDR_FILE, HDR_SERVICE, HDR_CRYPT, HDR_ENDARC = 1, 2, 3, 4, 5

def parse(path, verbose=True):
    b = open(path, 'rb').read()
    print("==", path, len(b), "bytes ==")
    assert b[:8] == bytes([0x52,0x61,0x72,0x21,0x1a,0x07,0x01,0x00])
    i = 8
    while i < len(b):
        crc = b[i:i+4]; i += 4
        size, i = getv(b, i)
        sizeEnd = i
        hdrType, i = getv(b, i)
        hdrFlags, i = getv(b, i)
        if hdrType == HDR_ENDARC:
            print("  ENDARC"); break
        extraSize = 0; dataSize = 0
        if hdrFlags & 1: extraSize, i = getv(b, i)
        if hdrFlags & 2: dataSize, i = getv(b, i)
        bodyStart = i
        hdrEnd = sizeEnd + size
        print("  hdr@%d type=%d flags=0x%x size=%d extra=%d data=%d crc=%s"
              % (bodyStart, hdrType, hdrFlags, size, extraSize, dataSize, crc.hex()))
        if hdrType == HDR_CRYPT:
            ver, i = getv(b, i)
            ef, i = getv(b, i)
            lg2 = b[i]; i += 1
            salt = b[i:i+16]; i += 16
            psw = b[i:i+8]; i += 8
            csum = b[i:i+4]; i += 4
            print("    HEAD_CRYPT ver=%d pswcheck=%d lg2=%d" % (ver, ef & 1, lg2))
            print("      salt=%s psw=%s csum=%s" % (salt.hex(), psw.hex(), csum.hex()))
        elif hdrType == HDR_MAIN:
            af, i = getv(b, i)
            print("    MAIN arcflags=0x%x" % af)
        elif hdrType in (HDR_FILE, HDR_SERVICE):
            ff, i = getv(b, i)
            unpSize, i = getv(b, i)
            attr, i = getv(b, i)
            crc32v = None
            if ff & 4:
                crc32v = b[i:i+4]; i += 4
            compInfo, i = getv(b, i)
            hostOS, i = getv(b, i)
            nameLen, i = getv(b, i)
            name = b[i:i+nameLen]; i += nameLen
            print("    fileflags=0x%x unpSize=%d attr=0x%x crc32=%s compInfo=0x%x hostOS=%d name=%r"
                  % (ff, unpSize, attr, crc32v.hex() if crc32v else None, compInfo, hostOS, name))
            print("      method=%d unpver=%d" % ((compInfo >> 7) & 7, compInfo & 0x3f))
        # extra area: located after body, before data
        if extraSize:
            eEnd = i + extraSize
            while i < eEnd:
                recStart = i
                recSize, i = getv(b, i)
                sizeFldEnd = i
                recType, i = getv(b, i)
                recEnd = sizeFldEnd + recSize
                print("      extra type=%d recSize=%d raw=%s"
                      % (recType, recSize, b[recStart:recEnd].hex()))
                if recType == 1:   # FHEXTRA_CRYPT
                    cver, i = getv(b, i)
                    cflags, i = getv(b, i)
                    lg2 = b[i]; i += 1
                    salt = b[i:i+16]; i += 16
                    initv = b[i:i+16]; i += 16
                    psw = b[i:i+8]; i += 8
                    csum = b[i:i+4]; i += 4
                    print("        FHEXTRA_CRYPT ver=%d pswcheck=%d hashmac=%d lg2=%d"
                          % (cver, cflags & 1, (cflags >> 1) & 1, lg2))
                    print("          salt    =", salt.hex())
                    print("          initv   =", initv.hex())
                    print("          pswcheck=", psw.hex())
                    print("          csum    =", csum.hex())
                elif recType == 2:  # FHEXTRA_HASH
                    print("        FHEXTRA_HASH blake2 =", b[i:i+32].hex())
                i = recEnd
            i = eEnd
        i = hdrEnd
        if dataSize:
            print("      [packed data %d bytes]" % dataSize)
            i += dataSize

for p in sys.argv[1:]:
    parse(p)
