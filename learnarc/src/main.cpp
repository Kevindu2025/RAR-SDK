// ============================================================================
// main.cpp - learnarc 命令行（学习用压缩/加密/解压工具）
// ----------------------------------------------------------------------------
// 用法：
//   learnarc a  [-m0|-m1|-m2] [-p密码] [-o阶数] 档案.la 文件...
//        a  = 添加文件建档案
//        -m0 存储 / -m1 LZ77+Huffman（默认） / -m2 PPM
//   learnarc x  [-p密码] 档案.la [输出目录]
//        x  = 解压全部
//   learnarc l  档案.la
//        l  = 列表（含方法/压缩率/加密状态）
//   learnarc t  [-p密码] 档案.la
//        t  = 完整性测试（解压到内存并校验 CRC，不落盘）
//
// 例子（对照 RAR 命令习惯）：
//   learnarc a  out.la file1.txt file2.bin
//   learnarc a  -m2 out.la book.txt          # PPM（RAR -m5 的思想）
//   learnarc a  -m1 -psecret out.la *.bin    # LZ + AES 加密（RAR -p 的思想）
//   learnarc t  -psecret out.la
//   learnarc x  -psecret out.la outdir
// ============================================================================
#include "container.hpp"
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <algorithm>

#ifdef _WIN32
#include <windows.h>
#endif

using namespace learnarc;

// ------------------------------------------------------------ 文件工具 --
static bool read_file(const char *path, std::vector<uint8_t> &buf, std::string *err)
{
    FILE *f = fopen(path, "rb");
    if (!f) { if (err) *err = std::string("cannot open ") + path; return false; }
    fseek(f, 0, SEEK_END); long sz = ftell(f); fseek(f, 0, SEEK_SET);
    if (sz < 0) { fclose(f); if (err) *err = "seek failed"; return false; }
    buf.resize((size_t)sz);
    if (sz > 0 && fread(buf.data(), 1, (size_t)sz, f) != (size_t)sz) {
        fclose(f); if (err) *err = "read failed"; return false;
    }
    fclose(f);
    return true;
}

static bool write_file(const char *path, const std::vector<uint8_t> &buf, std::string *err)
{
    FILE *f = fopen(path, "wb");
    if (!f) { if (err) *err = std::string("cannot create ") + path; return false; }
    if (!buf.empty() && fwrite(buf.data(), 1, buf.size(), f) != buf.size()) {
        fclose(f); if (err) *err = "write failed"; return false;
    }
    fclose(f);
    return true;
}

static std::string basename_of(const std::string &p)
{
    size_t s = p.find_last_of("/\\");
    return s == std::string::npos ? p : p.substr(s + 1);
}

// ------------------------------------------------------------------ main --
int main(int argc, char **argv)
{
    if (argc < 3) {
        printf("learnarc - teaching-grade compressor (LZ77+Huffman / PPM / AES)\n"
               "usage:\n"
               "  learnarc a [-m0|-m1|-m2] [-pPW] [-oK] arc.la file...\n"
               "  learnarc x [-pPW] arc.la [outdir]\n"
               "  learnarc l arc.la\n"
               "  learnarc t [-pPW] arc.la\n");
        return 2;
    }
    std::string cmd = argv[1];
    std::vector<std::string> rest;
    AddOptions opt;
    opt.method = 1;
    std::string password;
    bool havePw = false;

    for (int i = 2; i < argc; i++) {
        std::string a = argv[i];
        if (a == "-m0") opt.method = 0;
        else if (a == "-m1") opt.method = 1;
        else if (a == "-m2") { opt.method = 2; }
        else if (a.rfind("-p", 0) == 0 && a.size() > 2) { password = a.substr(2); havePw = true; opt.encrypt = true; opt.password = password.c_str(); }
        else if (a.rfind("-o", 0) == 0 && a.size() > 2) opt.ppmOrder = (std::max)(1, atoi(a.c_str() + 2));
        else rest.push_back(a);
    }
    if (rest.empty()) { printf("no archive name\n"); return 2; }
    const std::string &arcName = rest[0];

    // ------------------------------- a：建档案 -------------------------------
    if (cmd == "a") {
        if (rest.size() < 2) { printf("no input files\n"); return 2; }
        std::vector<uint8_t> arc;
        archive_init(arc);
        for (size_t fi = 1; fi < rest.size(); fi++) {
            std::vector<uint8_t> data;
            std::string err;
            if (!read_file(rest[fi].c_str(), data, &err)) { printf("ERR %s\n", err.c_str()); return 1; }
            std::string name = basename_of(rest[fi]);
            std::string aerr;
            int rc = add_one(arc, name, data.data(), data.size(), opt, &aerr);
            if (rc) { printf("ERR add %s: %s\n", name.c_str(), aerr.c_str()); return 1; }
            printf("  added %-30s %8zu -> method %s%s\n", name.c_str(), data.size(),
                   opt.method == 0 ? "store" : opt.method == 1 ? "lzh  " : "ppm  ",
                   opt.encrypt ? " (encrypted)" : "");
        }
        archive_finish(arc);
        std::string werr;
        if (!write_file(arcName.c_str(), arc, &werr)) { printf("ERR %s\n", werr.c_str()); return 1; }
        printf("OK %s (%zu bytes, %zu files)\n", arcName.c_str(), arc.size(), rest.size() - 1);
        return 0;
    }

    // 读取档案
    std::vector<uint8_t> arcBuf;
    std::string rerr;
    if (!read_file(arcName.c_str(), arcBuf, &rerr)) { printf("ERR %s\n", rerr.c_str()); return 1; }

    // ------------------------------- l：列表 -------------------------------
    if (cmd == "l") {
        printf("    method  encrypted   origLen   compLen   ratio  name\n");
        printf("    ------  --------   --------   --------  -----  ----\n");
        size_t totalO = 0, totalC = 0; int n = 0;
        std::string ierr;
        int rc = iterate(arcBuf.data(), arcBuf.size(), [&](const EntryInfo &e, const uint8_t *, size_t) {
            totalO += e.origLen; totalC += e.compLen; n++;
            printf("    %-6s  %-8s %9zu %9zu %6.1f%%  %s\n",
                   e.method == 0 ? "store" : e.method == 1 ? "lzh" : "ppm",
                   e.encrypted ? "yes" : "no",
                   e.origLen, e.compLen,
                   e.origLen ? 100.0 * e.compLen / e.origLen : 0.0,
                   e.name.c_str());
            return 0;
        }, &ierr);
        if (rc) { printf("ERR %s\n", ierr.c_str()); return 1; }
        printf("    total: %d files, %zu -> %zu (%.1f%%)\n", n, totalO, totalC,
               totalO ? 100.0 * totalC / totalO : 0.0);
        return 0;
    }

    // ------------------------------- t：测试 -------------------------------
    if (cmd == "t") {
        std::string ierr;
        int nOk = 0;
        int rc = iterate(arcBuf.data(), arcBuf.size(), [&](const EntryInfo &e, const uint8_t *d, size_t dl) {
            std::vector<uint8_t> out;
            std::string xerr;
            int xr = extract_entry(e, d, dl, havePw ? password.c_str() : nullptr, out, &xerr);
            if (xr) { printf("FAIL %-30s %s\n", e.name.c_str(), xerr.c_str()); return 0; }
            printf("OK   %-30s %zu bytes%s\n", e.name.c_str(), out.size(),
                   e.encrypted ? " (decrypted)" : "");
            nOk++;
            return 0;
        }, &ierr);
        if (rc) { printf("ERR %s\n", ierr.c_str()); return 1; }
        printf("tested: %d ok\n", nOk);
        return 0;
    }

    // ------------------------------- x：解压 -------------------------------
    if (cmd == "x") {
        std::string outdir = rest.size() > 1 ? rest[1] : ".";
#ifdef _WIN32
        if (outdir.size() && outdir.back() != '/' && outdir.back() != '\\') outdir += '\\';
        CreateDirectoryA(outdir.c_str(), NULL);
#else
        mkdir(outdir.c_str(), 0755);
#endif
        std::string ierr;
        int nOk = 0;
        int rc = iterate(arcBuf.data(), arcBuf.size(), [&](const EntryInfo &e, const uint8_t *d, size_t dl) {
            std::vector<uint8_t> out;
            std::string xerr;
            int xr = extract_entry(e, d, dl, havePw ? password.c_str() : nullptr, out, &xerr);
            if (xr) { printf("FAIL %-30s %s\n", e.name.c_str(), xerr.c_str()); return 0; }
            std::string path = outdir + e.name;
            std::string werr;
            if (!write_file(path.c_str(), out, &werr)) { printf("ERR %s\n", werr.c_str()); return 1; }
            printf("  extracted %-28s %zu bytes\n", e.name.c_str(), out.size());
            nOk++;
            return 0;
        }, &ierr);
        if (rc) { printf("ERR %s\n", ierr.c_str()); return 1; }
        printf("extracted %d files to %s\n", nOk, outdir.c_str());
        return 0;
    }

    printf("unknown command: %s\n", cmd.c_str());
    return 2;
}
