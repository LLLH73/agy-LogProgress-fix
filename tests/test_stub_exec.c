/*
 * Native x86_64 execution harness for the assembled LogProgress cave stub.
 *
 * Reads raw cave machine code emitted by agy_logprogress_fix._assemble_cave_stub
 * with cave_va = 0x1000 and utf8_call_va = 0x1100 (offset +0x100 = 256), loads
 * it into an executable memory page, invokes it inside a Go-like stack frame,
 * and validates all 7+ edge cases on real x86_64 hardware.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#else
#include <sys/mman.h>
#include <unistd.h>
#endif

typedef struct {
    const char *ptr;
    int64_t len;
} GoString;

typedef struct {
    const char *out_ptr;
    uint64_t out_len;
    GoString *last_str;
    const char *res_ptr;
    uint64_t res_len;
    uint8_t flag;
    uint8_t sentinel_ok;
    uint8_t regs_ok;
} StubCallCtx;

typedef void (*TrampolineFn)(StubCallCtx *ctx);

static void *alloc_exec_page(size_t sz) {
#ifdef _WIN32
    return VirtualAlloc(NULL, sz, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
#else
    void *p = mmap(NULL, sz, PROT_READ | PROT_WRITE | PROT_EXEC,
                   MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    return (p == MAP_FAILED) ? NULL : p;
#endif
}

static void free_exec_page(void *p, size_t sz) {
#ifdef _WIN32
    (void)sz;
    VirtualFree(p, 0, MEM_RELEASE);
#else
    munmap(p, sz);
#endif
}

/*
 * Write Windows x64 / SysV x64 helper trampolines onto the RWX page:
 *   page + 0x000: cave_stub (jumps to page + 0x100)
 *   page + 0x100: exit stub (captures rax, rbx, [rsp+0x2f], checks sentinels/regs, restores & ret)
 *   page + 0x200: entry stub (saves callee regs, builds 0xA0-byte Go frame, jumps to page + 0x000)
 */
static void build_trampolines(uint8_t *page) {
    /* Entry at page + 0x200: arg0 in rcx (Win64) or rdi (SysV) */
    uint8_t *e = page + 0x200;
    size_t k = 0;
#ifndef _WIN32
    /* mov rcx, rdi */
    e[k++] = 0x48; e[k++] = 0x89; e[k++] = 0xF9;
#endif
    /* push rbx; push rsi; push rdi; push rbp; push r14; push r15 */
    e[k++] = 0x53; e[k++] = 0x56; e[k++] = 0x57; e[k++] = 0x55;
    e[k++] = 0x41; e[k++] = 0x56; e[k++] = 0x41; e[k++] = 0x57;
    /* sub rsp, 0xa0 */
    e[k++] = 0x48; e[k++] = 0x81; e[k++] = 0xEC;
    uint32_t frame = 0xA0;
    memcpy(e + k, &frame, 4); k += 4;
    /* mov [rsp+0x90], rcx (ctx) */
    e[k++] = 0x48; e[k++] = 0x89; e[k++] = 0x8C; e[k++] = 0x24;
    uint32_t off90 = 0x90; memcpy(e + k, &off90, 4); k += 4;
    /* mov rax, [rcx+0] ; mov [rsp+0x48], rax */
    e[k++] = 0x48; e[k++] = 0x8B; e[k++] = 0x01;
    e[k++] = 0x48; e[k++] = 0x89; e[k++] = 0x44; e[k++] = 0x24; e[k++] = 0x48;
    /* mov rax, [rcx+8] ; mov [rsp+0x30], rax */
    e[k++] = 0x48; e[k++] = 0x8B; e[k++] = 0x41; e[k++] = 0x08;
    e[k++] = 0x48; e[k++] = 0x89; e[k++] = 0x44; e[k++] = 0x24; e[k++] = 0x30;
    /* mov rax, [rcx+16] ; mov [rsp+0x88], rax */
    e[k++] = 0x48; e[k++] = 0x8B; e[k++] = 0x41; e[k++] = 0x10;
    e[k++] = 0x48; e[k++] = 0x89; e[k++] = 0x84; e[k++] = 0x24;
    uint32_t off88 = 0x88; memcpy(e + k, &off88, 4); k += 4;
    /* Fill [rsp+0x00 .. 0x2e] (47 bytes) with 0xAA */
    /* mov rdi, rsp ; mov al, 0xaa ; mov ecx, 0x2f ; cld ; rep stosb */
    e[k++] = 0x48; e[k++] = 0x89; e[k++] = 0xE7;
    e[k++] = 0xB0; e[k++] = 0xAA;
    e[k++] = 0xB9; uint32_t c2f = 0x2F; memcpy(e + k, &c2f, 4); k += 4;
    e[k++] = 0xFC; e[k++] = 0xF3; e[k++] = 0xAA;
    /* Set sentinel values in rbp, r14, r15 */
    /* movabs rbp, 0x1122334455667788 */
    e[k++] = 0x48; e[k++] = 0xBD;
    uint64_t m_rbp = 0x1122334455667788ULL; memcpy(e + k, &m_rbp, 8); k += 8;
    /* movabs r14, 0xCAFEBABEDEADBEEF */
    e[k++] = 0x49; e[k++] = 0xBE;
    uint64_t m_r14 = 0xCAFEBABEDEADBEEFULL; memcpy(e + k, &m_r14, 8); k += 8;
    /* movabs r15, 0x0123456789ABCDEF */
    e[k++] = 0x49; e[k++] = 0xBF;
    uint64_t m_r15 = 0x0123456789ABCDEFULL; memcpy(e + k, &m_r15, 8); k += 8;
    /* jmp rel32 back to page + 0x000 */
    e[k++] = 0xE9;
    int32_t jmp_back = -(int32_t)(0x200 + k + 4);
    memcpy(e + k, &jmp_back, 4); k += 4;

    /* Exit at page + 0x100 (where cave jumps on `utf8_call_va`) */
    uint8_t *x = page + 0x100;
    size_t j = 0;
    /* mov rcx, [rsp+0x90] (ctx) */
    x[j++] = 0x48; x[j++] = 0x8B; x[j++] = 0x8C; x[j++] = 0x24;
    memcpy(x + j, &off90, 4); j += 4;
    /* mov [rcx+24], rax ; mov [rcx+32], rbx */
    x[j++] = 0x48; x[j++] = 0x89; x[j++] = 0x41; x[j++] = 0x18;
    x[j++] = 0x48; x[j++] = 0x89; x[j++] = 0x59; x[j++] = 0x20;
    /* mov al, [rsp+0x2f] ; mov [rcx+40], al */
    x[j++] = 0x8A; x[j++] = 0x44; x[j++] = 0x24; x[j++] = 0x2F;
    x[j++] = 0x88; x[j++] = 0x41; x[j++] = 0x28;
    /* Verify [rsp+0x00..0x2e] == 0xAA: mov rdi, rsp; mov al, 0xaa; mov ecx, 0x2f; cld; repe scasb */
    x[j++] = 0x48; x[j++] = 0x89; x[j++] = 0xE7;
    x[j++] = 0xB0; x[j++] = 0xAA;
    x[j++] = 0xB9; memcpy(x + j, &c2f, 4); j += 4;
    x[j++] = 0xFC; x[j++] = 0xF3; x[j++] = 0xAE;
    /* sete al ; mov rcx, [rsp+0x90] ; mov [rcx+41], al */
    x[j++] = 0x0F; x[j++] = 0x94; x[j++] = 0xC0;
    x[j++] = 0x48; x[j++] = 0x8B; x[j++] = 0x8C; x[j++] = 0x24;
    memcpy(x + j, &off90, 4); j += 4;
    x[j++] = 0x88; x[j++] = 0x41; x[j++] = 0x29;
    /* Check rbp, r14, r15 == magics */
    /* mov r8d, 1 */
    x[j++] = 0x41; x[j++] = 0xB8; uint32_t one = 1; memcpy(x + j, &one, 4); j += 4;
    /* movabs rdx, m_rbp; cmp rbp, rdx; je +3; xor r8d, r8d */
    x[j++] = 0x48; x[j++] = 0xBA; memcpy(x + j, &m_rbp, 8); j += 8;
    x[j++] = 0x48; x[j++] = 0x39; x[j++] = 0xD5;
    x[j++] = 0x74; x[j++] = 0x03;
    x[j++] = 0x45; x[j++] = 0x31; x[j++] = 0xC0;
    /* movabs rdx, m_r14; cmp r14, rdx; je +3; xor r8d, r8d */
    x[j++] = 0x48; x[j++] = 0xBA; memcpy(x + j, &m_r14, 8); j += 8;
    x[j++] = 0x49; x[j++] = 0x39; x[j++] = 0xD6;
    x[j++] = 0x74; x[j++] = 0x03;
    x[j++] = 0x45; x[j++] = 0x31; x[j++] = 0xC0;
    /* movabs rdx, m_r15; cmp r15, rdx; je +3; xor r8d, r8d */
    x[j++] = 0x48; x[j++] = 0xBA; memcpy(x + j, &m_r15, 8); j += 8;
    x[j++] = 0x49; x[j++] = 0x39; x[j++] = 0xD7;
    x[j++] = 0x74; x[j++] = 0x03;
    x[j++] = 0x45; x[j++] = 0x31; x[j++] = 0xC0;
    /* mov [rcx+42], r8b */
    x[j++] = 0x44; x[j++] = 0x88; x[j++] = 0x41; x[j++] = 0x2A;
    /* add rsp, 0xa0 */
    x[j++] = 0x48; x[j++] = 0x81; x[j++] = 0xC4; memcpy(x + j, &frame, 4); j += 4;
    /* pop r15; pop r14; pop rbp; pop rdi; pop rsi; pop rbx; ret */
    x[j++] = 0x41; x[j++] = 0x5F; x[j++] = 0x41; x[j++] = 0x5E;
    x[j++] = 0x5D; x[j++] = 0x5F; x[j++] = 0x5E; x[j++] = 0x5B; x[j++] = 0xC3;
}

static int run_case(
    TrampolineFn fn,
    const char *name,
    GoString *last_str,
    const char *new_buf,
    uint64_t new_len,
    uint8_t exp_flag,
    const char *exp_ptr,
    uint64_t exp_len
) {
    StubCallCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.out_ptr = new_buf;
    ctx.out_len = new_len;
    ctx.last_str = last_str;

    fn(&ctx);

    if (!ctx.sentinel_ok || !ctx.regs_ok) {
        fprintf(stderr, "FAIL [%s]: stack sentinel=%u regs=%u\n",
                name, ctx.sentinel_ok, ctx.regs_ok);
        return 1;
    }
    if (ctx.flag != exp_flag || ctx.res_ptr != exp_ptr || ctx.res_len != exp_len) {
        fprintf(stderr,
                "FAIL [%s]: flag=%u (exp %u), ptr=%p (exp %p), len=%llu (exp %llu)\n",
                name, ctx.flag, exp_flag, (const void *)ctx.res_ptr, (const void *)exp_ptr,
                (unsigned long long)ctx.res_len, (unsigned long long)exp_len);
        return 1;
    }
    if (memcmp(ctx.res_ptr, exp_ptr, (size_t)exp_len) != 0) {
        fprintf(stderr, "FAIL [%s]: output slice bytes mismatch\n", name);
        return 1;
    }
    printf("PASS [%s]: flag=%u delta_len=%llu\n",
           name, ctx.flag, (unsigned long long)ctx.res_len);
    return 0;
}

int main(int argc, char **argv) {
    if (argc != 2) {
        fprintf(stderr, "Usage: %s <cave_stub.bin>\n", argv[0]);
        return 2;
    }
    FILE *f = fopen(argv[1], "rb");
    if (!f) {
        perror("fopen");
        return 2;
    }
    uint8_t *page = (uint8_t *)alloc_exec_page(4096);
    if (!page) {
        fprintf(stderr, "alloc_exec_page failed\n");
        fclose(f);
        return 2;
    }
    memset(page, 0xCC, 4096);
    size_t nread = fread(page, 1, 256, f);
    fclose(f);
    if (nread == 0 || nread >= 256) {
        fprintf(stderr, "Invalid cave stub size: %zu\n", nread);
        free_exec_page(page, 4096);
        return 2;
    }

    build_trampolines(page);
    TrampolineFn fn = (TrampolineFn)(page + 0x200);

    int failures = 0;

    /* 1. First write: last.len == 0 */
    {
        const char *s = "hello";
        GoString last = { "", 0 };
        failures += run_case(fn, "first_write_empty_last", &last, s, 5, 1, s, 5);
        failures += run_case(fn, "first_write_nil_last", NULL, s, 5, 1, s, 5);
    }

    /* 2. ASCII append: len 5 -> 11 */
    {
        const char *old_s = "hello";
        const char *new_s = "hello world";
        GoString last = { old_s, 5 };
        failures += run_case(fn, "ascii_append", &last, new_s, 11, 0, new_s + 5, 6);
    }

    /* 3. Multi-byte UTF-8 append: "你好" -> "你好喵" */
    {
        const char *old_s = "\xe4\xbd\xa0\xe5\xa5\xbd";
        const char *new_s = "\xe4\xbd\xa0\xe5\xa5\xbd\xe5\x96\xb5";
        GoString last = { old_s, 6 };
        failures += run_case(fn, "utf8_multibyte_append", &last, new_s, 9, 0, new_s + 6, 3);
    }

    /* 4. Split UTF-8 rune across boundary: "\xe5" -> "\xe5\x96\xb5" */
    {
        const char *old_s = "\xe5";
        const char *new_s = "\xe5\x96\xb5";
        GoString last = { old_s, 1 };
        failures += run_case(fn, "split_utf8_boundary", &last, new_s, 3, 1, new_s, 3);
    }

    /* 5. Shrunk output: "hello world" -> "hi" */
    {
        const char *old_s = "hello world";
        const char *new_s = "hi";
        GoString last = { old_s, 11 };
        failures += run_case(fn, "shrunk_output", &last, new_s, 2, 1, new_s, 2);
    }

    /* 6. Prefix mutated: "hello world" -> "HELLO world!" */
    {
        const char *old_s = "hello world";
        const char *new_s = "HELLO world!";
        GoString last = { old_s, 11 };
        failures += run_case(fn, "prefix_mutated", &last, new_s, 12, 1, new_s, 12);
    }

    /* 7. Large & 8-byte boundary lengths */
    {
        const size_t lens[] = {1, 7, 8, 9, 15, 16, 17, 100003};
        size_t max_len = 100003 + 12;
        char *buf_old = (char *)malloc(max_len);
        char *buf_new = (char *)malloc(max_len);
        for (size_t i = 0; i < max_len; i++) {
            buf_old[i] = (char)('A' + (i % 26));
            buf_new[i] = buf_old[i];
        }
        for (size_t idx = 0; idx < sizeof(lens) / sizeof(lens[0]); idx++) {
            size_t L = lens[idx];
            GoString last = { buf_old, (int64_t)L };
            char cname[64];
            snprintf(cname, sizeof(cname), "boundary_len_%zu", L);
            failures += run_case(fn, cname, &last, buf_new, L + 12, 0, buf_new + L, 12);
        }
        /* Also test mutation in the final unaligned tail byte */
        buf_new[100002] ^= 1;
        GoString last_mut = { buf_old, 100003 };
        failures += run_case(fn, "tail_byte_mutated", &last_mut, buf_new, 100003 + 12, 1, buf_new, 100003 + 12);
        free(buf_old);
        free(buf_new);
    }

    free_exec_page(page, 4096);
    if (failures == 0) {
        printf("ALL NATIVE STUB TESTS PASSED\n");
    }
    return failures ? 1 : 0;
}
