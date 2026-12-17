/* Freestanding syscall helper for the probe campaign. No libc. */
typedef long i64;
static i64 sc(i64 n, i64 a, i64 b, i64 c) {
    i64 r;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
    return r;
}
__asm__(".global _start\n_start:\n movq %rsp,%rdi\n andq $-16,%rsp\n call entry\n");

static void ex(i64 code) {
    sc(60, code, 0, 0);
    for (;;) {}
}

void entry(i64 *sp) {
    i64 argc = sp[0];
    char **argv = (char **)(sp + 1);
    if (argc < 2) ex(1);
    char c = argv[1][0];
    i64 r = -1;
    if (c == 'm') r = sc(319, (i64)"x", 0, 0);          /* memfd_create */
    else if (c == 'u') r = sc(323, 0, 0, 0);            /* userfaultfd */
    else if (c == 'i') r = sc(425, 2, 0x1000, 0);       /* io_uring_setup (bad ptr accepted? EFAULT) */
    else if (c == 'p') r = sc(101, 0, 0, 0);            /* ptrace(PTRACE_TRACEME) */
    else if (c == 'h') r = sc(304, -100, 0, 0);         /* open_by_handle_at */
    else if (c == 'n') r = sc(308, -1, 0, 0);           /* setns(bad fd) */
    else if (c == 'c') r = sc(126, 0, 0, 0);            /* capset(NULL,NULL) EFAULT */
    else if (c == 's') r = sc(105, 0, 0, 0);            /* setuid(0) */
    else if (c == 'k') r = sc(175, 0, 0, 0);            /* init_module(NULL,0,"") EFAULT */
    else if (c == 'q') r = sc(313, -1, 0, 0);           /* finit_module(bad fd) */
    else if (c == 'w') r = sc(169, 0, 0, 0);            /* reboot? no-op guard */
    ex(r == 0 ? 0 : 2);
}
