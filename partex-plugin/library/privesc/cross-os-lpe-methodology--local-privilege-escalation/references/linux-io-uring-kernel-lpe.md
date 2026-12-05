# Linux io_uring Kernel Local Privilege Escalation

`io_uring` = recurring kernel LPE source due to async I/O complexity, fixed-file registration, task lifecycle. Two exploit chains: (1) task identity confusion in `io_req_init_async` → invalid `kfree` on pointer into middle of live `struct io_uring_task` (kmalloc-256); (2) UAF in fixed-file GC path via race w/ Unix socket GC, using "ring spray" heap reclamation. Both escalate unprivileged user (or container) → root on host kernel.

## Indicators

- Kernel versions w/ `io_uring` accessible w/o priv (common on Linux; disabled on Android post-disclosure)
- `IORING_SETUP_IOPOLL` supported, not restricted to priv
- `io_uring` syscalls not blocked by seccomp
- `io_uring_register(IO_URING_REGISTER_FILES)` permitted for unpriv (fixed-file GC UAF prereq)
- `/proc/sys/kernel/io_uring_disabled` not `2`
- Kernel 5.10–5.19 for fixed-file GC UAF (ring spray variant)

---

## Variant 1: Identity Confusion Invalid-Free (io_req_init_async)

`io_req_init_async` assumes `current` (executing thread) = original request submitter. When `IORING_SETUP_IOPOLL` enabled + thread exits via `execve` while I/O from another thread in-flight → exiting thread reaps pending events, calls `io_req_init_async` w/ *exiting thread's* identity → `io_put_identity` calls `kfree` on pointer into middle of exiting thread's embedded `struct io_uring_task`. Heap groom → arb kernel write → root.

```c
/* BUG: assigns current thread's identity, not the original request submitter's */
static inline void io_req_init_async(struct io_kiocb *req)
{
    struct io_uring_task *tctx = current->io_uring;  // wrong: current is exiting thread
    req->work.identity = tctx->identity;
}

/* During cleanup: kfree called on pointer into middle of live io_uring_task */
static void io_put_identity(struct io_uring_task *tctx, struct io_kiocb *req)
{
    if (req->work.identity == &tctx->__identity)
        return;
    if (refcount_dec_and_test(&req->work.identity->count))
        kfree(req->work.identity);  /* INVALID: frees into middle of exiting thread's io_uring_task */
}
```

**Exploitation chain:**
1. **Trigger race**: Race `execve` against `IORING_SETUP_IOPOLL` I/O. In containers (overlayfs), use `/etc/resolv.conf` as `O_DIRECT`-capable file
2. **Heap grooming**: Spray `msg_msgseg` around target freed slot in `kmalloc-256`
3. **Info leak**: Place `struct timerfd_ctx` at freed slot; `timerfd_settime(CLOCK_REALTIME)` → read `timerfd_ctx->t.tmr->function` → kernel base; self-referential list ptrs → heap addr
4. **Freelist hardening bypass**: Fill slab + free `timerfd_ctx` (ptr → NULL, reveals XOR key `s->random`)
5. **PC control**: Hijack freelist → overwrite `timerfd_ctx->tmr.function`
6. **Code exec via binfmt overwrite**: Overwrite `struct linux_binfmt.load_binary` callback via ROP; trigger via `execve` on invalid binary → walks binfmt handler list
7. **Clean return via Telefork**: `fork()` + `msleep()` from interrupt context; child returns to userspace as root

| Constraint | Bypass |
|---|---|
| `CONFIG_HARDENED_USERCOPY` | Use `timerfd_ctx` — no `copy_from_user` across slab slot boundary needed |
| `CONFIG_SLAB_FREELIST_HARDENED` | Leak `s->random` by filling slab and freeing `timerfd_ctx`; NULL ptr reveals XOR key |
| overlayfs / no `O_DIRECT` | Use `/etc/resolv.conf` (accessible via `O_DIRECT` in containers) |
| KPTI / return from interrupt context | Telefork: `fork()` + `msleep()` in interrupt context creates clean userspace child |

```c
/* Phase 1: Set up IORING_SETUP_IOPOLL ring */
int ring_fd = io_uring_setup(32, &params);  /* params.flags |= IORING_SETUP_IOPOLL */
int file_fd = open("/etc/resolv.conf", O_RDONLY | O_DIRECT);

/* Phase 2: Race execve against in-flight IOPOLL operations */
/* Thread A: submit read SQE; Thread B: call execve() */

/* Phase 3: After invalid-free, spray msg_msgseg; place timerfd_ctx */
int tfd = timerfd_create(CLOCK_REALTIME, 0);
timerfd_settime(tfd, 0, &its, NULL);
/* Read timerfd_ctx->t.tmr->function to leak kernel base */

/* Phase 4: Overwrite binfmt handler list via ROP */
/* execve("/dev/null/invalid") → walks binfmt list, calls overwritten fn ptr */

/* Phase 5: Telefork — fork in interrupt context → child returns to userspace as root */
```

---

## Variant 2: Fixed-File GC Use-After-Free w/ Ring Spray

`io_uring` fixed files registered via `IO_URING_REGISTER_FILES`. To handle ref cycles (like `SCM_RIGHTS`), creates AF_UNIX socket + mirrors fixed files into socket buffers. Unix socket GC considers file garbage-eligible once only reachable via cycles — but async `io_uring` request may still hold ptr → UAF.

Linked-request "weird machine": `IOSQE_LINK` chains exec serially. Blocks on pipe/socket → attacker controls when op executes against freed file.

**Ring spray:** After freeing victim file's slab pages, reallocate as `io_uring` ring buffers via `io_mem_alloc()` → `__get_free_pages()` (bypasses per-slab freelists). Rings `mmap`'d to userspace → live R/W view of freed object's memory.

```c
static void *io_mem_alloc(size_t size)
{
    gfp_t gfp_flags = GFP_KERNEL | __GFP_ZERO | __GFP_NOWARN | __GFP_COMP | __GFP_NORETRY;
    return (void *) __get_free_pages(gfp_flags, get_order(size));
}
```

| Property | Benefit |
|---|---|
| Exact slab alignment | Rings occupy same physical pages as freed object |
| No allocator races | Bypasses per-slab freelists; one allocation reclaims exact pages |
| Live R/W via mmap | Every byte written from userspace immediately visible to kernel code |
| No special privileges | `io_uring_setup()` + `mmap()` require no capabilities |

**Full chain:**
- Stage 1: Cross-cache verify (ring spray + forge flags + alloc `memfd`)
- Stage 2: KASLR leak via provided-buffer side-channel (256 `IORING_OP_RECVMSG` w/ candidate bytes for `f_op`)
- Stage 3: Heap leak via self-pointer write (forge `f_op->fadvise` to `netdev_init` → `INIT_LIST_HEAD` writes addr of forged file into itself)
- Stage 4: Credential overwrite via 32-bit read/write gadgets; walk `unix_gc_inflight.prev` → `task_struct` → overwrite `cred` + `nsproxy` → root

```c
/* Setup: create ring + register fixed file in reference cycle */
int ring = io_uring_setup(256, &params);
int sock = socket(AF_UNIX, SOCK_DGRAM, 0);
io_uring_register(ring, IO_URING_REGISTER_FILES, &sock, 1);
close(sock);  /* drop direct ref — now only reachable through cycle */

/* Queue 16 chains × 16 ops (limited by RLIMIT_MEMLOCK 64 KiB) before dropping ring fd */
close(ring);  /* → GC triggers, frees fixed file struct */

/* Ring spray: allocate new io_uring rings to reclaim freed pages */
for (int i = 0; i < NUM_SPRAY; i++) {
    spray_ring[i] = io_uring_setup(SQE_COUNT, &params2);
    spray_map[i] = mmap(NULL, RING_SIZE, PROT_READ|PROT_WRITE,
                        MAP_SHARED, spray_ring[i], IORING_OFF_SQ_RING);
}
```

---

## Validation

```bash
# Check io_uring availability
cat /proc/sys/kernel/io_uring_disabled
# 0 = unrestricted, 1 = restricted to CAP_NET_ADMIN, 2 = disabled

uname -r  # Fixed-file GC UAF: 5.10–5.19

zcat /proc/config.gz 2>/dev/null | grep -E 'SLAB_FREELIST_HARDENED|HARDENED_USERCOPY'
```

Blue team indicators of ring spray:
- Burst of `io_uring_setup` + `mmap` syscalls from unprivileged process
- `io_uring_register(IO_URING_REGISTER_FILES)` immediately followed by fd close
- Large number of linked SQEs with `IOSQE_LINK`
- `memfd_create` burst after `io_uring` activity
- `IORING_OP_RECVMSG` with provided buffers on non-socket files

---

## Key Takeaways

- Async identity assumptions dangerous: any kernel subsystem assuming `current` = original submitter during async completion = candidate for identity confusion
- Ring spray = general-purpose cross-cache primitive: any kernel UAF where freed slab pages return to page allocator = candidate; eliminates alignment + allocator races
- Linked-request chains as weird machine: serialized ops w/ controlled blocking = programmable post-free primitive w/o new syscalls
- Provided-buffer side-channel KASLR defeat fully in-kernel: no extra info leaks or timing channels beyond what `io_uring` exposes
- Mitigations: restrict `io_uring` via seccomp; set `/proc/sys/kernel/io_uring_disabled` to `1`/`2`; restrict `IORING_SETUP_IOPOLL` to priv; apply patches promptly
