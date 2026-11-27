/** @file
  The compiler instrumentation routines for AddressSanitizer(ASan).

  Copyright (c) 2016, Intel Corporation. All rights reserved.<BR>
  This program and the accompanying materials
  are licensed and made available under the terms and conditions of the BSD License
  which accompanies this distribution.  The full text of the license may be found at
  http://opensource.org/licenses/bsd-license.php.

  THE PROGRAM IS DISTRIBUTED UNDER THE BSD LICENSE ON AN "AS IS" BASIS,
  WITHOUT WARRANTIES OR REPRESENTATIONS OF ANY KIND, EITHER EXPRESS OR IMPLIED.

**/


#include <Uefi.h>
#include <Library/Asan.h>
#include <Library/HobLib.h>
#include <Guid/EventGroup.h>

//
// The sanitizer runtime must never be instrumented. A DSC global
// "SAN_FLAGS ==" overrides an INF [BuildOptions], so this cannot be expressed
// in the build files -- at ASAN_SCOPE=full the platform flags reach this file
// whatever the INF says. Instrumenting it makes poisoning the shadow perform
// shadow-of-shadow checks and lets a report recurse into itself. Checking here
// is explicit (AsanInternal*/__asan_* call the shadow directly), so switching
// compiler instrumentation off costs no detection.
//
#if defined (__clang__)
#pragma clang attribute push (__attribute__((no_sanitize("address", "undefined"))), apply_to = function)
#endif

static const UINT64 kDefaultShadowScale = 3;
#define SHADOW_SCALE kDefaultShadowScale

UINT64 mShadowOffset = 0x5000000;
#define SHADOW_OFFSET mShadowOffset

#define MEM_TO_SHADOW(mem) (((mem) >> SHADOW_SCALE) + (SHADOW_OFFSET))
#define SHADOW_GRANULARITY (1ULL << SHADOW_SCALE)

#define ASAN_ASSERT(Expression)   \
do {                            \
  if (!(Expression)) {          \
    SerialOutput ("ASAN_ASSERT! ");   \
    SerialOutput (__FILE__);    \
    SerialOutput (", line:");   \
    CHAR8 NumStr[19];       \
    Num2Str64bit ( __LINE__ , NumStr);\
    SerialOutput (NumStr);    \
    SerialOutput (": ");        \
    SerialOutput (#Expression); \
    SerialOutput ("\n");        \
    ANALYZER_UNREACHABLE ();    \
  }                             \
} while (FALSE)


static BOOLEAN asan_inited = FALSE;
static BOOLEAN asan_is_deactivated = TRUE;
static BOOLEAN AsanCtorFlag = FALSE;
UINT64 mAsanShadowMemoryStart = 0;
UINT64 mAsanShadowMemorySize = 0;
UINT64 mAsanShadowMemoryEnd = 0;

VOID
SerialOutput(
  IN  CONST CHAR8      *String
  );

VOID
SerialOutput2(
  IN  CONST CHAR8      *String
  );

VOID
Num2Str8bit(
  IN  UINT8 Number,
  IN  CHAR8* NumStr
  );

VOID
Num2Str16bit(
  IN  UINT16 Number,
  IN  CHAR8* NumStr
  );

VOID
Num2Str64bit(
  IN  UINT64 Number,
  IN  CHAR8* NumStr
  );

UINTN RoundUpTo(UINTN size, UINTN boundary);
UINTN RoundDownTo(UINTN x, UINTN boundary);
/*
static inline BOOLEAN AddrIsInMem(UINTN a) {
//  return AddrIsInLowMem(a) || AddrIsInMidMem(a) || AddrIsInHighMem(a);
  return TRUE;
}
*/


// static const UINTN kCurrentStackFrameMagic = 0x41B58AB3;
// static const UINTN kRetiredStackFrameMagic = 0x45E0360E;

/* typedef unsigned char u8;
static BOOLEAN AdjacentShadowValuesAreFullyPoisoned(u8 *s) {
  return s[-1] > 127 && s[1] > 127;
} */

// Set by the generated harness right after HARNESS_START. While it is FALSE the
// sanitizer only logs, which is what a plain boot wants: this firmware emits ~630
// UBSan reports before the harness ever runs, and escalating those would kill every
// boot. While it is TRUE a report also tells the fuzzer the iteration is a solution.
BOOLEAN mAsanFuzzingActive = FALSE;

//
// The HOB, kept so the fuzzing window can be read from where every module can see it.
// AsanLib is a static library: mAsanFuzzingActive above is this module's own copy, and
// the harness that opens the window is a different module. Without the shared field a
// finding in the driver under test is printed and never escalated -- 714 findings and 4
// solutions in one run against EFI_DEVICE_PATH_UTILITIES_PROTOCOL, none of the four a
// sanitizer report.
//
STATIC ASAN_INFO  *mAsanInfo = NULL;

//
// Open in this module, or open for everyone. Either is enough: AsanSelfTest brackets its
// own cases before any HOB pointer is taken, and the generated harness opens the shared
// one for the driver it is calling.
//
STATIC
BOOLEAN
AsanFuzzingWindowOpen (
  VOID
  )
{
  if (mAsanFuzzingActive) {
    return TRUE;
  }
  return (BOOLEAN)((mAsanInfo != NULL) && (mAsanInfo->AsanFuzzingActive != 0));
}

//
// There is no ReadyToBoot arming flag here any more, and the reason is worth keeping.
//
// Reporting under libafl-qemu used to be gated twice: a per-image flag armed by a
// ReadyToBoot event, and the fuzzing window below. The event was registered from
// AsanLibConstructor, which runs in EVERY image that links AsanLib -- and the platform
// dsc resolves this library for DXE_SMM_DRIVER and SMM_CORE as well, so SMM drivers
// registered it too. Their notify function lives in SMRAM.
//
// That is a call DXE cannot make. SMM IPL locks the SMRAM window during late DXE; when
// BDS then signals ReadyToBoot, the core walks its notify list and calls a function
// inside the locked aperture. Measured on the EVAL-1 tree, SMRAM 7F001000-7FFFFFFF and
// the first fault at 7FC7D396, 885 debug lines after "SMM IPL locked SMRAM window":
// #UD, and because CpuDxe's CommonExceptionHandlerWorker is itself instrumented the
// handler faults again -- 1727 exceptions at one address and the guest is gone. With
// FIRNESS_QEMU_CRASH the handler also signals the fuzzer, so under libafl-qemu that
// becomes an END before the first START and the client wedges: the broker heartbeats
// "executions: 0" forever while the guest never prints another line.
//
// It cost four campaigns and two probes to find, all six stopping at a byte-identical
// point sixteen debug lines short of "[Bds]Booting", on SMM firmware only -- a non-SMM
// build has no module whose code is in SMRAM, which is why this never showed up before.
//
// The gate is gone rather than conditioned, because it was redundant. Its stated job was
// to stop an END before the first START, and the window gate below already does that:
// OvmfPkg/PlatformPei/MemDetect.c sets AsanFuzzingActive = 0 when it builds the HOB, and
// the only callers of AsanSetFuzzingActive are the generated harness -- which runs
// HARNESS_START before it opens anything -- and AsanSelfTest, which brackets its own
// cases. So nothing can report before START either way, and deleting this also retires
// the dangling-notify hazard the event always carried: a DXE driver whose entry point
// returns an error is unloaded, and OVMF has five of them, leaving a notify pointing
// into a freed image.
//
STATIC BOOLEAN  mAsanFuzzingAnnounced = FALSE;

VOID
AsanSetFuzzingActive (
  IN BOOLEAN Active
  )
{
  mAsanFuzzingActive = Active;
  //
  // and tell every other module, which has its own copy of the flag above
  //
  if (mAsanInfo != NULL) {
    mAsanInfo->AsanFuzzingActive = Active ? 1 : 0;
  }
  if (Active) {
    if (!mAsanFuzzingAnnounced) {
      mAsanFuzzingAnnounced = TRUE;
      //
      // The boundary between the firmware's own reports and the ones an input
      // provoked, marked on the serial stream itself.
      //
      // The report parser used to split on the line where DXE dispatches the
      // harness image. That line only reaches the same capture under Simics --
      // OVMF writes DEBUG to the ISA debug port, not to serial -- so under QEMU
      // the marker never appeared and every report was filed as boot noise. 88
      // of them in one campaign, none of them counted.
      //
      SerialOutput ("FIRNESS: fuzzing starts\n");
    }
  }
}

// Report the current iteration to TSFFS as a solution. This is the tsffs.h
// HARNESS_ASSERT sequence written out by hand so the sanitizer does not have to
// carry a fuzzer header: cpuid with eax = (N_STOP_ASSERT << 16) | MAGIC.
// Without it a detected error is printed and then executed, and TSFFS -- which only
// scores exceptions 12/13/14 -- never sees it.
//
// How a sanitizer report reaches the fuzzer. Two fuzzers, two instructions, and they are
// not interchangeable: TSFFS watches for a cpuid with a magic eax, while LibAFL-QEMU
// pattern matches four bytes during translation. Emitting the cpuid under LibAFL-QEMU is
// not an error -- cpuid is a legal instruction -- it simply does nothing, which is why an
// instrumented OVMF reported memory errors on the serial log and the fuzzer recorded
// zero objectives.
//
// Selected by ASAN_FUZZER_BACKEND, set per module in the platform dsc. 1 is TSFFS and the
// default, so a platform that says nothing keeps the behaviour it had.
//
#define ASAN_FUZZER_TSFFS       1
#define ASAN_FUZZER_LIBAFL_QEMU 2

#ifndef ASAN_FUZZER_BACKEND
#define ASAN_FUZZER_BACKEND  ASAN_FUZZER_TSFFS
#endif

//
// Reporting under libafl-qemu is gated once, by the fuzzing window above.
//
// It was gated twice. The first gate, a ReadyToBoot event, had to go: see the comment on
// mAsanFuzzingAnnounced for what it did to SMM firmware. The window is the gate that was
// ever load-bearing -- arming alone was tried first, on the reasoning that the harness is
// a boot option so anything after ReadyToBoot belongs to an iteration, and that is false:
// HiiDatabase exports its package lists between the two, and those findings ended every
// iteration before the harness ran (measured 2026-09-09: objectives 5, executions 5,
// corpus 0). A target that is not the generated harness -- AsanSelfTest, say -- opens the
// window for itself, exactly as it does under TSFFS.
//

//
// Regions a driver has no business touching. ASan describes allocations, so it has
// nothing to say about a pointer into flash, MMIO or SMRAM: the access is in bounds of
// something real, it is simply in bounds of the wrong thing. That is the shape of an
// SMM callout, and it is the firmware fault class a shadow of allocations cannot
// express at all.
//
// Eight slots, in a fixed array: this is consulted from the memory interceptors, and an
// allocation there would recurse into the allocator being instrumented.
//
#define ASAN_PROTECTED_REGIONS  8

STATIC BOOLEAN                mRegionChecksActive   = FALSE;

//
// Whether the region check looks at all, which is not the same question as whether
// a finding should end the iteration. Tying the two together means the only way to
// enable the check outside a campaign is to open the escalation window, and
// escalation is a LibAFL command -- an invalid opcode anywhere else, so a plain boot
// dies on the first report instead of scoring the rest.
//
//
// Both defined further down. The untrusted-read check sits above them because the
// load macro that calls it is compiled before either.
//
void AsanSignalSolution (VOID);

//
// What a double fetch knows that the access on its own does not.
//
// The access says "2 bytes were read at 0x1B56802C by ReadUnaligned16", and
// MdePkg/Library/BaseLib/Unaligned.c is a leaf utility called from everywhere -- nobody
// can patch that. The detector already holds the facts that make the finding actionable
// and was throwing all of them away:
//
//   Offset    Addr minus the base of the buffer the harness registered, which is the
//             OFFSET OF THE FIELD inside the caller-controlled struct. Triage joins it
//             to the handler's comm-buffer layout and gets a field name.
//   Size      how far that buffer reaches, so a reader can tell a field from the tail.
//   First*    the read that VALIDATED. Seen[] used to record only the granule, so the
//             report named the second read and lost the first, and the first is the one
//             whose check was bypassed.
//
// Passed by pointer and NULL for every other class, so the generic report path is
// unchanged for the classes that have no untrusted buffer behind them.
//
typedef struct {
  UINT64  Base;
  UINT64  Size;
  UINT64  Offset;
  UINT64  FirstIp;
  UINT64  FirstAddr;
  UINT64  FirstSize;
} ASAN_UNTRUSTED_FIELD;

//
// Forward declared for the same reason AsanSignalSolution above is: the firmware checks that
// call these sit earlier in the file than the definitions, and under -Werror an implicit
// declaration is an error, not a warning -- and because the implicit one is assumed
// non-static it also makes the real static definition "a static declaration following a
// non-static declaration".
//
STATIC
VOID
AsanEmitReport (
  IN CONST CHAR8  *bug_descr,
  IN UINTN        addr,
  IN UINTN        size,
  IN UINTN        is_write,
  IN UINTN        ip,
  IN CONST CHAR8  *where,
  IN CONST ASAN_UNTRUSTED_FIELD  *field       OPTIONAL
  );

//
// The whole of the guard, dedup, banner and report path. AsanReportFirmwareClass below is
// this with no field, and is the entry point every other firmware-specific check uses --
// its signature is declared by hand in AsanHelper.c and FwSanDxe.c, so it does not move.
//
STATIC
VOID
AsanReportFirmwareClassField (
  IN CONST CHAR8  *BugDescr,
  IN CONST CHAR8  *Detail,
  IN UINTN        Addr,
  IN UINTN        Size,
  IN UINTN        IsWrite,
  IN UINTN        Ip,
  IN CONST ASAN_UNTRUSTED_FIELD  *Field       OPTIONAL
  );

VOID
AsanReportFirmwareClass (
  IN CONST CHAR8  *BugDescr,
  IN CONST CHAR8  *Detail,
  IN UINTN        Addr,
  IN UINTN        Size,
  IN UINTN        IsWrite,
  IN UINTN        Ip
  );

//
// Memory something outside the firmware can still change while a call is running.
// Register it around a call, and a second read of a word already read during that call
// is a double fetch: whatever the first read validated is not necessarily what the
// second one used.
//
VOID
AsanRegisterUntrusted (
  IN UINT64  Base,
  IN UINT64  Size
  )
{
  if (mAsanInfo == NULL) {
    return;
  }

  //
  // Size 0 closes the window and forgets everything; anything else appends. A harness
  // registers each buffer it built and then closes once, which is why this appends
  // rather than replaces.
  //
  if (Size == 0) {
    mAsanInfo->AsanUntrustedCount     = 0;
    mAsanInfo->AsanUntrustedSeenCount = 0;
    return;
  }

  if (mAsanInfo->AsanUntrustedCount >= 4) {
    return;
  }

  mAsanInfo->AsanUntrustedBase[mAsanInfo->AsanUntrustedCount] = Base;
  mAsanInfo->AsanUntrustedEnd[mAsanInfo->AsanUntrustedCount]  = Base + Size - 1;
  mAsanInfo->AsanUntrustedCount++;
  mAsanInfo->AsanUntrustedSeenCount = 0;
}

//
// Called from the load path, so the cheap answer has to come first: with no buffer
// registered this is one load and a branch, which is what every instrumented read in
// the firmware pays.
//
VOID
AsanNoteUntrustedRead (
  IN UINTN  Addr,
  IN UINTN  Size,
  IN UINTN  Ip
  )
{
  UINT32                Index;
  UINT32                Region;
  UINT64                Word;
  ASAN_UNTRUSTED_FIELD  Field;

  if ((mAsanInfo == NULL) || (mAsanInfo->AsanUntrustedCount == 0)) {
    return;
  }

  //
  // WHICH buffer, not just whether. The offset of the field is measured from this
  // region's base, so the index has to survive the search -- it used to be a BOOLEAN and
  // the loop variable was then reused by the dedup walk below, which is why this is a
  // separate variable rather than the broken-out Index.
  //
  Region = mAsanInfo->AsanUntrustedCount;
  for (Index = 0; Index < mAsanInfo->AsanUntrustedCount; Index++) {
    if ((Addr >= mAsanInfo->AsanUntrustedBase[Index]) &&
        ((Addr + Size - 1) <= mAsanInfo->AsanUntrustedEnd[Index]))
    {
      Region = Index;
      break;
    }
  }

  if (Region >= mAsanInfo->AsanUntrustedCount) {
    return;
  }

  //
  // By granule, not by exact address. A length read as four bytes and then again as
  // eight, or at a one-byte offset, is the same fetch of the same word and should not
  // escape by changing its shape.
  //
  Word = (UINT64)Addr & ~((UINT64)SHADOW_GRANULARITY - 1);

  for (Index = 0; Index < mAsanInfo->AsanUntrustedSeenCount; Index++) {
    if (mAsanInfo->AsanUntrustedSeen[Index] == Word) {
      //
      // The caller's Ip, passed down from the access macro. Computing it here gives the
      // return address inside __asan_loadN -- the handler -- so every double-fetch report
      // symbolised to AsanLib instead of the firmware line that did the read.
      //
      // The "FWSAN: double-fetch -- ..." banner used to be printed here, unconditionally,
      // one line per detection and before the report was attempted. The two could then
      // disagree, and on EVAL-1 run 42186976238 they did: 6403878 banners, 0 reports, 387
      // MB of capture, and nothing a triage pass could key on. Worse, bench_cases.py
      // scores a detection off the banner's " -- " form, so the benchmark passed while the
      // reporting path was producing nothing. The banner now comes from inside
      // AsanReportFirmwareClass, after its guards, so a detection that is suppressed is
      // silent and a detection that is narrated is always accompanied by its address,
      // size and ip.
      //
      //
      // The field, and both reads. Built here because this is already the branch that has
      // decided to report: the fast path above is untouched, and a detection that the
      // guards in AsanReportFirmwareClassField then swallow has paid six stores for it.
      //
      // Offset is from the REGISTERED base, which for an SMI harness is the start of the
      // EFI_SMM_COMMUNICATE_HEADER rather than of the handler's parameter block -- the
      // harness registers CommBuffer and CommSize. AsanLib cannot know the layout above
      // it and does not guess: it reports the offset it can prove, and
      // scripts/bug_report.py subtracts the header and joins the remainder to the
      // handler's struct.
      //
      Field.Base      = mAsanInfo->AsanUntrustedBase[Region];
      Field.Size      = (mAsanInfo->AsanUntrustedEnd[Region] -
                         mAsanInfo->AsanUntrustedBase[Region]) + 1;
      Field.Offset    = (UINT64)Addr - mAsanInfo->AsanUntrustedBase[Region];
      Field.FirstIp   = mAsanInfo->AsanUntrustedSeenIp[Index];
      Field.FirstAddr = mAsanInfo->AsanUntrustedSeenAddr[Index];
      Field.FirstSize = (UINT64)mAsanInfo->AsanUntrustedSeenSize[Index];

      AsanReportFirmwareClassField (
        "double-fetch",
        "untrusted word read twice in one call",
        Addr,
        Size,
        0,
        Ip,
        &Field
        );
      //
      // Reported, but NOT escalated to a fuzzer solution unless asked for.
      //
      // Re-reading a comm-buffer field is what a well-written handler does: read a length
      // to validate it, read it again to use it. It is only a bug when the attacker can
      // change the value in between, which no campaign here can demonstrate. So this
      // fires on essentially every well-formed SMI call -- and because LibAFL files an
      // objective instead of adding the input to the corpus, every input became a
      // solution and none became coverage. Measured on the EVAL-1 SMI target: 30 seeds in,
      // 29 objectives, corpus 0, 30 executions in 39 minutes, every iteration ending
      // "FWSAN: double-fetch" and nothing else. The campaign spent its whole budget
      // re-confirming one benign pattern and never explored past the seeds.
      //
      // In-guest de-duplication cannot fix this: the snapshot restore rewinds guest
      // memory between iterations, so AsanUntrustedSeen and any table beside it start
      // empty every time. The decision has to be not to escalate.
      //
      // The finding is not lost. It still goes out on serial, so the capture, crashes.csv
      // and the triage stage all see it exactly as before; what it no longer does is
      // stop the fuzzer from exploring. Build with -D FWSAN_DOUBLE_FETCH_SOLUTION to get
      // the old behaviour, which is worth it only when the saved input is the point.
      //
#ifdef FWSAN_DOUBLE_FETCH_SOLUTION
      AsanSignalSolution ();
#endif
      return;
    }
  }

  if (mAsanInfo->AsanUntrustedSeenCount < 8) {
    //
    // The granule is what the match is made on; the ip, the address and the size are what
    // the report needs in order to name this read as well as the one that comes back to
    // the same word. Recorded together so they cannot describe different fetches.
    //
    mAsanInfo->AsanUntrustedSeen[mAsanInfo->AsanUntrustedSeenCount]     = Word;
    mAsanInfo->AsanUntrustedSeenIp[mAsanInfo->AsanUntrustedSeenCount]   = (UINT64)Ip;
    mAsanInfo->AsanUntrustedSeenAddr[mAsanInfo->AsanUntrustedSeenCount] = (UINT64)Addr;
    mAsanInfo->AsanUntrustedSeenSize[mAsanInfo->AsanUntrustedSeenCount] = (UINT32)Size;
    mAsanInfo->AsanUntrustedSeenCount++;
  }
}

//
// Defined further down; declared here because the stale-interface poison is above
// it and C does not take kindly to the alternative.
//
void FastPoisonShadow (UINTN aligned_beg, UINTN aligned_size, UINT8 value);

//
// How far a pool allocation reaches, read out of the shadow rather than out of the
// allocator. CoreAllocatePoolI poisons a right redzone at Data + OriSize, so walking
// the shadow forward from the pointer finds the end without this needing to know what
// a POOL_HEAD looks like -- DxeCore internals are not something a sanitizer should be
// reaching into.
//
// 0 for anything that is not a bounded heap object: a global, a stack address, or a
// pointer whose shadow is not mapped. Those have no redzone to stop at, and walking
// until something happened to look like one is how a poison lands on memory that was
// never ours.
//
STATIC
UINTN
AsanHeapExtent (
  IN UINTN  Addr
  )
{
  UINTN  Shadow;
  UINTN  Bytes;
  UINT8  Value;

  if ((Addr == 0) || ((Addr & (SHADOW_GRANULARITY - 1)) != 0)) {
    return 0;
  }

  Shadow = MEM_TO_SHADOW (Addr);
  if ((Shadow < mAsanShadowMemoryStart) ||
      (Shadow >= (mAsanShadowMemoryStart + mAsanShadowMemorySize)))
  {
    return 0;
  }

  //
  // 0 means the whole granule is addressable, 1..7 means that many bytes are and the
  // rest is redzone, anything else is a redzone or a poison of some kind. The cap is a
  // guard against a shadow that is addressable as far as the eye can see, which is what
  // a stack or a global looks like from here.
  //
  Bytes = 0;
  while (Bytes < SIZE_1MB) {
    Value = *(volatile UINT8 *)(UINTN)(Shadow + (Bytes / SHADOW_GRANULARITY));
    if (Value == 0) {
      Bytes += SHADOW_GRANULARITY;
      continue;
    }

    if (Value < SHADOW_GRANULARITY) {
      return Bytes + Value;
    }

    return Bytes;
  }

  return 0;
}

UINTN
AsanPoisonStaleInterface (
  IN VOID  *Interface
  )
{
  UINTN  Extent;
  UINTN  Aligned;

  if (Interface == NULL) {
    return 0;
  }

  Extent = AsanHeapExtent ((UINTN)Interface);
  if (Extent == 0) {
    return 0;
  }

  //
  // Down, not up. Rounding the extent up would poison the redzone past the end, and the
  // allocator owns that: it is what tells an overflow from a stale read, and writing
  // over it loses the distinction for every later report.
  //
  Aligned = Extent & ~((UINTN)SHADOW_GRANULARITY - 1);
  if (Aligned == 0) {
    return 0;
  }

  FastPoisonShadow ((UINTN)Interface, Aligned, kAsanStaleInterfaceMagic);
  return Aligned;
}

VOID
AsanSetRegionChecks (
  IN BOOLEAN  Active
  )
{
  mRegionChecksActive = Active;
  if (mAsanInfo != NULL) {
    mAsanInfo->AsanRegionChecksActive = Active ? 1 : 0;
  }
}

VOID
AsanRegisterProtectedRegion (
  IN UINT64       Base,
  IN UINT64       Size,
  IN CONST CHAR8  *Name
  )
{
  UINT32  Slot;

  //
  // Into the HOB, not into a static. AsanLib is a static library and every instrumented
  // module has its own copy of its variables, so a list built here would be consulted
  // only by the module that built it -- and that module is the sanitizer, which is the
  // one place the check is never needed.
  //
  (VOID)Name;
  if ((Size == 0) || (mAsanInfo == NULL)) {
    return;
  }

  Slot = mAsanInfo->AsanProtectedRegionCount;
  if (Slot >= ASAN_PROTECTED_REGIONS) {
    return;
  }

  mAsanInfo->AsanProtectedRegionBase[Slot] = Base;
  mAsanInfo->AsanProtectedRegionEnd[Slot]  = Base + Size - 1;
  mAsanInfo->AsanProtectedRegionCount      = Slot + 1;
}

CONST CHAR8 *
AsanProtectedRegionName (
  IN UINT64  Address,
  IN UINT64  Size
  )
{
  UINT32  Index;
  UINT64  Last;

  //
  // Two switches, deliberately. AsanRegionChecksActive says whether to look at all;
  // the fuzzing window says whether a finding should end the iteration. Tying them
  // together means the only way to enable the check outside a campaign is to arm an
  // escalation that is a LibAFL command -- an invalid opcode anywhere else -- so a
  // plain boot dies on the first report instead of scoring the rest.
  //
  if ((mAsanInfo == NULL) || (Size == 0) ||
      (mAsanInfo->AsanProtectedRegionCount == 0))
  {
    return NULL;
  }

  if ((mAsanInfo->AsanRegionChecksActive == 0) && !AsanFuzzingWindowOpen ()) {
    return NULL;
  }

  Last = Address + Size - 1;
  for (Index = 0; Index < mAsanInfo->AsanProtectedRegionCount; Index++) {
    if ((Last >= mAsanInfo->AsanProtectedRegionBase[Index]) &&
        (Address <= mAsanInfo->AsanProtectedRegionEnd[Index]))
    {
      return "a region this driver does not own";
    }
  }

  return NULL;
}

//
// The region check on the ACCESS path, not in the memory library.
//
// AsanMemoryLibRepStr already calls AsanProtectedRegionName from its CopyMem/SetMem
// interceptors, and that is where every foreign-region finding so far has come from --
// DevicePathDxe, SnpDxe, DxeCore, all DXE. No SMM module has ever raised one, and the
// reason is linkage: the SMM sections resolve AsanLib but leave BaseMemoryLib on the
// uninstrumented BaseMemoryLibRepStr, so an SMI handler's CopyMem is never checked.
//
// Mapping AsanMemoryLibRepStr into SMM to fix that is a CLOSED experiment, and closed on
// measurement rather than on taste: EVAL-1 runs 42496944636 and 42633354713 differ in
// nothing else and went 282995 iterations to 66. That library ships its own __asan_load1
// and its own reporter, so adding it to a module that already links AsanLib displaces
// the path that dedups and gates, and the dispatch then spends ~45s per iteration writing
// reports at ~87us per character.
//
// So the check moves to the side that is already linked into SMM. AsanLib owns
// __asan_load*/__asan_store* for every instrumented module in the image, SMM included,
// and it owns the dedup and the two arming switches as well. Nothing is displaced and
// nothing is linked that was not linked before.
//
VOID
AsanNoteProtectedAccess (
  IN UINTN  Addr,
  IN UINTN  Size,
  IN UINTN  IsWrite,
  IN UINTN  Ip
  )
{
  CONST CHAR8  *Region;

  //
  // Both arming switches, the count, and the dedup are all inside these two calls. The
  // caller's guard is only there to keep the ip computation off the fast path.
  //
  Region = AsanProtectedRegionName ((UINT64)Addr, (UINT64)Size);
  if (Region != NULL) {
    AsanReportFirmwareClass ("foreign-region", Region, Addr, Size, IsWrite, Ip);
  }
}

void AsanSignalSolution (VOID)
{
#if ASAN_FUZZER_BACKEND == ASAN_FUZZER_LIBAFL_QEMU
  UINT64  Ret = 4;  // LIBAFL_QEMU_COMMAND_END

  //
  // The window, and nothing else. An END before the first START aborts the run with
  // EndBeforeStart, and this is what prevents one: the window is shut for the whole boot
  // -- MemDetect.c builds the HOB with AsanFuzzingActive = 0 -- and the harness does not
  // open it until after HARNESS_START.
  //
  if (!AsanFuzzingWindowOpen ()) {
    return;
  }

  __asm__ __volatile__ (".byte 0x0f, 0x3a, 0xf2, 0x66\n\t"
                        : "+a" (Ret)
                        : "D" ((UINT64)2)
                        : "memory", "cc");
#else
  unsigned int _a = 0, _b = 0, _c = 0, _d = 0;
  unsigned int value = (0x0005U << 0x10U) | 0x4711U;

  if (!AsanFuzzingWindowOpen ()) {
    return ;
  }

  __asm__ __volatile__ ("cpuid\n\t"
                        : "=a"(_a), "=b"(_b), "=c"(_c), "=d"(_d)
                        : "a"(value), "D"(0));
#endif
}

void ReportGenericError(UINTN addr, BOOLEAN is_write, UINTN access_size) {
/*
  // Determine the error type.
  const char *bug_descr = "unknown-crash";
  u8 shadow_val = 0;
  int read_after_free_bonus = 0;
  BOOLEAN far_from_bounds = FALSE;

  if (AddrIsInMem(addr)) {
    u8 *shadow_addr = (u8*)MemToShadow(addr);
    // If we are accessing 16 bytes, look at the second shadow byte.
    if (*shadow_addr == 0 && access_size > SHADOW_GRANULARITY)
      shadow_addr++;
    // If we are in the partial right redzone, look at the next shadow byte.
    if (*shadow_addr > 0 && *shadow_addr < 128)
      shadow_addr++;
    far_from_bounds = FALSE;
    shadow_val = *shadow_addr;
//    int bug_type_score = 0;
    // For use-after-frees reads are almost as bad as writes.
    read_after_free_bonus = 0;
    switch (shadow_val) {
      case kAsanHeapLeftRedzoneMagic:
      case kAsanArrayCookieMagic:
        bug_descr = "heap-buffer-overflow";
//        bug_type_score = 10;
        far_from_bounds = AdjacentShadowValuesAreFullyPoisoned(shadow_addr);
        break;
      case kAsanStaleInterfaceMagic:
        // The storage is alive; the protocol that lived in it is not. Saying
        // "use-after-free" here sends someone looking for a FreePool that never
        // happened.
        bug_descr = "stale-protocol-interface";
        if (!is_write) read_after_free_bonus = 18;
        break;
      case kAsanHeapFreeMagic:
        bug_descr = "heap-use-after-free";
//        bug_type_score = 20;
        if (!is_write) read_after_free_bonus = 18;
        break;
      case kAsanStackLeftRedzoneMagic:
        bug_descr = "stack-buffer-underflow";
//        bug_type_score = 25;
        far_from_bounds = AdjacentShadowValuesAreFullyPoisoned(shadow_addr);
        break;
      case kAsanInitializationOrderMagic:
        bug_descr = "initialization-order-fiasco";
//        bug_type_score = 1;
        break;
      case kAsanStackMidRedzoneMagic:
      case kAsanStackRightRedzoneMagic:
        bug_descr = "stack-buffer-overflow";
//        bug_type_score = 25;
        far_from_bounds = AdjacentShadowValuesAreFullyPoisoned(shadow_addr);
        break;
      case kAsanStackAfterReturnMagic:
        bug_descr = "stack-use-after-return";
//        bug_type_score = 30;
        if (!is_write) read_after_free_bonus = 18;
        break;
      case kAsanUserPoisonedMemoryMagic:
        bug_descr = "use-after-poison";
//        bug_type_score = 20;
        break;
      case kAsanContiguousContainerOOBMagic:
        bug_descr = "container-overflow";
//        bug_type_score = 10;
        break;
      case kAsanStackUseAfterScopeMagic:
        bug_descr = "stack-use-after-scope";
//        bug_type_score = 10;
        break;
      case kAsanGlobalRedzoneMagic:
        bug_descr = "global-buffer-overflow";
//        bug_type_score = 10;
        far_from_bounds = AdjacentShadowValuesAreFullyPoisoned(shadow_addr);
        break;
      case kAsanIntraObjectRedzone:
        bug_descr = "intra-object-overflow";
//        bug_type_score = 10;
        break;
      case kAsanAllocaLeftMagic:
      case kAsanAllocaRightMagic:
        bug_descr = "dynamic-stack-buffer-overflow";
//        bug_type_score = 25;
        far_from_bounds = AdjacentShadowValuesAreFullyPoisoned(shadow_addr);
        break;
    }
  }

  DEBUG ((EFI_D_ERROR, "bug_descr=0x%x\n",bug_descr));
  DEBUG ((EFI_D_ERROR, "far_from_bounds=0x%x\n",far_from_bounds));
  DEBUG ((EFI_D_ERROR, "read_after_free_bonus=0x%x\n",read_after_free_bonus));
   */
/*
  ReportData report = { pc, sp, bp, addr, (bool)is_write, access_size,
                        bug_descr };
  ScopedInErrorReport in_report(&report, fatal);

  Decorator d;
  Printf("%s", d.Warning());
  Report("ERROR: AddressSanitizer: %s on address "
             "%p at pc %p bp %p sp %p\n",
             bug_descr, (void*)addr, pc, bp, sp);
  Printf("%s", d.EndWarning());

  GET_STACK_TRACE_FATAL(pc, bp);
  stack.Print();

   */

  // PrintAddressDescription(addr, access_size, bug_descr);
  // if (shadow_val == kAsanContiguousContainerOOBMagic)
    // PrintContainerOverflowHint();
  // ReportErrorSummary(bug_descr, &stack);
  // PrintShadowMemoryForAddress(addr);
  AsanSignalSolution ();
}


// -------------------------- Run-time entry ------------------- {{{1
// exported functions
#define ASAN_REPORT_ERROR(type, is_write, size)                     \
void __asan_report_ ## type ## size(UINTN addr) {                   \
  CHAR8 NumStr[19];                             \
  Num2Str8bit ( size , NumStr);                         \
  SerialOutput ("__asan_report_");                     \
  SerialOutput (NumStr);                            \
  SerialOutput (" is called\n");                     \
  ReportGenericError(addr, is_write, size);                         \
}                                                                   \

ASAN_REPORT_ERROR(load, FALSE, 1)
ASAN_REPORT_ERROR(load, FALSE, 2)
ASAN_REPORT_ERROR(load, FALSE, 4)
ASAN_REPORT_ERROR(load, FALSE, 8)
ASAN_REPORT_ERROR(load, FALSE, 16)
ASAN_REPORT_ERROR(store, TRUE, 1)
ASAN_REPORT_ERROR(store, TRUE, 2)
ASAN_REPORT_ERROR(store, TRUE, 4)
ASAN_REPORT_ERROR(store, TRUE, 8)
ASAN_REPORT_ERROR(store, TRUE, 16)

#define ASAN_REPORT_ERROR_N(type, is_write)                                 \
void __asan_report_ ## type ## _n(UINTN addr, UINTN size) {                 \
  CHAR8 NumStr[19];                             \
  Num2Str8bit ( size , NumStr);                         \
  SerialOutput ("__asan_report_");                     \
  SerialOutput (NumStr);                            \
  SerialOutput ("_n is called\n");                     \
  ReportGenericError(addr, is_write, size);                                 \
}

ASAN_REPORT_ERROR_N(load, FALSE)
ASAN_REPORT_ERROR_N(store, TRUE)



#define DEFINE_ASAN_REPORT_LOAD_NOABORT(size)             \
void __asan_report_load##size##_noabort(UINTN addr)       \
{                                                         \
  SerialOutput ("__asan_report_load _noabort");           \
  ReportGenericError(addr, FALSE, size);                  \
}                                                         \


#define DEFINE_ASAN_REPORT_STORE_NOABORT(size)                     \
void __asan_report_store##size##_noabort(UINTN addr) \
{                                                          \
  SerialOutput ("__asan_report_store _noabort");           \
  ReportGenericError(addr, TRUE, size);                    \
}                                                          \


DEFINE_ASAN_REPORT_LOAD_NOABORT(1);
DEFINE_ASAN_REPORT_LOAD_NOABORT(2);
DEFINE_ASAN_REPORT_LOAD_NOABORT(4);
DEFINE_ASAN_REPORT_LOAD_NOABORT(8);
DEFINE_ASAN_REPORT_LOAD_NOABORT(16);
DEFINE_ASAN_REPORT_STORE_NOABORT(1);
DEFINE_ASAN_REPORT_STORE_NOABORT(2);
DEFINE_ASAN_REPORT_STORE_NOABORT(4);
DEFINE_ASAN_REPORT_STORE_NOABORT(8);
DEFINE_ASAN_REPORT_STORE_NOABORT(16);

void __asan_report_load_n_noabort(UINTN addr, UINTN size)
{
  SerialOutput ("__asan_report_load_n_noabort");
  ReportGenericError(addr, FALSE, size);
}


void __asan_report_store_n_noabort(UINTN addr, UINTN size)
{
  SerialOutput ("__asan_report_store_n_noabort");
  ReportGenericError(addr, TRUE, size);
}


// defined below; every sanitizer report routes through here so a finding during
// fuzzing also ends the iteration as a solution
void AsanSignalSolution (VOID);

//
// Only frame 0. __builtin_return_address(N) for N > 0 walks saved frame pointers,
// and the compiler documents that as unsafe beyond the current frame: past the
// outermost one it dereferences whatever is on the stack. These reports walked nine
// frames, so the first finding of a boot ended in a #GP inside __asan_store1 with
// r15 holding code bytes rather than a frame -- the error was detected correctly and
// then killed the run while reporting it, which capped every boot at one finding.
//
#define SANITIZER_CALLSTACK_DUMP(fun_name)                                \
{                                                                         \
  CHAR8 NumStr[19];                                                       \
  SerialOutput2 ("ASAN MEMORY ACCESS check fail! ");                      \
  gSerialOutputSwitch = 1;                                                \
  SerialOutput2 (fun_name);                                               \
  SerialOutput (" is called:\n");                                         \
  SerialOutput ("Return IP address is ");                                 \
  Num2Str64bit ((UINTN)__builtin_return_address(0),NumStr);       \
  SerialOutput (NumStr);                                                  \
  SerialOutput ("\n");                                                    \
  AsanSignalSolution ();                                                  \
}
//
// Note: Using __builtin_return_address(1~n) in below code might cause CPU exception
// because the call stack during running don't always have n deep in fact. You can just 
// remove the "Num2Str64bit ((UINTN)__builtin_return_address(n),NumStr)" in 
// below macro.
// But I still leave the __builtin_return_address(1~n) here to permit the execution 
// stop intentionally when memory check fails, because I more hope to trace the call 
// stack details info.
// 

//
// ---- reporting for the outline handlers -------------------------------------------
// Build forces every access outline (-asan-instrumentation-with-call-threshold=0), so
// no object references __asan_report_*, and the outline handlers only printed a trace.
// Emit AsanHelper's asan_bug_report format, deduped by return IP, and signal AFTER the
// report is fully on the wire.
//
#define ASAN_OUTLINE_IP_SEEN  256
STATIC UINTN  mOutlineSeenIp[ASAN_OUTLINE_IP_SEEN];
STATIC UINTN  mOutlineSeenCount = 0;

//
// The firmware-specific classes get their own table rather than sharing the one above.
//
// Sharing it coupled two unrelated budgets: every generic outline report consumed a slot
// a double fetch would later need, and once the 256 were gone BOTH families went silent
// for the rest of the boot with nothing said about it. The classes are not interchangeable
// -- a heap overflow is reported by the module that owns the bug, while a double fetch is
// reported by whichever instrumented library happened to read the untrusted word twice, so
// the fwsan family naturally touches far more distinct IPs and would always be the one
// starved.
//
#define ASAN_FWSAN_IP_SEEN  256
STATIC UINTN    mFwsanSeenIp[ASAN_FWSAN_IP_SEEN];
STATIC UINTN    mFwsanSeenCount = 0;

//
// Why a firmware-class report did not come out, counted rather than printed.
//
// Measured on EVAL-1 run 42186976238: 6403878 "FWSAN: double-fetch" lines in the capture
// and not one fwsan- report beside them, so 6.4 million detections produced nothing a
// triage pass could key on, cluster or attribute. The detector looked like it was working
// because the banner was loud, and looked like it had found nothing because the report was
// silent, and neither half said the other was missing. These counters are what makes the
// disagreement visible: AsanFwsanNote below prints them at powers of two, so a run that
// detects and never reports says so in about twenty lines instead of staying quiet or
// emitting one line per detection.
//
STATIC UINTN    mFwsanDetected = 0;
STATIC UINTN    mFwsanReported = 0;
STATIC UINTN    mFwsanSuppressedSeen = 0;
STATIC UINTN    mFwsanSuppressedFull = 0;
STATIC UINTN    mFwsanSuppressedOff = 0;

//
// TRUE once per power of two, so a counter that climbs into the millions is narrated in
// log2(n) lines. Snapshot restore rewinds these counters with the rest of guest memory, so
// the numbers are per iteration, which is the useful granularity: "this iteration detected
// 64 and reported 0" is the statement that matters.
//
STATIC
BOOLEAN
AsanIsPowerOfTwo (
  IN UINTN  Value
  )
{
  return (BOOLEAN)((Value != 0) && ((Value & (Value - 1)) == 0));
}

//
// Says that a firmware-class detection was swallowed, and why, without saying it every
// time. One line at 1, 2, 4, 8 ... so a storm costs about twenty lines and a single
// occurrence is still reported.
//
// The totals go out alongside the reason because the reason alone is not actionable: a
// run where everything is "already-seen" after one report is working correctly, and a run
// where everything is "already-seen" and the report count is zero is not, and only the
// pair distinguishes them.
//
STATIC
VOID
AsanFwsanNote (
  IN CONST CHAR8  *Reason,
  IN UINTN        Count
  )
{
  CHAR8  NumStr[19];

  if (!AsanIsPowerOfTwo (Count)) {
    return;
  }

  SerialOutput ("FWSAN: suppressed (");
  SerialOutput (Reason);
  SerialOutput (") x");
  Num2Str64bit (Count, NumStr);
  SerialOutput (NumStr);
  SerialOutput (" -- detected ");
  Num2Str64bit (mFwsanDetected, NumStr);
  SerialOutput (NumStr);
  SerialOutput (", reported ");
  Num2Str64bit (mFwsanReported, NumStr);
  SerialOutput (NumStr);
  SerialOutput ("\n");
}

VOID
AsanReportOutline (
  UINTN  addr,
  UINTN  size,
  UINTN  sp,
  UINTN  s,
  UINTN  is_write,
  UINTN  ip
  )
{
  CHAR8       NumStr[19];
  CONST CHAR8 *bug_descr = "unknown-crash";
  UINTN       Index;
  UINTN       LastShadow;

  for (Index = 0; Index < mOutlineSeenCount; Index++) {
    if (mOutlineSeenIp[Index] == ip) {
      return;
    }
  }

  //
  // Correction to the first draft: when the table is full a new IP was not recorded and
  // therefore reported on every occurrence, so the storm came back. Bail out instead,
  // which caps total reports per module at ASAN_OUTLINE_IP_SEEN.
  //
  if (mOutlineSeenCount >= ASAN_OUTLINE_IP_SEEN) {
    return;
  }
  mOutlineSeenIp[mOutlineSeenCount++] = ip;

  //
  // A cross-granule overrun arrives here with s == 0. The load and store macros
  // enter the report on "s || AsanLastByteBad (addr + size - 1)", so an access
  // whose FIRST byte is addressable and whose LAST byte is not reaches this
  // function carrying the first byte's clean shadow. The switch below has no arm
  // for 0 and its default requires (s & 0xFF) > 0, so every such finding was
  // emitted as "unknown-crash" -- the one access AsanLastByteBad was added to
  // catch, AllocatePool (9) read four bytes at +7, could be detected and then not
  // named. Classify on the byte that actually failed.
  //
  if (((s & 0xFF) == 0) && (size > 0)) {
    LastShadow = MEM_TO_SHADOW (addr + size - 1);
    if ((LastShadow >= mAsanShadowMemoryStart) && (LastShadow <= mAsanShadowMemoryEnd)) {
      s = *(UINT8 *)LastShadow;
    }
  }

  switch (s & 0xFF) {
    case kAsanHeapLeftRedzoneMagic:      bug_descr = "heap-buffer-overflow";           break;
    case kAsanHeapFreeMagic:             bug_descr = "heap-use-after-free";            break;
    case kAsanStaleInterfaceMagic:       bug_descr = "stale-protocol-interface";       break;
    case kAsanStackLeftRedzoneMagic:     bug_descr = "stack-buffer-underflow";         break;
    case kAsanStackMidRedzoneMagic:
    case kAsanStackRightRedzoneMagic:    bug_descr = "stack-buffer-overflow";          break;
    case kAsanStackAfterReturnMagic:     bug_descr = "stack-use-after-return";         break;
    case kAsanStackUseAfterScopeMagic:   bug_descr = "stack-use-after-scope";          break;
    case kAsanInitializationOrderMagic:  bug_descr = "initialization-order-fiasco";    break;
    case kAsanUserPoisonedMemoryMagic:   bug_descr = "use-after-poison";               break;
    case kAsanContiguousContainerOOBMagic: bug_descr = "container-overflow";           break;
    case kAsanGlobalRedzoneMagic:        bug_descr = "global-buffer-overflow";          break;
    case kAsanIntraObjectRedzone:        bug_descr = "intra-object-overflow";          break;
    case kAsanArrayCookieMagic:          bug_descr = "heap-buffer-overflow";           break;
    case kAsanInternalHeapMagic:         bug_descr = "internal-heap-access";           break;
    case kAsanAllocaLeftMagic:
    case kAsanAllocaRightMagic:          bug_descr = "dynamic-stack-buffer-overflow";  break;
    default:
      if (((s & 0xFF) > 0) && ((s & 0xFF) < SHADOW_GRANULARITY)) {
        bug_descr = "heap-buffer-overflow";
      }
      break;
  }

  AsanEmitReport (bug_descr, addr, size, is_write, ip,
                  "asan-outline-instrumentation", NULL);
  SerialOutput ("[ASan] shadow ");
  Num2Str64bit (sp, NumStr);
  SerialOutput (NumStr);
  SerialOutput (" = ");
  Num2Str64bit (s, NumStr);
  SerialOutput (NumStr);
  SerialOutput ("\n");
}

//
// Is the granule holding Addr poisoned at Addr's offset? Upstream's definition: a shadow
// byte s means the first s bytes of that granule are addressable and the rest are not, and
// a magic byte is >= 0x80, which as INT8 is negative and therefore poisons every offset.
//
// This exists because the checks below read exactly ONE shadow byte -- the one for the
// FIRST byte of the access -- and short-circuit on "if (s)". An access whose first granule
// is fully addressable and whose tail crosses into a poisoned one is therefore missed:
// AllocatePool(9) leaves granule 0 at shadow 0 and granule 1 at shadow 1, so a 4 byte read
// at Data+7 touches Data+9 and Data+10 out of bounds and reports nothing. Upstream closes
// this by testing the LAST byte of the access as well, which is what the callers now do.
//
STATIC
BOOLEAN
AsanLastByteBad (
  IN UINTN  Addr
  )
{
  UINTN  Shadow;
  UINT8  Value;

  Shadow = MEM_TO_SHADOW (Addr);
  if ((Shadow < mAsanShadowMemoryStart) || (Shadow > mAsanShadowMemoryEnd)) {
    return FALSE;
  }

  Value = *(UINT8 *)Shadow;
  return (BOOLEAN)((Value != 0) &&
                   ((INT8)(Addr & (SHADOW_GRANULARITY - 1)) >= (INT8)Value));
}

//
// The two lines scripts/firness.py turns into a crashes.csv row. It wants, in order, an
// "[ASan] ERROR: ... ip 0x..." line for the address and a
// "bug_descr=<class> in file: <path> at line: <n>" line for the class -- that pair and
// nothing else. FWSAN's own reports said neither, so 3283 double-fetch detections in one
// campaign produced zero report rows and bugs.md said the firmware sanitizer had found
// nothing. Only stale-interface ever came through, and only because an ASan load rides
// along with it.
//
// File is a marker rather than a path because an outline handler has no source position;
// the ip is what triage attributes a module from, and bug_report.py groups by it.
//
// The untrusted field goes on the ERROR line and nowhere else, on purpose. firness.py
// takes the whole tail of that line as the row's Message -- it reads it off prev_line
// when it sees the bug_descr= that follows -- so anything appended here reaches
// crashes.csv with no change to the extractor, and anything put on a line of its own
// between the two would break the pair that makes the row.
//
// key=0xVALUE with no space after the '=', also on purpose. bug_report.py and firness.py
// both pull the access apart with `ip (0x..)`, `size (0x..)` and `address (0x..)`, which
// are leftmost-first searches: a field spelled "first_ip 0x.." is a second thing those
// patterns can match, and relying on the real one appearing earlier in the line is a
// coincidence, not a design. The '=' makes a collision impossible.
//
STATIC
VOID
AsanEmitReport (
  IN CONST CHAR8  *bug_descr,
  IN UINTN        addr,
  IN UINTN        size,
  IN UINTN        is_write,
  IN UINTN        ip,
  IN CONST CHAR8  *where,
  IN CONST ASAN_UNTRUSTED_FIELD  *field       OPTIONAL
  )
{
  CHAR8  NumStr[19];

  SerialOutput ("[ASan] ===================================================\n");
  SerialOutput ("[ASan] ERROR: Invalid memory access: address ");
  Num2Str64bit (addr, NumStr);
  SerialOutput (NumStr);
  SerialOutput (", size ");
  Num2Str64bit (size, NumStr);
  SerialOutput (NumStr);
  SerialOutput (", is_write ");
  Num2Str64bit (is_write, NumStr);
  SerialOutput (NumStr);
  SerialOutput (", ip ");
  Num2Str64bit (ip, NumStr);
  SerialOutput (NumStr);
  if (field != NULL) {
    SerialOutput (", untrusted_field offset=");
    Num2Str64bit (field->Offset, NumStr);
    SerialOutput (NumStr);
    SerialOutput (" base=");
    Num2Str64bit (field->Base, NumStr);
    SerialOutput (NumStr);
    SerialOutput (" extent=");
    Num2Str64bit (field->Size, NumStr);
    SerialOutput (NumStr);
    SerialOutput (" first_ip=");
    Num2Str64bit (field->FirstIp, NumStr);
    SerialOutput (NumStr);
    SerialOutput (" first_addr=");
    Num2Str64bit (field->FirstAddr, NumStr);
    SerialOutput (NumStr);
    SerialOutput (" first_bytes=");
    Num2Str64bit (field->FirstSize, NumStr);
    SerialOutput (NumStr);
  }

  SerialOutput ("\n");
  SerialOutput ("bug_descr=");
  SerialOutput (bug_descr);
  SerialOutput (" in file: ");
  SerialOutput (where);
  SerialOutput (" at line: ");
  Num2Str64bit (ip, NumStr);
  SerialOutput (NumStr);
  SerialOutput ("\n");
}

//
// What a firmware-specific check calls once it has decided. Deduped by return IP for the
// same reason the outline handlers are: a single site can carry tens of thousands of hits.
//
// Keyed on the Ip alone, deliberately unchanged. The alternative -- keying on the ip and
// the field together -- would report every field a leaf utility re-reads instead of the
// first, and it costs a second 256-entry table in a static library that is linked into
// 265 instrumented modules. So the field in the report is the first one re-read at that
// site, which is what the hit count was already counting.
//
STATIC
VOID
AsanReportFirmwareClassField (
  IN CONST CHAR8  *BugDescr,
  IN CONST CHAR8  *Detail,
  IN UINTN        Addr,
  IN UINTN        Size,
  IN UINTN        IsWrite,
  IN UINTN        Ip,
  IN CONST ASAN_UNTRUSTED_FIELD  *Field       OPTIONAL
  )
{
  UINTN        Index;
  UINTN        Length;
  CONST CHAR8  *Cursor;
  CHAR8        Class[48];

  mFwsanDetected++;

  //
  // Every return below is counted, and the counts are narrated by AsanFwsanNote. A silent
  // return here is what made 6.4 million double-fetch detections produce zero reports on
  // EVAL-1 run 42186976238 with nothing in the capture to say which guard had closed.
  //
  if (!asan_inited || asan_is_deactivated) {
    mFwsanSuppressedOff++;
    AsanFwsanNote ("off", mFwsanSuppressedOff);
    return;
  }

  //
  // The fwsan table, not the outline one. See the declaration: sharing it let generic
  // reports consume the budget these classes need, and this family touches many more
  // distinct IPs because the reporting site is whichever library did the read.
  //
  for (Index = 0; Index < mFwsanSeenCount; Index++) {
    if (mFwsanSeenIp[Index] == Ip) {
      mFwsanSuppressedSeen++;
      //
      // Narrated only while nothing has been reported. Suppressing a repeat of an ip that
      // has already been reported is this table working, and saying so costs a line per
      // detection: measured on EVAL-1 run 42310220335, 991623 of them, because snapshot
      // restore rewinds these counters with the rest of guest memory and the powers-of-two
      // walk therefore restarts every iteration rather than climbing once. The case worth
      // a line is the one that started this -- detections arriving and no report beside
      // them -- and that is exactly mFwsanReported == 0.
      //
      if (mFwsanReported == 0) {
        AsanFwsanNote ("already-seen", mFwsanSuppressedSeen);
      }
      return;
    }
  }

  if (mFwsanSeenCount >= ASAN_FWSAN_IP_SEEN) {
    mFwsanSuppressedFull++;
    AsanFwsanNote ("table-full", mFwsanSuppressedFull);
    return;
  }

  mFwsanSeenIp[mFwsanSeenCount++] = Ip;
  mFwsanReported++;

  //
  // The class banner, emitted here and nowhere else so that it cannot outlive the report
  // it introduces. Kept in the "FWSAN: <class> -- <detail>" shape because bench_cases.py
  // scores a detection on exactly that separator.
  //
  SerialOutput ("FWSAN: ");
  SerialOutput (BugDescr);
  SerialOutput (" -- ");
  SerialOutput ((Detail != NULL) ? Detail : "no detail");
  SerialOutput ("\n");

  //
  // The "fwsan-" prefix is applied here rather than by each caller, so every class that
  // comes through a firmware-specific check is identifiable as one in triage however it was
  // reported, and a caller cannot forget it. Copied by hand because AsanLib has no
  // AsciiSPrint and this is the whole of what is needed.
  //
  Length = 0;
  for (Cursor = "fwsan-"; (*Cursor != '\0') && (Length < sizeof (Class) - 1); Cursor++) {
    Class[Length++] = *Cursor;
  }

  for (Cursor = BugDescr; (*Cursor != '\0') && (Length < sizeof (Class) - 1); Cursor++) {
    Class[Length++] = *Cursor;
  }

  Class[Length] = '\0';
  AsanEmitReport (Class, Addr, Size, IsWrite, Ip, "fwsan", Field);
}

//
// The six-argument entry point, for a check with no untrusted buffer behind it. A wrapper
// rather than a second body: the guards, the counters and the banner above are the ones
// that stopped 6.4 million detections from being announced without being reported, and a
// class that went round them would put that back one caller at a time.
//
VOID
AsanReportFirmwareClass (
  IN CONST CHAR8  *BugDescr,
  IN CONST CHAR8  *Detail,
  IN UINTN        Addr,
  IN UINTN        Size,
  IN UINTN        IsWrite,
  IN UINTN        Ip
  )
{
  AsanReportFirmwareClassField (BugDescr, Detail, Addr, Size, IsWrite, Ip, NULL);
}

#define DEFINE_ASAN_LOAD(size)                      \
void __asan_load##size(UINTN addr)          \
{                                                   \
  CHAR8 NumStr[19];                                 \
  if (asan_inited && !asan_is_deactivated){         \
    /* a double fetch reads memory that is perfectly valid, so this cannot   */ \
    /* hang off the poisoned-shadow test below; with nothing registered it   */ \
    /* is one load and a branch                                              */ \
    /* Guarded, because the argument is not free. __builtin_return_address(0) was    */ \
    /* being evaluated on EVERY instrumented load rather than only in the failure     */ \
    /* branch, and the boot slowed so far it no longer reached BDS inside 2400s --    */ \
    /* it was still enumerating ATA. The guard is the same two loads and a branch     */ \
    /* AsanNoteUntrustedRead did on entry, so the fast path is what it was, and the   */ \
    /* ip is computed only while an untrusted window is actually open.                */ \
    if ((mAsanInfo != NULL) && (mAsanInfo->AsanUntrustedCount != 0)) {                  \
      AsanNoteUntrustedRead (addr, size, (UINTN)__builtin_return_address (0));          \
    }                                         \
    /* Memory this driver has no business touching -- flash, MMIO, the legacy    */ \
    /* window, SMRAM from outside it. Guarded exactly like the line above and    */ \
    /* for the same reason: the count is one load, the ip is not free, and with  */ \
    /* no region registered this is a load and a branch. Short-circuit order     */ \
    /* matters -- the NULL test first, then the count, so an unarmed boot pays    */ \
    /* two loads total on a path that runs millions of times before BDS.         */ \
    if ((mAsanInfo != NULL) && (mAsanInfo->AsanProtectedRegionCount != 0)) {            \
      AsanNoteProtectedAccess (addr, size, 0, (UINTN)__builtin_return_address (0));     \
    }                                         \
    UINTN sp = MEM_TO_SHADOW(addr);                                                 \
    if(mAsanShadowMemoryStart <= sp && sp <= mAsanShadowMemoryEnd) {                \
      UINTN s = size <= SHADOW_GRANULARITY ? *(UINT8 *)(sp)                         \
                                          : *(UINT16 *)(sp);                        \
      /* s == 0 with a poisoned last byte falls through to the test below,   */ \
      /* which compares against (INT8)0 and is therefore true -- so entry    */ \
      /* here is what decides, and entry requires a real out-of-bounds byte. */ \
      if (s || AsanLastByteBad (addr + size - 1)) {                                                                      \
        if ((size >= SHADOW_GRANULARITY) || (                                       \
                     ((INT8)((addr & (SHADOW_GRANULARITY - 1)) + size - 1)) >=      \
                         (INT8)s)) {                                                \
              SerialOutput2 ("ASAN MEMORY ACCESS check fail! ");                    \
              gSerialOutputSwitch = 1;                                              \
              Num2Str8bit ( size , NumStr);                                         \
              SerialOutput ("__asan_load");                                         \
              SerialOutput (NumStr);                                                \
              SerialOutput (" is called\n");                                         \
              SerialOutput ("Return IP address is ");                                 \
              Num2Str64bit ((UINTN)__builtin_return_address(0),NumStr);       \
              SerialOutput (NumStr);                                                  \
              SerialOutput ("\n");                                                    \
              AsanReportOutline (addr, size, sp, s, 0, (UINTN)__builtin_return_address(0)); \
              Num2Str64bit (addr, NumStr);                                            \
              SerialOutput (NumStr);                                                  \
              SerialOutput (", Shadow Memory Address= ");                             \
              Num2Str64bit ( sp , NumStr);                                            \
              SerialOutput (NumStr);                                                  \
              SerialOutput (", Shadow Memory content= ");                             \
              Num2Str64bit ( s , NumStr);                                             \
              SerialOutput (NumStr);                                                  \
              SerialOutput (", (addr & (SHADOW_GRANULARITY - 1)) + size - 1)= ");     \
              Num2Str64bit (((addr & (SHADOW_GRANULARITY - 1)) + size - 1), NumStr);  \
              SerialOutput (NumStr);                                                  \
              SerialOutput ("\n\n");                                                  \
              AsanSignalSolution ();                                                  \
        }                                                                             \
      }                                                                               \
    }                                                                                 \
  }                                                                                   \
}



#define DEFINE_ASAN_STORE(size)                     \
void __asan_store##size(UINTN addr)         \
{                                                   \
  CHAR8 NumStr[19];                                 \
  if (asan_inited && !asan_is_deactivated){         \
    /* Writes too, and not for symmetry: a handler that writes THROUGH a pointer  */ \
    /* into flash or SMRAM is the damaging half of the callout class, and the      */ \
    /* load-side check above would not see it.                                     */ \
    if ((mAsanInfo != NULL) && (mAsanInfo->AsanProtectedRegionCount != 0)) {            \
      AsanNoteProtectedAccess (addr, size, 1, (UINTN)__builtin_return_address (0));     \
    }                                         \
    UINTN sp = MEM_TO_SHADOW(addr);                                                 \
    if(mAsanShadowMemoryStart <= sp && sp <= mAsanShadowMemoryEnd) {                \
      UINTN s = size <= SHADOW_GRANULARITY ? *(UINT8 *)(sp)                         \
                                          : *(UINT16 *)(sp);                        \
      /* s == 0 with a poisoned last byte falls through to the test below,   */ \
      /* which compares against (INT8)0 and is therefore true -- so entry    */ \
      /* here is what decides, and entry requires a real out-of-bounds byte. */ \
      if (s || AsanLastByteBad (addr + size - 1)) {                                                                      \
        if ((size >= SHADOW_GRANULARITY) || (                                       \
                     ((INT8)((addr & (SHADOW_GRANULARITY - 1)) + size - 1)) >=      \
                         (INT8)s)) {                                                \
              SerialOutput2 ("ASAN MEMORY ACCESS check fail! ");                    \
              gSerialOutputSwitch = 1;                                              \
              Num2Str8bit ( size , NumStr);                                         \
              SerialOutput ("__asan_store");                                        \
              SerialOutput (NumStr);                                                \
              SerialOutput (" is called\n");                                          \
              SerialOutput ("Return IP address is ");                                 \
              Num2Str64bit ((UINTN)__builtin_return_address(0),NumStr);       \
              SerialOutput (NumStr);                                                  \
              SerialOutput ("\n");                                                    \
              AsanReportOutline (addr, size, sp, s, 1, (UINTN)__builtin_return_address(0)); \
              Num2Str64bit (addr, NumStr);                                            \
              SerialOutput (NumStr);                                                  \
              SerialOutput (", Shadow Memory Address= ");                             \
              Num2Str64bit ( sp , NumStr);                                            \
              SerialOutput (NumStr);                                                  \
              SerialOutput (", Shadow Memory content= ");                             \
              Num2Str64bit ( s , NumStr);                                             \
              SerialOutput (NumStr);                                                  \
              SerialOutput (", (addr & (SHADOW_GRANULARITY - 1)) + size - 1)= ");     \
              Num2Str64bit (((addr & (SHADOW_GRANULARITY - 1)) + size - 1), NumStr);  \
              SerialOutput (NumStr);                                                  \
              SerialOutput ("\n\n");                                                  \
              AsanSignalSolution ();                                                  \
        }                                                                             \
      }                                                                               \
    }                                                                                 \
  }                                                                                   \
}

#define DEFINE_ASAN_LOAD_NOABORT(size)                \
void __asan_load##size##_noabort(UINTN addr)  \
{                                                   \
  CHAR8 NumStr[19];                                 \
  if (asan_inited && !asan_is_deactivated){         \
    UINTN sp = MEM_TO_SHADOW(addr);                                                 \
    if(mAsanShadowMemoryStart <= sp && sp <= mAsanShadowMemoryEnd) {                \
      UINTN s = size <= SHADOW_GRANULARITY ? *(UINT8 *)(sp)                         \
                                          : *(UINT16 *)(sp);                        \
      /* s == 0 with a poisoned last byte falls through to the test below,   */ \
      /* which compares against (INT8)0 and is therefore true -- so entry    */ \
      /* here is what decides, and entry requires a real out-of-bounds byte. */ \
      if (s || AsanLastByteBad (addr + size - 1)) {                                                                      \
        if ((size >= SHADOW_GRANULARITY) || (                                       \
                     ((INT8)((addr & (SHADOW_GRANULARITY - 1)) + size - 1)) >=      \
                         (INT8)s)) {                                                \
              SerialOutput2 ("ASAN MEMORY ACCESS check fail! ");                    \
              gSerialOutputSwitch = 1;                                              \
              Num2Str8bit ( size , NumStr);                                         \
              SerialOutput ("__asan_load");                                         \
              SerialOutput (NumStr);                                                \
              SerialOutput ("_noabort is called\n");                                  \
              SerialOutput ("Return IP address is ");                                 \
              Num2Str64bit ((UINTN)__builtin_return_address(0),NumStr);       \
              SerialOutput (NumStr);                                                  \
              SerialOutput ("\n");                                                    \
              AsanReportOutline (addr, size, sp, s, 0, (UINTN)__builtin_return_address(0)); \
              SerialOutput ("Access Address= ");                                   \
              Num2Str64bit (addr, NumStr);                                            \
              SerialOutput (NumStr);                                                  \
              SerialOutput (", Shadow Memory Address= ");                             \
              Num2Str64bit ( sp , NumStr);                                            \
              SerialOutput (NumStr);                                                  \
              SerialOutput (", Shadow Memory content= ");                             \
              Num2Str64bit ( s , NumStr);                                             \
              SerialOutput (NumStr);                                                  \
              SerialOutput (", (addr & (SHADOW_GRANULARITY - 1)) + size - 1)= ");     \
              Num2Str64bit (((addr & (SHADOW_GRANULARITY - 1)) + size - 1), NumStr);  \
              SerialOutput (NumStr);                                                  \
              SerialOutput ("\n\n");                                                  \
              AsanSignalSolution ();                                                  \
        }                                                                             \
      }                                                                               \
    }                                                                                 \
  }                                                                                   \
}


#define DEFINE_ASAN_STORE_NOABORT(size)                 \
void __asan_store##size##_noabort(UINTN addr)   \
{                                                   \
  CHAR8 NumStr[19];                                 \
  if (asan_inited && !asan_is_deactivated){         \
    UINTN sp = MEM_TO_SHADOW(addr);                                                 \
    if(mAsanShadowMemoryStart <= sp && sp <= mAsanShadowMemoryEnd) {                \
      UINTN s = size <= SHADOW_GRANULARITY ? *(UINT8 *)(sp)                         \
                                          : *(UINT16 *)(sp);                        \
      /* s == 0 with a poisoned last byte falls through to the test below,   */ \
      /* which compares against (INT8)0 and is therefore true -- so entry    */ \
      /* here is what decides, and entry requires a real out-of-bounds byte. */ \
      if (s || AsanLastByteBad (addr + size - 1)) {                                                                      \
        if ((size >= SHADOW_GRANULARITY) || (                                       \
                     ((INT8)((addr & (SHADOW_GRANULARITY - 1)) + size - 1)) >=      \
                         (INT8)s)) {                                                \
              SerialOutput2 ("ASAN MEMORY ACCESS check fail! ");                    \
              gSerialOutputSwitch = 1;                                              \
              Num2Str8bit ( size , NumStr);                                         \
              SerialOutput ("__asan_store");                                        \
              SerialOutput (NumStr);                                                \
              SerialOutput ("_noabort is called\n");                                  \
              SerialOutput ("Return IP address is ");                                 \
              Num2Str64bit ((UINTN)__builtin_return_address(0),NumStr);       \
              SerialOutput (NumStr);                                                  \
              SerialOutput ("\n");                                                    \
              AsanReportOutline (addr, size, sp, s, 1, (UINTN)__builtin_return_address(0)); \
              SerialOutput ("Access Address= ");                                      \
              Num2Str64bit (addr, NumStr);                                            \
              SerialOutput (NumStr);                                                  \
              SerialOutput (", Shadow Memory Address= ");                             \
              Num2Str64bit ( sp , NumStr);                                            \
              SerialOutput (NumStr);                                                  \
              SerialOutput (", Shadow Memory content= ");                             \
              Num2Str64bit ( s , NumStr);                                             \
              SerialOutput (NumStr);                                                  \
              SerialOutput (", (addr & (SHADOW_GRANULARITY - 1)) + size - 1)= ");     \
              Num2Str64bit (((addr & (SHADOW_GRANULARITY - 1)) + size - 1), NumStr);  \
              SerialOutput (NumStr);                                                  \
              SerialOutput ("\n\n");                                                  \
              AsanSignalSolution ();                                                  \
        }                                                                             \
      }                                                                               \
    }                                                                                 \
  }                                                                                   \
}

DEFINE_ASAN_LOAD(1);
DEFINE_ASAN_LOAD(2);
DEFINE_ASAN_LOAD(4);
DEFINE_ASAN_LOAD(8);
DEFINE_ASAN_LOAD(16);
DEFINE_ASAN_STORE(1);
DEFINE_ASAN_STORE(2);
DEFINE_ASAN_STORE(4);
DEFINE_ASAN_STORE(8);
DEFINE_ASAN_STORE(16);
DEFINE_ASAN_LOAD_NOABORT(1);
DEFINE_ASAN_LOAD_NOABORT(2);
DEFINE_ASAN_LOAD_NOABORT(4);
DEFINE_ASAN_LOAD_NOABORT(8);
DEFINE_ASAN_LOAD_NOABORT(16);
DEFINE_ASAN_STORE_NOABORT(1);
DEFINE_ASAN_STORE_NOABORT(2);
DEFINE_ASAN_STORE_NOABORT(4);
DEFINE_ASAN_STORE_NOABORT(8);
DEFINE_ASAN_STORE_NOABORT(16);

static BOOLEAN AddressIsPoisoned(UINTN a) {
  if (asan_is_deactivated || !asan_inited){
    return FALSE;
  }

  UINT8 *shadow_address = (UINT8*)(UINTN)MEM_TO_SHADOW(a);
  if((UINT64)(UINTN)shadow_address < mAsanShadowMemoryStart || mAsanShadowMemoryEnd < (UINT64)(UINTN)shadow_address) {
    return FALSE;
  }
  INT8 shadow_value = *shadow_address;
  if (shadow_value) {
    UINT8 last_accessed_byte = (a & (SHADOW_GRANULARITY - 1));
    return (last_accessed_byte >= shadow_value);
  }
  return FALSE;
}

BOOLEAN mem_is_zero(const char *beg, UINTN size) {
  if (size > (1<< 30)){
    SerialOutput("mem_is_zero input size is too big\n");
  }
  const char *end = beg + size;
  UINTN *aligned_beg = (UINTN *)RoundUpTo((UINTN)beg, sizeof(UINTN));
  UINTN *aligned_end = (UINTN *)RoundDownTo((UINTN)end, sizeof(UINTN));
  UINTN all = 0;
  // Prologue.
  for (const char *mem = beg; mem < (char*)aligned_beg && mem < end; mem++)
    all |= *mem;
  // Aligned loop.
  for (; aligned_beg < aligned_end; aligned_beg++)
    all |= *aligned_beg;
  // Epilogue.
  if ((char*)aligned_end >= beg)
    for (const char *mem = (char*)aligned_end; mem < end; mem++)
      all |= *mem;
  return all == 0;
}


UINTN __asan_region_is_poisoned(UINTN beg, UINTN size) {
  if (asan_is_deactivated || !asan_inited){
    return 0;
  }

  if (!size) return 0;
  UINTN end = beg + size;
  if (beg > end){
    SerialOutput("__asan_region_is_poisoned inputs are wrong\n");
  }
  UINTN aligned_b = RoundUpTo(beg, SHADOW_GRANULARITY);
  UINTN aligned_e = RoundDownTo(end, SHADOW_GRANULARITY);
  UINTN shadow_beg = MEM_TO_SHADOW(aligned_b);
  UINTN shadow_end = MEM_TO_SHADOW(aligned_e);
  // First check the first and the last application bytes,
  // then check the SHADOW_GRANULARITY-aligned region by calling
  // mem_is_zero on the corresponding shadow.
  if (!AddressIsPoisoned(beg) &&
      !AddressIsPoisoned(end - 1) &&
      (shadow_end <= shadow_beg ||
       mem_is_zero((const char *)shadow_beg, shadow_end - shadow_beg))
      ){
      return 0;
      }

  // The fast check failed, so we have a poisoned byte somewhere.
  // Find it slowly.
  for (; beg < end; beg++)
    if (AddressIsPoisoned(beg))
      return beg;
  SerialOutput("mem_is_zero returned false, but poisoned byte was not found\n");
  return 0;
}


void __asan_loadN_noabort(UINTN addr, UINTN size)
{
  CHAR8 NumStr[19];

  if (asan_is_deactivated || !asan_inited){
    return;
  }

  UINTN bad = __asan_region_is_poisoned(addr, size);
  if (bad) {
    SerialOutput2 ("__asan_loadN_noabort ASAN MEMORY ACCESS check fail! ");
    gSerialOutputSwitch = 1;
    UINTN sp = MEM_TO_SHADOW(bad);
    if(sp < mAsanShadowMemoryStart || mAsanShadowMemoryEnd < sp) {
      AsanSignalSolution ();
      return;
    }
    UINTN s = *(UINT8 *)(sp);
    AsanReportOutline (addr, size, sp, s, 0, (UINTN)__builtin_return_address(0));
    Num2Str8bit ( size , NumStr);
    SerialOutput ("__asan_loadN_noabort");
    SerialOutput (NumStr);
    SerialOutput (" is called\n");
    SerialOutput ("Return IP address is ");
    Num2Str64bit ((UINTN)__builtin_return_address(0),NumStr);
    SerialOutput (NumStr);
    SerialOutput ("\n");
    Num2Str64bit (addr, NumStr);
    SerialOutput (NumStr);
    SerialOutput (", Shadow Memory Address= ");
    Num2Str64bit ( sp , NumStr);
    SerialOutput (NumStr);
    SerialOutput (", Shadow Memory content= ");
    Num2Str64bit ( s , NumStr);
    SerialOutput (NumStr);
    SerialOutput (", (addr & (SHADOW_GRANULARITY - 1)) + size - 1)= ");
    Num2Str64bit (((addr & (SHADOW_GRANULARITY - 1)) + size - 1), NumStr);
    SerialOutput (NumStr);
    SerialOutput ("\n\n");
    AsanSignalSolution ();
  }
}

void __asan_storeN_noabort(UINTN addr, UINTN size)
{
  CHAR8 NumStr[19];
  if (asan_is_deactivated || !asan_inited){
    return ;
  }
  //SerialOutput ("__asan_storeN_noabort is called\n");
  UINTN bad = __asan_region_is_poisoned(addr, size);
  if (bad) {
    SerialOutput2 ("__asan_storeN_noabort ASAN MEMORY ACCESS check fail! ");
    gSerialOutputSwitch = 1;
    UINTN sp = MEM_TO_SHADOW(bad);
    if(sp < mAsanShadowMemoryStart || mAsanShadowMemoryEnd < sp) {
      AsanSignalSolution ();
      return;
    }
    UINTN s = *(UINT8 *)(sp);
    AsanReportOutline (addr, size, sp, s, 1, (UINTN)__builtin_return_address(0));
    Num2Str8bit ( size , NumStr);
    SerialOutput ("__asan_storeN_noabort");
    SerialOutput (NumStr);
    SerialOutput (" is called\n");
    SerialOutput ("Return IP address is ");
    Num2Str64bit ((UINTN)__builtin_return_address(0),NumStr);
    SerialOutput (NumStr);
    SerialOutput ("\n");
    Num2Str64bit (addr, NumStr);
    SerialOutput (NumStr);
    SerialOutput (", Shadow Memory Address= ");
    Num2Str64bit ( sp , NumStr);
    SerialOutput (NumStr);
    SerialOutput (", Shadow Memory content= ");
    Num2Str64bit ( s , NumStr);
    SerialOutput (NumStr);
    SerialOutput (", (addr & (SHADOW_GRANULARITY - 1)) + size - 1)= ");
    Num2Str64bit (((addr & (SHADOW_GRANULARITY - 1)) + size - 1), NumStr);
    SerialOutput (NumStr);
    SerialOutput ("\n\n");
    AsanSignalSolution ();
  }
}

void __asan_loadN(UINTN addr, UINTN size)
{
  CHAR8 NumStr[19];
  if (asan_is_deactivated || !asan_inited){
    return ;
  }
  //SerialOutput ("__asan_loadN is called\n");
  UINTN bad = __asan_region_is_poisoned(addr, size);
  if (bad) {
    SerialOutput2 ("__asan_loadN ASAN MEMORY ACCESS check fail! ");
    gSerialOutputSwitch = 1;
    UINTN sp = MEM_TO_SHADOW(bad);
    if(sp < mAsanShadowMemoryStart || mAsanShadowMemoryEnd < sp) {
      AsanSignalSolution ();
      return;
    }
    UINTN s = *(UINT8 *)(sp);
    AsanReportOutline (addr, size, sp, s, 0, (UINTN)__builtin_return_address(0));
    Num2Str8bit ( size , NumStr);
    SerialOutput ("__asan_loadN");
    SerialOutput (NumStr);
    SerialOutput (" is called\n");
    SerialOutput ("Return IP address is ");
    Num2Str64bit ((UINTN)__builtin_return_address(0),NumStr);
    SerialOutput (NumStr);
    SerialOutput ("\n");
    Num2Str64bit (addr, NumStr);
    SerialOutput (NumStr);
    SerialOutput (", Shadow Memory Address= ");
    Num2Str64bit ( sp , NumStr);
    SerialOutput (NumStr);
    SerialOutput (", Shadow Memory content= ");
    Num2Str64bit ( s , NumStr);
    SerialOutput (NumStr);
    SerialOutput (", (addr & (SHADOW_GRANULARITY - 1)) + size - 1)= ");
    Num2Str64bit (((addr & (SHADOW_GRANULARITY - 1)) + size - 1), NumStr);
    SerialOutput (NumStr);
    SerialOutput ("\n\n");
    AsanSignalSolution ();
  }
}

void __asan_storeN(UINTN addr, UINTN size)
{
  CHAR8 NumStr[19];
  if (asan_is_deactivated || !asan_inited){
    return ;
  }

  UINTN bad = __asan_region_is_poisoned(addr, size);
  if (bad) {
    SerialOutput2 ("__asan_storeN ASAN MEMORY ACCESS check fail! ");
    gSerialOutputSwitch = 1;
    UINTN sp = MEM_TO_SHADOW(bad);
    if(sp < mAsanShadowMemoryStart || mAsanShadowMemoryEnd < sp) {
      AsanSignalSolution ();
      return;
    }
    UINTN s = *(UINT8 *)(sp);
    AsanReportOutline (addr, size, sp, s, 1, (UINTN)__builtin_return_address(0));
    Num2Str8bit ( size , NumStr);
    SerialOutput ("__asan_storeN");
    SerialOutput (NumStr);
    SerialOutput (" is called\n");
    SerialOutput ("Return IP address is ");
    Num2Str64bit ((UINTN)__builtin_return_address(0),NumStr);
    SerialOutput (NumStr);
    SerialOutput ("\n");
    Num2Str64bit (addr, NumStr);
    SerialOutput (NumStr);
    SerialOutput (", Shadow Memory Address= ");
    Num2Str64bit ( sp , NumStr);
    SerialOutput (NumStr);
    SerialOutput (", Shadow Memory content= ");
    Num2Str64bit ( s , NumStr);
    SerialOutput (NumStr);
    SerialOutput (", (addr & (SHADOW_GRANULARITY - 1)) + size - 1)= ");
    Num2Str64bit (((addr & (SHADOW_GRANULARITY - 1)) + size - 1), NumStr);
    SerialOutput (NumStr);
    SerialOutput ("\n\n");
    AsanSignalSolution ();
  }
}

//\llvm\projects\compiler-rt\lib\asan\asan_fake_stack.cc
// ---------------------- Interface ---------------- {{{1
int __asan_option_detect_stack_use_after_return = 0;
// -asan-force-dynamic-shadow makes every instrumented function load this in its entry
// block, and with -asan-stack on the prologue STORES frame redzones through it inline,
// with no asan_inited guard. SetupAsanShadowMemory() only assigns it from
// AsanLibConstructor, which for DxeCore runs long after instrumented code has already
// executed, so the initialiser has to be the real shadow base or those prologues
// scribble on DRAM at 0x10000000 + (RSP >> 3). Kept in sync with SimicsPei/MemDetect.c.
UINTN __asan_shadow_memory_dynamic_address = 0x5000000;

UINTN 
EFIAPI
OnMalloc (
  IN UINTN  ID,
  IN UINTN  AllocationSize
  )
{
//  DEBUG ((EFI_D_ERROR, "OnMalloc\n"));
  return 0;
}

void
EFIAPI
OnFree (
  IN UINTN  ptr,
  IN UINTN  ID,
  IN UINTN  AllocationSize
  )
{
//  DEBUG ((EFI_D_ERROR, "OnFree\n"));
}

#define DEFINE_STACK_MALLOC_FREE_WITH_CLASS_ID(class_id)                       \
  UINTN __asan_stack_malloc_##class_id(UINTN size) {                              \
    return OnMalloc(class_id, size);                                           \
  }                                                                            \
  void __asan_stack_free_##class_id(UINTN ptr, UINTN size) {                   \
    OnFree(ptr, class_id, size);                                               \
  }

DEFINE_STACK_MALLOC_FREE_WITH_CLASS_ID(0)
DEFINE_STACK_MALLOC_FREE_WITH_CLASS_ID(1)
DEFINE_STACK_MALLOC_FREE_WITH_CLASS_ID(2)
DEFINE_STACK_MALLOC_FREE_WITH_CLASS_ID(3)
DEFINE_STACK_MALLOC_FREE_WITH_CLASS_ID(4)
DEFINE_STACK_MALLOC_FREE_WITH_CLASS_ID(5)
DEFINE_STACK_MALLOC_FREE_WITH_CLASS_ID(6)
DEFINE_STACK_MALLOC_FREE_WITH_CLASS_ID(7)
DEFINE_STACK_MALLOC_FREE_WITH_CLASS_ID(8)
DEFINE_STACK_MALLOC_FREE_WITH_CLASS_ID(9)
DEFINE_STACK_MALLOC_FREE_WITH_CLASS_ID(10)


void __asan_set_shadow_00(UINTN addr, UINTN size) {
  //REAL(memset)((void *)addr, 0, size);
}

void __asan_set_shadow_f1(UINTN addr, UINTN size) {
  //REAL(memset)((void *)addr, 0xf1, size);
}

void __asan_set_shadow_f2(UINTN addr, UINTN size) {
  //REAL(memset)((void *)addr, 0xf2, size);
}

void __asan_set_shadow_f3(UINTN addr, UINTN size) {
  //REAL(memset)((void *)addr, 0xf3, size);
}

void __asan_set_shadow_f5(UINTN addr, UINTN size) {
  //REAL(memset)((void *)addr, 0xf5, size);
}

void __asan_set_shadow_f8(UINTN addr, UINTN size) {
  //REAL(memset)((void *)addr, 0xf8, size);
}

//
// This structure is used to describe the source location of a place where
// global was defined.
typedef struct{
  const char *filename;
  int line_no;
  int column_no;
}__asan_global_source_location;

//
// This structure describes an instrumented global variable.
//
typedef struct  {
  UINTN beg;                // The address of the global.
  UINTN size;               // The original size of the global.
  UINTN size_with_redzone;  // The size with the redzone.
  const char *name;        // Name as a C string.
  const char *module_name; // Module name as a C string. This pointer is a
                           // unique identifier of a module.
  UINTN has_dynamic_init;   // Non-zero if the global has dynamic initializer.
  __asan_global_source_location *location;  // Source location of a global,
                                            // or NULL if it is unknown.
  UINTN odr_indicator;      // The address of the ODR indicator symbol.
}__asan_global;

typedef __asan_global Global;

#define SHADOW_GRANULARITY (1ULL << SHADOW_SCALE)

#define EFI_DEADLOOP()    { volatile UINTN __iii; __iii = 1; while (__iii); }

BOOLEAN IsPowerOfTwo(UINTN x) {
  return (x & (x - 1)) == 0;
}

UINTN RoundUpTo(UINTN size, UINTN boundary) {
  if(!IsPowerOfTwo(boundary)){
    EFI_DEADLOOP();
  }
  return (size + boundary - 1) & ~(boundary - 1);
}

UINTN RoundDownTo(UINTN x, UINTN boundary) {
  return x & ~(boundary - 1);
}

static BOOLEAN AddrIsAlignedByGranularity(UINTN a) {
  return (a & (SHADOW_GRANULARITY - 1)) == 0;
}

void * Intrinsic_memset (void *dest, char ch, unsigned int count);
//D:\Project\LLVM\llvm\projects\compiler-rt\lib\asan\asan_poisoning.h
// Fast versions of PoisonShadow and PoisonShadowPartialRightRedzone that
// assume that memory addresses are properly aligned. Use in
// performance-critical code with care.
void 
FastPoisonShadow(
  UINTN aligned_beg, 
  UINTN aligned_size,
  UINT8 value
  ) 
{
  //SerialOutput ("FastPoisonShadow begin\n");
  ASAN_ASSERT(AddrIsAlignedByGranularity(aligned_beg));
  ASAN_ASSERT(AddrIsAlignedByGranularity(aligned_size));

  UINTN shadow_beg = MEM_TO_SHADOW(aligned_beg);
  UINTN shadow_end = MEM_TO_SHADOW(
      aligned_beg + aligned_size - SHADOW_GRANULARITY) + 1;

  //
  // The one shadow writer that had no bounds test, and the only one PoisonGlobalRedZone
  // reaches. A global whose image was relocated outside [0, LowMemory) maps to a shadow
  // address past the end of the reservation, and this memset then corrupts live DRAM
  // silently -- the write succeeds, so nothing reports and the damage surfaces later as
  // something unrelated.
  //
  // Guarding here rather than in each caller covers globals, the stale-interface magic
  // and the stack paths in one place, and keeps the two halves of register_global in
  // step: UnpoisonGlobal goes through UnpoisonPool, which is guarded, so without this
  // the unpoison would skip a range the poison still wrote.
  //
  // Safe with respect to ordering: AsanLibConstructor calls SetupAsanShadowMemory BEFORE
  // it walks __preinit_array/__init_array, so the bounds are set by the time any global
  // registers. Were that reversed, this guard would reject every global silently.
  //
  if ((shadow_beg < mAsanShadowMemoryStart) || (shadow_end - 1 > mAsanShadowMemoryEnd)) {
    return ;
  }

  Intrinsic_memset((void*)shadow_beg, value, shadow_end - shadow_beg);

}

void
FastPoisonShadowPartialRightRedzone(
  UINTN aligned_addr,
  UINTN size,
  UINTN size_with_redzone,
  UINT8 value
  )
{
  //SerialOutput ("FastPoisonShadowPartialRightRedzone begin\n");
  ASAN_ASSERT(AddrIsAlignedByGranularity(aligned_addr));
  UINT8 *shadow = (UINT8*)(UINTN)MEM_TO_SHADOW(aligned_addr);
  for (UINTN i = 0; i < size_with_redzone; i += SHADOW_GRANULARITY, shadow++) {
    if (i + SHADOW_GRANULARITY <= size) {
      *shadow = 0;  // fully addressable
    } else if (i >= size) {
      *shadow = (SHADOW_GRANULARITY == 128) ? 0xff : value;  // unaddressable
    } else {
      // first size-i bytes are addressable
      *shadow = (UINT8)(size - i);
    }
  }
}

UINTN
ComputePoolRightRedzoneSize(
  IN UINTN user_requested_size
  )
{
  UINTN rz_size =
    user_requested_size <= 64        - 16   ? 16 :
    user_requested_size <= 128       - 32   ? 32 :
    user_requested_size <= 512       - 64   ? 64 :
    user_requested_size <= 4096      - 128  ? 128 :
    user_requested_size <= (1 << 14) - 256  ? 256 :
    user_requested_size <= (1 << 15) - 512  ? 512 :
    user_requested_size <= (1 << 16) - 1024 ? 1024 : 2048;
  return rz_size;
}

//D:\Project\LLVM\llvm\projects\compiler-rt\lib\asan\asan_globals.cc
// void PoisonShadowForGlobal(const Global *g, UINT8 value) {
  // FastPoisonShadow(g->beg, g->size_with_redzone, value);
// }
// A pool range whose SHADOW falls outside the reservation must not be touched.
//
// PoisonPages has had this guard since the shadow bounds were fixed (AsanPageRangeHasShadow
// below); PoisonPool and UnpoisonPool never did, and they are the two the SMM core reaches.
// The shadow covers [0, LowMemory) -- OvmfPkg/PlatformPei/MemDetect.c sizes it as
// LowMemory >> 3 -- so a block above that maps to a shadow address past the end of the
// reservation, and writing it corrupts whatever lives there. Nothing reports, because the
// write succeeds.
//
// The test is on MEM_TO_SHADOW of each end, never on the address itself: the shadow bound
// variables bound the SHADOW region, so comparing a memory address against them is a
// different question with a plausible-looking answer.
BOOLEAN
AsanPoolRangeHasShadow (
  IN const UINTN Addr,
  IN const UINTN Size
  )
{
  UINT64  ShadowBegin;
  UINT64  ShadowEnd;

  if (Size == 0) {
    return FALSE;
  }

  ShadowBegin = MEM_TO_SHADOW (Addr);
  ShadowEnd   = MEM_TO_SHADOW (Addr + Size - 1);

  return (BOOLEAN)((ShadowBegin >= mAsanShadowMemoryStart) &&
                   (ShadowEnd   <= mAsanShadowMemoryEnd));
}

void
PoisonPool(
  IN const UINTN Addr,
  IN UINTN Size,
  IN const UINT8 value
  )
{
  UINTN aligned_addr;

  //SerialOutput ("PoisonPool begin, ");
  //CHAR8 NumStr[19];

  // SerialOutput ("Addr=");
  // Num2Str64bit ( Addr , NumStr);
  // SerialOutput (NumStr);
  // SerialOutput ("\n");
  if (asan_is_deactivated || !asan_inited){
    return ;
  }

  ASAN_ASSERT(Size != 0);

  if (!AsanPoolRangeHasShadow (Addr, Size)) {
    return ;
  }

  // Shadow encoding: 0 means all 8 bytes addressable, 1..7 means that many LEADING
  // bytes addressable and the rest poisoned, a magic means the whole granule poisoned.
  // 8 is not a legal value -- (addr & 7) can never reach it, so it reads as fully
  // addressable, which is what an already-aligned Addr used to write here.
  aligned_addr = RoundUpTo(Addr, SHADOW_GRANULARITY);
  if (aligned_addr != Addr) {
    UINT8 *shadow = (UINT8*)(UINTN)MEM_TO_SHADOW(Addr);
    *shadow = (UINT8)(Addr & (SHADOW_GRANULARITY - 1));
    if (aligned_addr >= (Addr + Size)) {
      // the whole range lives inside one granule
      return ;
    }
  }
  Size -= (aligned_addr - Addr);

  // SerialOutput ("aligned_addr=");
  // Num2Str64bit ( aligned_addr , NumStr);
  // SerialOutput (NumStr);
  // SerialOutput ("\n");
  // SerialOutput ("*shadow=");
  // Num2Str64bit ( *shadow , NumStr);
  // SerialOutput (NumStr);
  // SerialOutput ("\n");

  ASAN_ASSERT(AddrIsAlignedByGranularity(aligned_addr));

  UINTN aligned_End = RoundDownTo(aligned_addr + Size -1, SHADOW_GRANULARITY);
  ASAN_ASSERT (aligned_End <= (aligned_addr + Size -1));
  FastPoisonShadow(aligned_addr, aligned_End - aligned_addr, value);

  if (aligned_End < (aligned_addr + Size -1)) {
    ASAN_ASSERT ((aligned_addr + Size -1 - aligned_End) < SHADOW_GRANULARITY);
    UINT8 *shadow = (UINT8*)(UINTN)MEM_TO_SHADOW(aligned_addr + Size - 1);
    // poison the trailing granule whole. writing the byte count here means "that many
    // leading bytes addressable", which left the last 7 bytes of every redzone live
    *shadow = value;
  }

}

void 
UnpoisonPool(
  IN const UINTN Addr,
  IN UINTN Size
  )
{
  UINTN aligned_addr;

  //SerialOutput ("UnpoisonPool begin\n");
  if (asan_is_deactivated || !asan_inited){
    return ;
  }

  ASAN_ASSERT(Size != 0);

  if (!AsanPoolRangeHasShadow (Addr, Size)) {
    return ;
  }

  aligned_addr = RoundUpTo(Addr, SHADOW_GRANULARITY);
  if (aligned_addr != Addr) {
    UINT8 *shadow = (UINT8*)(UINTN)MEM_TO_SHADOW(Addr);
    *shadow = 0;
    if (aligned_addr >= (Addr + Size)) {
      return ;
    }
  }
  Size -= (aligned_addr - Addr);

  ASAN_ASSERT(AddrIsAlignedByGranularity(aligned_addr));

  UINTN aligned_End = RoundDownTo(aligned_addr + Size - 1, SHADOW_GRANULARITY);
  ASAN_ASSERT (aligned_End <= (aligned_addr + Size -1));
  FastPoisonShadow(aligned_addr, aligned_End - aligned_addr, 0);

  if (aligned_End < (aligned_addr + Size -1)) {
    ASAN_ASSERT ((aligned_addr + Size -1 - aligned_End) < SHADOW_GRANULARITY);
    UINT8 *shadow = (UINT8*)(UINTN)MEM_TO_SHADOW(aligned_addr + Size -1);
    *shadow = 0;
  }
}


// the shadow only covers system memory below 4GB, so a range outside it maps to a
// shadow address outside the reservation and writing it would corrupt live DRAM
BOOLEAN
AsanPageRangeHasShadow (
  IN const UINT64 Start,
  IN const UINTN  PageNum
  )
{
  UINT64  ShadowBegin;
  UINT64  ShadowEnd;

  if (PageNum == 0) {
    return FALSE;
  }

  ShadowBegin = MEM_TO_SHADOW (Start);
  ShadowEnd   = MEM_TO_SHADOW (Start + EFI_PAGES_TO_SIZE (PageNum) - 1);

  return (BOOLEAN)((ShadowBegin >= mAsanShadowMemoryStart) &&
                   (ShadowEnd   <= mAsanShadowMemoryEnd));
}

void PoisonPages (
  IN const UINT64 Start,
  IN const UINTN  PageNum,
  IN const UINT8  Value
  )
{
  //SerialOutput ("PoisonPages begin\n");
  if (asan_is_deactivated || !asan_inited){
    return ;
  }

  if (!AsanPageRangeHasShadow (Start, PageNum)) {
    return ;
  }

  // was hardcoding kAsanInternalHeapMagic and ignoring Value, which made this
  // function useless to any caller
  FastPoisonShadow(Start, EFI_PAGES_TO_SIZE(PageNum), Value);
}

void UnpoisonPages (
  IN const UINT64 Start,
  IN const UINTN  PageNum
  )
{
  //SerialOutput ("UnpoisonPages begin\n");
  if (asan_is_deactivated || !asan_inited){
    return ;
  }

  if (!AsanPageRangeHasShadow (Start, PageNum)) {
    return ;
  }

  FastPoisonShadow(Start, EFI_PAGES_TO_SIZE(PageNum), 0);
}


void PoisonGlobalRedZone(const __asan_global *g) {
  //SerialOutput ("PoisonGlobalRedZone begin\n");
  UINTN aligned_size = RoundUpTo(g->size, SHADOW_GRANULARITY);
  FastPoisonShadow(g->beg + aligned_size, g->size_with_redzone - aligned_size,
                   kAsanGlobalRedzoneMagic);

  if (g->size != aligned_size) {
    FastPoisonShadowPartialRightRedzone(
        g->beg + RoundDownTo(g->size, SHADOW_GRANULARITY),
        g->size % SHADOW_GRANULARITY,
        SHADOW_GRANULARITY,
        kAsanGlobalRedzoneMagic);
  }

  // UINTN shadow_beg = MEM_TO_SHADOW(g->beg);
  // UINTN shadow_end = MEM_TO_SHADOW(g->beg + g->size_with_redzone);
  // CHAR8 NumStr[19];

  // SerialOutput ("shadow_beg: ");
  // Num2Str64bit ( shadow_beg , NumStr);
  // SerialOutput (NumStr);
  // SerialOutput (", shadow_end: ");
  // Num2Str64bit ( shadow_end , NumStr);
  // SerialOutput (NumStr);
  // SerialOutput ("\n");
  // for (UINT8 *ptr = (UINT8 *)shadow_beg; (UINTN) ptr < shadow_end; ptr++){
    // Num2Str8bit ( *ptr , NumStr);
    // SerialOutput (NumStr);
    // SerialOutput (",");
  // }
  // SerialOutput ("\n");

}

static void UnpoisonGlobal(const __asan_global *g) {
  //SerialOutput ("UnpoisonGlobal begin\n");
  UnpoisonPool(g->beg, g->size);
}

static void register_global(const __asan_global *global)
{
  // SerialOutput ("register_global begin\n");
  // CHAR8 NumStr[19];
  // SerialOutput ("name: ");
  // SerialOutput (global->name);
  // SerialOutput (",module_name: ");
  // SerialOutput (global->module_name);
  // SerialOutput (",size: ");
  // Num2Str64bit ( global->size , NumStr);
  // SerialOutput (NumStr);
  // SerialOutput (",size_with_redzone: ");
  // Num2Str64bit ( global->size_with_redzone , NumStr);
  // SerialOutput (NumStr);
  // SerialOutput (",beg: ");
  // Num2Str64bit ( global->beg , NumStr);
  // SerialOutput (NumStr);
  // SerialOutput (",has_dynamic_init: ");
  // Num2Str64bit ( global->has_dynamic_init , NumStr);
  // SerialOutput (NumStr);
  // SerialOutput ("\n");
  // if (global->has_dynamic_init == 0){
    // SerialOutput ("line_no: ");
    // Num2Str64bit ( global->location->line_no , NumStr);
    // SerialOutput (NumStr);
    // SerialOutput (",column_no: ");
    // Num2Str64bit ( global->location->column_no , NumStr);
    // SerialOutput (NumStr);
    // SerialOutput ("\n");
  // }

  // if (global->location !=0){
    // DEBUG ((EFI_D_ERROR, "location= 0x%x,", global->location));
    // DEBUG ((EFI_D_ERROR, "location filename: %s,", global->location->filename));
    // DEBUG ((EFI_D_ERROR, "location line_no: 0x%x,", global->location->line_no));
    // DEBUG ((EFI_D_ERROR, "column_no: 0x%x\n", global->location->column_no));
  // }

  UnpoisonGlobal (global);
  PoisonGlobalRedZone (global);

}

// Register an array of globals.
void __asan_register_globals(__asan_global *globals, UINTN size) {
  //SerialOutput ("__asan_register_globals is called\n");

  UINTN Index;
  for (Index = 0; Index < size; Index++){
    register_global(&globals[Index]);
  }

}


// Unregister an array of globals.
// We must do this when a shared objects gets dlclosed.
//
// Deliberately a no-op, and now silently so. Upstream ASan unregisters globals on
// dlclose; nothing in a UEFI image is ever unloaded in a way that invalidates a
// registered global, so there is nothing to undo. It used to announce itself on the
// serial port, which made an empty function look like an unfinished one.
//
void __asan_unregister_globals(__asan_global *globals, UINTN n) {
  (void)globals;
  (void)n;
}

void __asan_register_elf_globals(UINTN *flag, void *start, void *stop) {
  if (*flag) return;
  if (!start) return;
  __asan_global *globals_start = (__asan_global*)start;
  __asan_global *globals_stop = (__asan_global*)stop;
  __asan_register_globals(globals_start, globals_stop - globals_start);
  *flag = 1;
}

void __asan_unregister_elf_globals(UINTN *flag, void *start, void *stop) {
  if (!*flag) return;
  if (!start) return;
  __asan_global *globals_start = (__asan_global*)start;
  __asan_global *globals_stop = (__asan_global*)stop;
  __asan_unregister_globals(globals_start, globals_stop - globals_start);
  *flag = 0;
}

void __asan_init() {
  //SerialOutput ("__asan_init is called\n");
  //
  // asan_is_deactivated flag is initialized in AsanLibConstructor
  //
  if (!asan_is_deactivated) return; 


}

// Deliberately empty. This symbol exists so a compiler/runtime version mismatch
// fails at link time; printing here costs one UART write per instrumented module.
void __asan_version_mismatch_check_v8() {
}

// Deliberately empty. This symbol exists so a compiler/runtime version mismatch
// fails at link time; printing here costs one UART write per instrumented module.
void __asan_version_mismatch_check_v6() {
}

VOID *
EFIAPI
Intrinsic_CopyMem (
  OUT     VOID                      *DestinationBuffer,
  IN      CONST VOID                *SourceBuffer,
  IN      UINTN                     Length
  );

void * __asan_memcpy (void *dest, const void *src, unsigned int count)
{
  return Intrinsic_CopyMem (dest, src, (UINTN)count);
}

void * __asan_memset (void *dest, char ch, unsigned int count)
{
  return Intrinsic_memset (dest, ch, count);
}

//
// No SerialOutput in any of the four below, and that is the whole point of them.
//
// The compiler calls these on scope entry and exit of every instrumented function that
// has a variable-length array or, with use-after-scope enabled, any lexical block at all.
// A print here is therefore not a debug aid, it is a serial write on a path that executes
// hundreds of thousands of times before BDS -- at 115200 baud, per character, with the
// port polled. The recorded verdict that use-after-scope "#GPs the boot" was reached with
// these prints in place, so what that measured was the print volume and not the poisoning.
// Whether the poisoning itself is sound is the open question; this is what makes it
// askable.
//
void __asan_alloca_poison(UINTN addr, UINTN size) {
  PoisonPool(addr, size, kAsanStackMidRedzoneMagic);
}

void __asan_allocas_unpoison(UINTN top, UINTN bottom) {
  UnpoisonPool(top, (bottom - top));
}

void __asan_handle_no_return() {

}

void __asan_poison_stack_memory(UINTN addr, UINTN size) {
  PoisonPool(addr, size, kAsanStackMidRedzoneMagic);
}

void __asan_unpoison_stack_memory(UINTN addr, UINTN size) {
  UnpoisonPool(addr, size);
}

void __edk2_sanitizer_trap() {
  SANITIZER_CALLSTACK_DUMP("__edk2_sanitizer_trap");
}

struct TypeDescriptor {
  UINT16 TypeKind;
  UINT16 TypeInfo;
  char TypeName[1];
};

struct SourceLocation {
  const char *file_name;
  UINT32 line;
  UINT32 column;
};

struct OverflowDescData {
	struct SourceLocation Loc;
};

struct TypeMismatchData {
  struct SourceLocation Loc;
  struct TypeDescriptor *Type;
  unsigned char LogAlignment;
  unsigned char TypeCheckKind;
};

const char *TypeCheckKinds[] = {
    "load of", "store to", "reference binding to", "member access within",
    "member call on", "constructor call on", "downcast of", "downcast of",
    "upcast of", "cast to virtual base of", "_Nonnull binding to"
};


void __ubsan_handle_type_mismatch(struct TypeMismatchData *Data, UINTN Pointer) {
  CHAR8 NumStr[19];
  SerialOutput (Data->Loc.file_name);
  SerialOutput (", line:");
  Num2Str16bit (Data->Loc.line, NumStr);
  SerialOutput (NumStr);
  SerialOutput (", column:");
  Num2Str16bit (Data->Loc.column, NumStr);
  SerialOutput (NumStr);
  SerialOutput (" ErrorType = ");

  UINTN Alignment = (UINTN)1 << Data->LogAlignment;
  if (!Pointer){
    SerialOutput ("NullPointerUse: ");
    SerialOutput (TypeCheckKinds[Data->TypeCheckKind]);
    SerialOutput (" null pointer of type ");
    SerialOutput (Data->Type->TypeName);
    SerialOutput ("\n");
  } else if (Pointer & (Alignment - 1)){
    SerialOutput ("MisalignedPointerUse: ");
    SerialOutput (TypeCheckKinds[Data->TypeCheckKind]);
    SerialOutput (" misaligned address ");
    Num2Str64bit (Pointer, NumStr);
    SerialOutput (NumStr);
    SerialOutput (" for type ");
    SerialOutput (Data->Type->TypeName);
    SerialOutput (" which requires ");
    Num2Str16bit (Alignment, NumStr);
    SerialOutput (NumStr);
    SerialOutput (" byte alignment\n");
  } else {
    SerialOutput ("InsufficientObjectSize\n");
  }

  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_type_mismatch");
}

void __ubsan_handle_type_mismatch_v1(struct TypeMismatchData *Data, UINTN Pointer) {
  CHAR8 NumStr[19];
  SerialOutput (Data->Loc.file_name);
  SerialOutput (", line:");
  Num2Str16bit (Data->Loc.line, NumStr);
  SerialOutput (NumStr);
  SerialOutput (", column:");
  Num2Str16bit (Data->Loc.column, NumStr);
  SerialOutput (NumStr);
  SerialOutput (" ErrorType = ");

  UINTN Alignment = (UINTN)1 << Data->LogAlignment;
  if (!Pointer){
    SerialOutput ("NullPointerUse: ");
    SerialOutput (TypeCheckKinds[Data->TypeCheckKind]);
    SerialOutput (" null pointer of type ");
    SerialOutput (Data->Type->TypeName);
    SerialOutput ("\n");
  } else if (Pointer & (Alignment - 1)){
    SerialOutput ("MisalignedPointerUse: ");
    SerialOutput (TypeCheckKinds[Data->TypeCheckKind]);
    SerialOutput (" misaligned address ");
    Num2Str64bit (Pointer, NumStr);
    SerialOutput (NumStr);
    SerialOutput (" for type ");
    SerialOutput (Data->Type->TypeName);
    SerialOutput (" which requires ");
    Num2Str16bit (Alignment, NumStr);
    SerialOutput (NumStr);
    SerialOutput (" byte alignment\n");
  } else {
    SerialOutput ("InsufficientObjectSize\n");
  }

  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_type_mismatch_v1");
}

void __ubsan_handle_type_mismatch_v1_abort(UINTN *Data, UINTN Pointer) {
  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_type_mismatch_v1_abort");
}

struct shift_out_of_bounds_data {
  struct SourceLocation location;
  struct TypeDescriptor *lhs_type;
  struct TypeDescriptor *rhs_type;
};


void __ubsan_handle_shift_out_of_bounds(struct shift_out_of_bounds_data *Data, UINTN LHS, UINTN RHS) {
  CHAR8 NumStr[19];
  SerialOutput (Data->location.file_name);
  SerialOutput (", line:");
  Num2Str16bit (Data->location.line, NumStr);
  SerialOutput (NumStr);
  SerialOutput (", column:");
  Num2Str16bit (Data->location.column, NumStr);
  SerialOutput (NumStr);
  SerialOutput ("\n");

  SerialOutput ("LHS:");
  Num2Str64bit (LHS, NumStr);
  SerialOutput (NumStr);
  SerialOutput (" RHS:");
  Num2Str64bit (RHS, NumStr);
  SerialOutput (NumStr);
  SerialOutput ("\n");

  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_shift_out_of_bounds");
}

void __ubsan_handle_shift_out_of_bounds_abort(UINTN *Data, UINTN LHS, UINTN RHS) {
  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_shift_out_of_bounds_abort");
}

void __ubsan_handle_divrem_overflow(UINTN *Data, UINTN LHS, UINTN RHS) {
  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_divrem_overflow");
}

void __ubsan_handle_divrem_overflow_abort(UINTN *Data, UINTN LHS, UINTN RHS) {
  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_divrem_overflow_abort");
}

void __ubsan_handle_out_of_bounds(UINTN *Data, UINTN Index) {
  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_out_of_bounds");
}

void __ubsan_handle_out_of_bounds_abort(UINTN *Data, UINTN Index) {
  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_out_of_bounds_abort");
}

void __ubsan_handle_negate_overflow(UINTN *Data, UINTN OldVal) {
  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_negate_overflow");
}

void __ubsan_handle_negate_overflow_abort(UINTN *Data, UINTN OldVal) {
  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_negate_overflow_abort");
}

void __ubsan_handle_builtin_unreachable(UINTN *Data) {
  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_builtin_unreachable");
}

void __ubsan_handle_add_overflow(UINTN *Data, UINTN LHS, UINTN RHS) {
  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_add_overflow");
}

void __ubsan_handle_add_overflow_abort(UINTN *Data, UINTN LHS, UINTN RHS) {
  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_add_overflow_abort");
}

void __ubsan_handle_sub_overflow(UINTN *Data, UINTN LHS, UINTN RHS) {
  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_sub_overflow");
}

void __ubsan_handle_sub_overflow_abort(UINTN *Data, UINTN LHS, UINTN RHS) {
  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_sub_overflow_abort");
}

void __ubsan_handle_mul_overflow(UINTN *Data, UINTN LHS, UINTN RHS) {
  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_mul_overflow");
}

void __ubsan_handle_mul_overflow_abort(UINTN *Data, UINTN LHS, UINTN RHS) {
  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_mul_overflow_abort");
}

void __ubsan_handle_pointer_overflow(struct OverflowDescData *Data, UINTN Base, UINTN Result) {
  CHAR8 NumStr[19];
  SerialOutput (Data->Loc.file_name);
  SerialOutput (", line:");
  Num2Str16bit (Data->Loc.line, NumStr);
  SerialOutput (NumStr);
  SerialOutput (", column:");
  Num2Str16bit (Data->Loc.column, NumStr);
  SerialOutput (NumStr);
  SerialOutput (" ErrorType = ");
  if (Base == 0 || Result == 0) {
    //
    // The common case by far, and much the least alarming: an offset applied to a
    // null pointer, which UEFI code does routinely on a size-query pass where the
    // result is never dereferenced. Worth telling apart from a real wrap.
    //
    SerialOutput ("NullPointerArithmetic: offset applied to a null pointer base ");
  } else {
    SerialOutput ("PointerOverflow: pointer index expression overflowed base ");
  }

  Num2Str64bit (Base, NumStr);
  SerialOutput (NumStr);
  SerialOutput (" result ");
  Num2Str64bit (Result, NumStr);
  SerialOutput (NumStr);
  SerialOutput ("\n");
  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_pointer_overflow");
}

void __ubsan_handle_pointer_overflow_abort(struct OverflowDescData *Data, UINTN Base, UINTN Result) {
  CHAR8 NumStr[19];
  SerialOutput (Data->Loc.file_name);
  SerialOutput (", line:");
  Num2Str16bit (Data->Loc.line, NumStr);
  SerialOutput (NumStr);
  SerialOutput (", column:");
  Num2Str16bit (Data->Loc.column, NumStr);
  SerialOutput (NumStr);
  SerialOutput (" ErrorType = ");
  if (Base == 0 || Result == 0) {
    //
    // The common case by far, and much the least alarming: an offset applied to a
    // null pointer, which UEFI code does routinely on a size-query pass where the
    // result is never dereferenced. Worth telling apart from a real wrap.
    //
    SerialOutput ("NullPointerArithmetic: offset applied to a null pointer base ");
  } else {
    SerialOutput ("PointerOverflow: pointer index expression overflowed base ");
  }

  Num2Str64bit (Base, NumStr);
  SerialOutput (NumStr);
  SerialOutput (" result ");
  Num2Str64bit (Result, NumStr);
  SerialOutput (NumStr);
  SerialOutput ("\n");
  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_pointer_overflow_abort");
}

void __ubsan_handle_float_cast_overflow(UINTN *Data, UINTN From) {
  SANITIZER_CALLSTACK_DUMP("__ubsan_handle_float_cast_overflow");
}

//define internal void @asan.module_ctor() {
//  call void @__asan_init()
//  call void @__asan_version_mismatch_check_v8()
//  call void @__asan_register_globals(i64 ptrtoint ([1 x { i64, i64, i64, i64, i64, i64, i64, i64 }]* @0 to i64), i64 1)
//  ret void
//}



// UINTN Asan_heap_size_rounded(UINTN size) {
  // if (asan_is_deactivated || !asan_inited){
    // return size;
  // }
  // UINTN rz_size = ComputeRZSize(size);
  // UINTN rounded_size = RoundUpTo(size, SHADOW_GRANULARITY);
  // UINTN needed_size = rounded_size + rz_size;
  // return needed_size;
// }

void __sanitizer_cov_trace_pc(void)
{

}


//
// These symbols are provided in the GCC linker script.
//
extern void (*__preinit_array_start []) (int, char **, char **);
extern void (*__preinit_array_end []) (int, char **, char **);
extern void (*__init_array_start []) (int, char **, char **);
extern void (*__init_array_end []) (int, char **, char **);
extern void (*__fini_array_start []) (void);
extern void (*__fini_array_end []) (void);

RETURN_STATUS
EFIAPI
SetupAsanShadowMemory (
  VOID
  )
{
  EFI_HOB_GUID_TYPE     *GuidHob;
  ASAN_INFO             *AsanInfoPtr;

  GuidHob = GetFirstGuidHob (&gAsanInfoGuid);
  if (GuidHob == NULL) {
    asan_is_deactivated = TRUE;
    asan_inited = FALSE;
    mAsanShadowMemoryStart = 0;
    mAsanShadowMemorySize = 0;
    return RETURN_UNSUPPORTED;
  } 

  AsanInfoPtr = GET_GUID_HOB_DATA (GuidHob);
  mAsanInfo   = AsanInfoPtr;
  asan_inited = (AsanInfoPtr->AsanInited == 0)? FALSE: TRUE;;
  asan_is_deactivated = (AsanInfoPtr->AsanActivated == 0)? TRUE: FALSE;
  mAsanShadowMemoryStart = AsanInfoPtr->AsanShadowMemoryStart;
  mAsanShadowMemorySize = AsanInfoPtr->AsanShadowMemorySize;
  mAsanShadowMemoryEnd = mAsanShadowMemoryStart + mAsanShadowMemorySize -1 ;

  mShadowOffset = mAsanShadowMemoryStart;
  __asan_shadow_memory_dynamic_address = mAsanShadowMemoryStart;


  CHAR8 NumStr[19];
  SerialOutput ("asan_inited = ");
  Num2Str64bit ( asan_inited , NumStr); 
  SerialOutput (NumStr);
  SerialOutput ("\n");
  SerialOutput ("asan_is_deactivated = ");
  Num2Str64bit ( asan_is_deactivated , NumStr);
  SerialOutput (NumStr);
  SerialOutput ("\n");
  SerialOutput ("mAsanShadowMemoryStart = ");
  Num2Str64bit ( mAsanShadowMemoryStart , NumStr);
  SerialOutput (NumStr);
  SerialOutput ("\n");
  SerialOutput ("mAsanShadowMemorySize = ");
  Num2Str64bit ( mAsanShadowMemorySize , NumStr);
  SerialOutput (NumStr);
  SerialOutput ("\n");

  if (mAsanShadowMemorySize < 0x800000) { //8M shadow memory at least, map to 64M system memory
    asan_inited = FALSE;
    asan_is_deactivated = TRUE;
    SerialOutput ("mAsanShadowMemorySize is too small!\n");
    return RETURN_UNSUPPORTED;
  }

  return RETURN_SUCCESS;
}


//
// Kept, and deliberately empty. It existed to close the ReadyToBoot arming event, which
// no longer exists; AsanLib.inf still names a DESTRUCTOR and removing the declaration
// without the definition is a link error in every instrumented module.
//
RETURN_STATUS
EFIAPI
AsanLibDestructor (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  return RETURN_SUCCESS;
}


RETURN_STATUS
EFIAPI
AsanLibConstructor (
  IN EFI_HANDLE        ImageHandle,
  IN EFI_SYSTEM_TABLE  *SystemTable
  )
{
  EFI_STATUS                    Status;
  CHAR8                         NumStr[19];
  int                           size;
  SerialOutput ("AsanLibConstructor begin\n");
  SerialOutput ("Get hob of gAsanInfoGuid\n");

  if (AsanCtorFlag) {
    return RETURN_SUCCESS;//Status;
  } else {
    AsanCtorFlag = TRUE;
  }

  Status = SetupAsanShadowMemory();
  if (EFI_ERROR(Status)){
    return RETURN_SUCCESS;//Status;
  }

  size = __preinit_array_end - __preinit_array_start;
  SerialOutput ("AsanLibConstructor: preinit function pointers size = ");
  Num2Str64bit ( size , NumStr);
  SerialOutput (NumStr);
  SerialOutput ("\n");

  for (int i = 0; i < size; i++){
    (*__preinit_array_start [i]) (0, 0, 0);
  }

  size = __init_array_end - __init_array_start;
  SerialOutput ("AsanLibConstructor: init function pointers size = ");
  Num2Str64bit ( size , NumStr);
  SerialOutput (NumStr);
  SerialOutput ("\n");

  for (int i = 0; i < size; i++){
    (*__init_array_start [i]) (0, 0, 0);
  }

  SerialOutput ("AsanLibConstructor done\n");
  return RETURN_SUCCESS;
}

#if defined (__clang__)
#pragma clang attribute pop
#endif
