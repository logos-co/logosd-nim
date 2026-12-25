# begin Nimble config (version 2)
--noNimblePath
when withDir(thisDir(), system.fileExists("nimble.paths")):
  include "nimble.paths"
# end Nimble config

# The daemon's sources sit at the repository's root (option (c)); core's and the SDK's are their
# installs' (nimble.paths).
switch("path", thisDir())

switch("styleCheck", "usages")
switch("styleCheck", "error")
switch("hint", "XDeclaredButNotUsed:off")

when defined(windows):
  # [IMPL; tools/ci/windows.ps1] Windows toolchain ships Nim + MinGW-w64 without nasm.
  switch("define", "BORINGSSL_USE_ASM=false")

# Sanitizer builds [IMPL]: -d:asan (AddressSanitizer with UndefinedBehaviorSanitizer),
# -d:tsan (ThreadSanitizer), -d:msan (MemorySanitizer, clang on Linux only). Nim's allocator
# gives way to malloc so the sanitizer sees every allocation, the first finding aborts, and
# frame pointers and debug info keep the reports readable.
when defined(asan) or defined(tsan) or defined(msan):
  # Under Nix flake overrides, an upstream checkout under nimbledeps/pkgs2/ carries
  # its own root config.nims that also compiles sanitizers.c and passes the sanitizer
  # flags when Nim builds a fixture inside it. Skip here when a closer config.nims
  # between thisDir() and projectDir() already configures sanitizers.c.
  var innerSanitizerConfig = false
  block:
    let root = thisDir()
    var dir = projectDir()
    while dir.len > root.len and dir != root:
      let cfg = dir & "/config.nims"
      if system.fileExists(cfg) and
          system.fileExists(dir & "/tests/support/sanitizers.c"):
        innerSanitizerConfig = true
        break
      var cut = dir.len - 1
      while cut > 0 and dir[cut] != '/' and dir[cut] != '\\':
        dec cut
      if cut <= 0:
        break
      dir = dir[0 ..< cut]
  if not innerSanitizerConfig:
    let sanitizer =
      if defined(asan):
        "-fsanitize=address,undefined"
      elif defined(tsan):
        "-fsanitize=thread"
      else:
        "-fsanitize=memory -fsanitize-memory-track-origins=2"
    let flags =
      sanitizer &
      " -fno-sanitize-recover=all -fno-omit-frame-pointer -fno-optimize-sibling-calls -O1"
    let kind =
      if defined(asan):
        "asan"
      elif defined(tsan):
        "tsan"
      else:
        "msan"
    # Objects built for another sanitizer or none are not reused. A `--nimcache` on the
    # command line (the test libraries' builds) wins, but `sanitizers.c` below is placed
    # here before it does, so the directory must exist either way.
    let cache = thisDir() & "/build/nimcache/" & projectName() & "_" & kind
    mkDir(cache)
    switch("nimcache", cache)
    switch("define", "useMalloc")
    switch("debugger", "native")
    # [IMPL] What costs time and finds nothing. Nim's own stack trace writes to memory at every
    # line, and the sanitizer checks each write; its reports have their frames from the frame
    # pointers and debug info (and all of them, with no last call turned into a jump).
    # Compressed, that debug info is whole, and the suites that pack a library into a dozen
    # packages no longer deflate all of it in instrumented code.
    switch("stackTrace", "off")
    switch("lineTrace", "off")
    when defined(linux):
      switch("passL", "-Wl,--compress-debug-sections=zlib")
    switch("compile", thisDir() & "/tests/support/sanitizers.c")
    switch("passC", flags)
    switch("passL", flags)
    when defined(msan):
      switch("cc", "clang")
      # MemorySanitizer cannot see what assembly writes: BoringSSL's portable C instead
      # (BLAKE3 too, in crypto/blake3.nim).
      switch("define", "BORINGSSL_USE_ASM=false")
    when defined(macosx):
      # The Xcode toolchain's runtimes match the OS; nixpkgs' clang 21 sanitizer runtimes
      # hang or crash at startup on macOS 27. A Nix shell's DEVELOPER_DIR points `xcrun`
      # and PATH its own xcrun, so the system one runs without it.
      let (appleClang, code) =
        gorgeEx("env -u DEVELOPER_DIR /usr/bin/xcrun --find clang")
      if code != 0:
        raise newException(
          OSError, "sanitizer builds on macOS need Xcode or its command line tools"
        )
      switch("cc", "clang")
      switch("clang.exe", appleClang)
      switch("clang.linkerexe", appleClang)
