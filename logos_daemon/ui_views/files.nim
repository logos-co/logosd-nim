## The files the shell gives a view instance (DECISIONS G967 on;
## tier5-plans/basecamp-per-app-plan.md §2.3, "Files"): a descriptor the shell
## opened is checked once, when it arrives, and then only read at an offset, so
## the view host never holds a descriptor or a path, and a file replaced after
## the pick is not read. POSIX only: descriptors do not cross a Windows socket.

{.push raises: [], gcsafe.}

import results

export results

when defined(posix):
  import std/posix

  proc readableFileSize*(fd: cint): Result[uint64, string] =
    ## A regular file opened for reading, and its size now.
    var st: Stat
    if fstat(fd, st) != 0:
      return err("fstat: " & $strerror(errno))
    if not S_ISREG(st.st_mode):
      return err("not a regular file")
    let flags = fcntl(fd, F_GETFL)
    if flags < 0:
      return err("fcntl: " & $strerror(errno))
    if (flags and O_ACCMODE) != O_RDONLY:
      return err("not opened read-only")
    if st.st_size < 0:
      return err("a negative size")
    ok(uint64(st.st_size))

  proc readAt*(fd: cint, offset: uint64, length: int): Result[seq[byte], string] =
    ## Up to `length` bytes at `offset`; fewer only at the end of the file. The
    ## descriptor's own offset is not moved (pread).
    if offset > uint64(high(int64)) - uint64(length):
      return err("the offset and length are past any file")
    var buf = newSeq[byte](length)
    var got = 0
    while got < length:
      let n = pread(fd, addr buf[got], length - got, Off(int64(offset) + int64(got)))
      if n < 0:
        if errno == EINTR:
          continue
        return err("pread: " & $strerror(errno))
      if n == 0:
        break
      got += n
    buf.setLen(got)
    ok(buf)

{.pop.}
