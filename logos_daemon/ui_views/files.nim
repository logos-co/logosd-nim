## The files the shell gives a view instance (DECISIONS G967 on;
## tier5-plans/basecamp-per-app-plan.md §2.3, "Files"): a descriptor the shell
## opened is checked once, when it arrives, and then only read at an offset, so
## the view host never holds a descriptor or a path, and a file replaced after
## the pick is not read. POSIX only: descriptors do not cross a Windows socket.
##
## [G1051] A file to write is checked the same way, once: a new, empty,
## single-name regular file opened write-only, then only appended to at the
## instance's own position.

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

  proc writableFileCheck*(fd: cint): Result[void, string] =
    ## [G1051; Fable's F11 condition 2] A new file to append to: regular, of
    ## size 0, with one name (`st_nlink` 1, as an `O_EXCL` file has), opened
    ## exactly `O_WRONLY` (never `O_RDWR`, so the view host can never read
    ## through it). [Fable's W1] Its mode is not checked: who else may read
    ## it is the shell's rule, in its `open`, and a volume without modes (FAT,
    ## exFAT, most network mounts) shows group and other bits on every file.
    var st: Stat
    if fstat(fd, st) != 0:
      return err("fstat: " & $strerror(errno))
    if not S_ISREG(st.st_mode):
      return err("not a regular file")
    let flags = fcntl(fd, F_GETFL)
    if flags < 0:
      return err("fcntl: " & $strerror(errno))
    if (flags and O_ACCMODE) != O_WRONLY:
      return err("not opened write-only")
    if st.st_size != 0:
      return err("not empty")
    if st.st_nlink != 1:
      return err("a file with " & $st.st_nlink & " names, not one")
    ok()

  proc appendAt*(
      fd: cint, offset: uint64, data: openArray[byte]
  ): tuple[written: int, error: string] =
    ## [G1051] `data` written at `offset` by `pwrite`, looping over short
    ## writes; the descriptor's own (shared) offset is not used. `written` is
    ## what landed: all of `data`, unless `error` says why not.
    if offset > uint64(high(int64)) - uint64(data.len):
      return (0, "the offset and length are past any file")
    var done = 0
    while done < data.len:
      let n = pwrite(
        fd, unsafeAddr data[done], data.len - done, Off(int64(offset) + int64(done))
      )
      if n < 0:
        if errno == EINTR:
          continue
        return (done, "pwrite: " & $strerror(errno))
      if n == 0:
        return (done, "pwrite wrote nothing")
      done += n
    (done, "")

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
