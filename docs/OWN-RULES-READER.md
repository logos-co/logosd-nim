# `own-rules-reader`

A small program that reads a person's own rules for a Runtime, for a caller that is not written in Nim.
A caller in Nim imports `logos_daemon/ownrules` in its place, as `lcn-node` does for its `config/own-changes`.

It says for each line what it names and which `logosctl` words it gives, and turns a rule of a policy into a
line. The names and contracts come from the caller, as a table. It runs no program and opens no session. It knows
nothing of the caller's paths, or of packages that come and go: which fault stops something is the caller's to decide.

## Building it

`packages.<system>.own-rules-reader` of this repository's flake, and `bin/own-rules-reader.exe` in the Windows tree
(`daemon-windows-ucrt`).

- **Take it and `logosctl` from the same logosd.** What it gives are that `logosctl`'s words. When `logosctl` gets an option or
  a flag of a rule that the reader does not know, the build ends: it has to be put into a list in
  [ownrules.nim](../logos_daemon/ownrules.nim) first.
- [test_own_rules_reader.nim](../tests/test_own_rules_reader.nim) runs the cases of `own_rules_cases.json`. `LCN_OWN_RULES_READER` and
  `LCN_LOGOSCTL` may name built programs, for a package that ships both.
- Systems: Linux, macOS and Windows.

## Form

`own-rules-reader CALL`: one JSON object on stdin, one on stdout, in one line, UTF-8. `"form": 1` in both. Every
field below is always there, `null` where there is nothing. A field that the reader does not know is an error.
Hex is lower case in what it gives.

| Exit code | Meaning | stdout |
|---|---|---|
| 0 | there is an answer. **Faults of lines are an answer** | the answer |
| 2 | the call or its table is wrong | `{"form":1,"error":"…"}` |
| 3 | the file cannot be used: its rights, its owner, a link, its folder, its size, a control character, UTF-16 or anything else that is not UTF-8 | the same |
| 4 | `add`: the file is another than the one that was read. Nothing is written | the same |
| other | a failure | nothing to rely on |

`error` is for people. stderr is empty, except for a failure.

**Limits:** 4 MiB of input, 1 MiB for the file, 256 contracts.

### The table

```json
{
  "instances": [{"base": "intents", "module": "intents_module", "present": "intents_g2"}],
  "others": [{"instance": "package_manager", "module": "logos_package_manager"}],
  "unlasting": [{"instance": "m-3f0a-7", "module": "chat_ui_backend"}],
  "modules": [{"module": "chat_ui_backend", "package": "logos-chat-ui", "signers": ["…96 hex digits…"]}],
  "contracts": [{"name": "intents_module", "version": "", "root": "…", "file": "/…/x.lcnbd", "interfaces": [], "names": null}]
}
```

- `instances`: a line may say `base`, or any generation up to `present` (`intents`, `intents_g2`). It means `present`.
- `others`: instances with one name for good. Those that every logosd has are known without being named here.
- `unlasting`: instances whose name goes with an installation. A line that has one is at fault, except a deny.
- `modules`: the modules of installed packages, with the publisher's keys. Two packages can have a module of the same name:
  one entry for each. What a selector says (`--subject-module`, `--subject-package`, `--subject-signer`) has to fit one
  entry together.
- `contracts`: a module's contract has the module's name. The versions of one name follow each other, the current one
  first. Each has a `file` or `names`, which the call `contracts` gives. With `names` alone the commands have roots.
  A `root` that the file does not have is exit 2. `interfaces` are the files that belong to a `.cddl`.
- A name has no blank, comma, colon or `=`, and does not begin with `-` or `@`: no line could hold it.

`caller` is what the messages call the caller, for example `"My Launcher"`: "My Launcher has no module …".

### `contracts`

In: `form`, `contracts` as above without `names`. Out: the same list with `root` and `names`:
`{"methods": {"send": "…"}, "events": {}, "in_interface": {"…root of a method…": "…root of its interface…"}}`. An empty
text stands where two documents declare the name.

### `read`

In: `form`, `caller`, `file` (an absolute path), `add`, `table`, `settings`.

- The file is UTF-8. A byte order mark at its very beginning is passed over; `digest` counts it, and `add` keeps it. UTF-16, which
  Windows PowerShell 5 writes with `>` and `>>`, is exit 3, and `error` says so.
- `add`: what the caller is about to `add`, read as if it stood in the file; else `null`. Where there is no file
  yet, `number` counts without the first text that `add` puts before it.
- `settings`: whether the file takes `daemon config module-config` too. `commands` then has values, which can be
  secret: see "What is never shown" before you turn it on.

Out: `form`, `digest` (SHA-256 of the file, `null` when there is none), and `lines`:

| Field | |
|---|---|
| `number`, `taken` | where it stands; `taken`: in a block that a caller added |
| `key` | a digest to find the line again, in each version of the reader. Lines that differ only in the order of options or of a list, or in `=` for a blank, have the same. `null` for a line that is not a rule alone: such a line can hold a secret, and the digest of a short one can be guessed |
| `shown` | the line as it may be shown. Of a kept rule: what its bytes say, never the comment above it |
| `kind` | `allow`, `deny`, `issue`, `revoke`, `inspect`; `null` for a setting and for a line that cannot be read |
| `commands` | what `logosctl` gets, without `--file`; empty when there is a fault. Several for a deny on a contract with several versions |
| `kept` | the rule of a `kept-rule` line, in hex |
| `names` | what the line names of `modules` and of `contracts`, also with a fault: `at` is `subject`, `provider`, `target`, `recipient` or `contract`, and one of `module`, `package`, `signer` and `contract` is there. An instance of `unlasting` is given as its module |
| `fixed` | what the line cannot follow. `contract`: it has a contract's root, so it holds for one version. `instance`: it has the name of an instance that does not last. Empty for a line with names alone |
| `renamed` | instances as typed, with the present name |
| `notes` | for people |
| `faults` | `class`, `what`, `text` |

**Classes of a fault.** `form`: wrong with every table. `unknown`: wrong with this table; `what` is the name. `instance`:
`what` is a name of `unlasting`. A caller decides by the class. For example, a line that has applied before and names
something that is gone need not stop a start.

**A deny may outlast what it names.** For a deny alone, these two are a note and no fault:
- a contract by its root, `--contract=<64 hex> --method=<64 hex>`, whether the table has it or not. All of its methods and
  events are roots then. If the table has the contract, they have to be in it, and the note has the name to write instead;
- an instance of `unlasting` by its name.

A line without a fault can still be refused by `logosctl`, for example when it has no `--action`.

### `lines`

In: `form`, `caller`, `table`, `rules`: each one rule of a policy, in hex, with one scope at most. Out: `rules`, each with
`line`, `commands` and `fixed`, or with `why` there is none. A deny on a contract that the table lacks gets a line with roots.
What no option says is not seen here: **run the commands and compare the rule.**

### `add`

In: `form`, `caller`, `file`, `digest` (what `read` gave), `head`, `add`, `table`. Out: the new `digest`.

```json
{"head": ["My own rules for this Runtime.", "One command in each line."],
 "add": [{"comment": ["taken over by My Launcher, 2026-12-26 18:00 UTC:"], "lines": ["policy add-rule --kind deny …"]},
         {"comment": ["This one holds for the version of Chat that you had:"], "lines": ["kept-rule a364…"]}]}
```

- `head` is for a new file. `add` becomes one block, which an empty line ends. Its first comment begins with `taken over by `.
- **The reader writes the `#` before each comment.** A text with a line break or another control character is exit 2. So a
  name that a caller puts into a comment stays there.
- **Only a deny can be added,** as a rule or as a kept one, and only a line without a fault: exit 2, with the place of
  the line. `read` gives the same as a fault of the line. So nothing that is added here can allow anything.
- The file is replaced as a whole. It has the rights 0600, on Windows those that its folder gives.

## Who can change the file

The file gives rights, so `read` and `add` take it only when nobody else can write to it. They look at its folder first, before
each read and each write: whoever may add a file there could be first with the new one. What they refuse is exit 3.
`error` has the command that cures it; for a folder above there is none, and it has the reason alone. The reader itself
changes no rights.

| | Linux and macOS | Windows |
|---|---|---|
| the folder | no link, this account's, nobody else writes to it | no link or junction; this account's; nobody else has a right on it or on what is made in it |
| above the folder, where there is a file to read or to write | not looked at | a drive of this computer that keeps rights, as NTFS does; no link or junction; no folder that anybody else can change |
| the file | regular, no link, this account's, rights 0600 | regular, no link, this account's, no right for anybody else, not even to read |

**On Windows "anybody else" is whoever is not this account, SYSTEM, Administrators or TrustedInstaller.** A folder below the user's
profile passes as Windows makes it, and so does each file that a program makes in it: a person needs no command. A
caller that makes the folder elsewhere makes it below folders that nobody else can change, and gives it such a list itself:
`icacls DIR /inheritance:r /grant:r "*SID:(OI)(CI)F"`, where SID is the account's number.

**A profile on a second drive.** Windows formats such a drive so that every signed-in user may change what is made on it, and a
folder `D:\Users` that somebody made there inherits that. Others could put another folder in the place of the profile, so the file
is refused, and the message names `D:\Users`. An administrator cures it once, in PowerShell:

1. Look at each profile in it: `icacls D:\Users\NAME`. Its user has to be in the list with `(F)` and without `(I)`, as Windows makes
   it. In a profile that was copied by hand that is often not so, and step 2 would take it from its user. Give it a list first:
   `icacls D:\Users\NAME /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "NAME:(OI)(CI)F"`
2. Close the folder: `icacls D:\Users /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:RX"`

The numbers are SYSTEM, Administrators and Users. Users may then look into `D:\Users`, as into `C:\Users`, and change nothing there.
The root of the drive needs no change.

**A junction above the folder is refused, also a person's own,** since the owner and the list are asked by the path. The message
names the junction and the real folder, which a caller can use in its place. Without a file nothing above the folder is looked at:
somebody whose profile is on another drive by a junction, and who never wrote a rule, starts as before. The other side of that:
whoever can change a folder above can also make the file vanish. `read` then answers as without one, and the person's denies
are not in force for a start that asked in that moment. In such a place every read that finds the file is refused, so
nobody has rules there that work.

A file keeps its list when it is moved, so one that comes from a shared folder is refused. The message says to look at
what it says, and then to run `icacls FILE /reset`, which gives it the folder's list.

## A kept rule

`kept-rule HEX` holds one whole deny rule, for a rule that no option of `logosctl` can say. HEX is the rule as it stands in
`policy.rules`, in lower case: one scope at most, the same bytes when it is encoded again, and 64 KiB at most. It gives no
command. `kind`, `names`, `fixed` and `shown` come from the bytes. What the table lacks is no fault of it: its only class
is `form`. Whether logosd takes the rule is not checked here (`logosctl daemon config check` does).

`lcn-node` takes neither this line nor a contract's root.

## What is never shown

Neither on stdout nor on stderr: a value from a line that is not a rule alone; the text of a file that fails its checks;
a word that nothing reads, which is named by its place.

**One exception: with `settings`, the `commands` of a settings line have its value.** Do not run such a command: each user
of the machine can read the arguments of a program that runs. `lcn-node` sets the value on a copy of the configuration
that is its own (0600), with logosd's function `encodeInlineModuleConfig`, and has `logosctl daemon config check @FILE`
check the whole. A caller that cannot do the same leaves `settings` false.
