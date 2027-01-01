/*
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

package io.github.beakthoven.TrickyStoreOSS.interceptors

import java.io.File
import java.nio.file.Files
import java.util.concurrent.TimeUnit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue

/**
 * A process as /proc shows it. [comm] and [argv] are what a process can give itself; [uid] and [exe] are not.
 * [inode] is the file it runs, for tools that compare files. [gone]: it ends between being listed and being looked at.
 */
internal data class Proc(
    val pid: Int, val uid: Int, val comm: String, val argv: List<String>, val exe: String, val inode: Int = 1, val gone: Boolean = false,
)

/** How the injection command ended, and the arguments the injector was called with when it accepted them. */
internal class InjectionResult(val exit: Int?, val injected: List<String>?, val calls: List<String>, val output: String) {
    override fun toString() = "exit $exit, injector called with $calls, output: $output"
}

/**
 * Runs the real injection command of an interceptor over a made-up table of processes. /proc in the command is a
 * made-up folder, and the tools that look at processes are stand-ins that answer from the table as toybox of
 * Android 10 does (lib/lib.c names_to_pid, toys/posix/ps.c, toys/other/readlink.c and stat.c at
 * https://android.googlesource.com/platform/external/toybox/+/refs/tags/android-10.0.0_r1/). The other commands on
 * the PATH are those toybox has on Android 10. ./inject is a stand-in with the argument checks of inject's main().
 */
internal class InjectionBench(private val interceptor: BaseKeystoreInterceptor) {
    val name: String = if (interceptor === Keystore2Interceptor) "keystore2" else "keystore"
    private val work: File = Files.createTempDirectory("tsoss-inject").toFile()

    val command: String =
        BaseKeystoreInterceptor::class.java.getDeclaredMethod("getInjectionCommand").apply { isAccessible = true }.invoke(interceptor) as String

    /** The key store service as init starts it. */
    fun keystore(pid: Int = 412, inode: Int = 1) =
        Proc(pid, 1017, name, listOf("/system/bin/$name", "/data/misc/keystore"), "/system/bin/$name", inode)

    /** Processes that are there on every phone. */
    private val always = listOf(
        Proc(1, 0, "init", listOf("/system/bin/init", "second_stage"), "/system/bin/init", 2),
        Proc(2, 0, "kthreadd", emptyList(), ""),
        Proc(399, 1000, "servicemanager", listOf("/system/bin/servicemanager"), "/system/bin/servicemanager", 3),
        Proc(430, 1076, "credstore", listOf("/system/bin/credstore", "/data/misc/credstore"), "/system/bin/credstore", 4),
        Proc(900, 1000, "system_server", listOf("system_server"), "/system/bin/app_process64", 5),
        Proc(5120, 10_120, "ple.keystoreapp", listOf("com.example.keystoreapp"), "/system/bin/app_process64", 5),
    )

    fun close() = work.deleteRecursively().let {}

    /** [processes] beside those of every phone; [fileInode]: the file that is at /system/bin/keystore* now. */
    fun run(processes: List<Proc>, fileInode: Int = 1): InjectionResult {
        work.listFiles()!!.forEach { it.deleteRecursively() }
        val all = (always + processes).sortedBy { it.pid }
        val proc = File(work, "proc").apply { mkdir() }
        for (p in all.filter { !it.gone }) writeProc(File(proc, "${p.pid}"), p)
        File(proc, "meminfo").writeText("MemTotal: 1 kB\n")
        fun shown(text: String) = text.map { if (it < ' ') '?' else it }.joinToString("") // as ps and pgrep show it
        File(work, "table").writeText(
            all.joinToString("") { p ->
                val argv = p.argv.map(::shown)
                listOf(p.pid, p.uid, userName(p.uid), shown(p.comm), argv.firstOrNull().orEmpty(), argv.drop(1).joinToString(" "), p.exe, p.inode, if (p.gone) "gone" else "here")
                    .joinToString("|") + "\n"
            }
        )
        File(work, "files").writeText("/system/bin/$name|$fileInode\n/system/bin/init|2\n/system/bin/app_process64|5\n")
        val hostPath = System.getenv("PATH") ?: "/usr/bin:/bin"
        fun hostTool(tool: String) = hostPath.split(':').map { File(it, tool) }.firstOrNull { it.canExecute() }
        val tools = File(work, "tools").apply { mkdir() }
        for (tool in listOf("pidof", "pgrep", "ps", "readlink", "stat")) {
            script(File(tools, tool), TOOLS.replace('§', '$').replace("@PATH@", hostPath).replace("@WORK@", work.path))
        }
        for (tool in TOYBOX) hostTool(tool)?.let { Files.createSymbolicLink(File(tools, tool).toPath(), it.toPath()) }
        val module = File(work, "module").apply { mkdir() }
        script(File(module, "inject"), INJECT)
        File(module, "libTrickyStoreOSS.so").writeText("library")
        // a command may use a script that comes with the module; the tests run in app/ or in the top folder
        listOf("../module", "module").map(::File).firstOrNull { File(it, "service.sh").isFile }?.listFiles()!!
            .filter { it.isFile && it.extension in listOf("", "sh") }
            .forEach { script(File(module, it.name), pointed(it.readText())) }
        val output = File(work, "output")
        // Android's shell is mksh
        val shell = hostTool("mksh")?.path ?: "sh"
        val process = ProcessBuilder(shell, "-c", pointed(command)).directory(module).redirectErrorStream(true).redirectOutput(output)
            .apply { environment().run { clear(); put("PATH", tools.path) } }.start()
        process.outputStream.close()
        val ended = process.waitFor(15, TimeUnit.SECONDS)
        if (!ended) process.destroyForcibly()
        return InjectionResult(
            if (ended) process.exitValue() else null,
            File(module, "injected").takeIf { it.isFile }?.readLines(),
            File(module, "calls").takeIf { it.isFile }?.readLines().orEmpty(),
            output.readText().trim(),
        )
    }

    private fun pointed(text: String) = text.replace(Regex("(?<![A-Za-z0-9_.}])/proc(?![A-Za-z0-9_])"), "${work.path}/proc")

    private fun writeProc(dir: File, p: Proc) {
        dir.mkdir()
        val comm = p.comm.take(15)
        File(dir, "comm").writeText("$comm\n")
        File(dir, "cmdline").writeText(p.argv.joinToString("") { "$it\u0000" })
        File(dir, "stat").writeText("${p.pid} ($comm) S 1 ${p.pid} ${p.pid} 0 -1 4194560" + " 0".repeat(43) + "\n")
        val ids = List(4) { "${p.uid}" }.joinToString("\t")
        File(dir, "status").writeText("Name:\t${comm.replace("\n", "\\n")}\nUmask:\t0077\nState:\tS (sleeping)\nTgid:\t${p.pid}\nPid:\t${p.pid}\nPPid:\t1\nTracerPid:\t0\nUid:\t$ids\nGid:\t$ids\n")
        if (p.exe.isNotEmpty()) Files.createSymbolicLink(File(dir, "exe").toPath(), File(p.exe).toPath())
    }

    private fun script(file: File, text: String) {
        file.writeText(text)
        file.setExecutable(true)
    }

    private fun userName(uid: Int): String = when {
        uid == 0 -> "root"
        uid == 1000 -> "system"
        uid == 1017 -> "keystore"
        uid == 1076 -> "credstore"
        uid % 100_000 >= 99_000 -> "u${uid / 100_000}_i${uid % 100_000 - 99_000}"
        uid >= 10_000 -> "u${uid / 100_000}_a${uid % 100_000 - 10_000}"
        else -> "$uid"
    }

    private companion object {
        /** Further commands of toybox on Android 10 (and its grep) that read what they are given. */
        val TOYBOX = listOf("grep", "egrep", "fgrep", "cat", "cut", "echo", "expr", "false", "head", "printf", "sed", "sleep", "sort", "tail", "tr", "true", "uniq", "wc", "xargs", "basename", "dirname")

        /** main() of inject: pid, library and entry are checked, more arguments are not looked at. */
        val INJECT = """
            #!/bin/sh
            printf '%s\n' "$*" >> calls
            if [ $# -lt 3 ]; then echo "Usage: ./inject <pid> <lib_path> <entry_name>" >&2; exit 1; fi
            case $1 in ''|*[!0-9]*|0*) echo "Error: Invalid PID '$1'" >&2; exit 1 ;; esac
            if [ ! -r "$2" ]; then echo "Error: Failed to resolve library path '$2'" >&2; exit 1; fi
            if [ -z "$3" ]; then echo "Error: Entry name cannot be empty" >&2; exit 1; fi
            printf '%s\n' "$1" "$2" "$3" > injected
        """.trimIndent() + "\n"

        /** The stand-ins, one script that acts by its name; § is the shell's dollar sign, which Kotlin would take for its own. */
        val TOOLS = """
            #!/bin/sh
            # one process a line: pid|uid|user|comm|argv[0]|other arguments|exe|inode of exe|here or gone
            PATH='@PATH@'
            T='@WORK@/table'
            self=§{0##*/}
            unsupported() { echo "stand-in for toybox §self: not supported: §*" >&2; exit 99; }
            file_inode() { sed -n "s#^§1|##p" '@WORK@/files'; }
            # line of the process a path below /proc belongs to, and the rest of the path
            find_process() {
              rest=§{1#'@WORK@/proc/'}
              [ "§rest" != "§1" ] || return 1
              id=§{rest%%/*}
              rest=§{rest#"§id"}; rest=§{rest#/}
              line=§(grep "^§id|.*|here§" "§T") || return 2
              IFS='|' read -r pid uid user comm argv0 args exe ino state <<L
            §line
            L
            }
            user_ids() {
              for u in §(printf '%s' "§1" | tr , ' '); do
                case §u in
                  *[!0-9]*) n=§(grep "^[0-9]*|[0-9]*|§u|" "§T" | head -n 1 | cut -d '|' -f 2)
                    [ "§u" != keystore ] || n=1017
                    [ -n "§n" ] || { echo "§self: bad -u '§u'" >&2; exit 1; }
                    printf '%s,' "§n" ;;
                  *) printf '%s,' "§u" ;;
                esac
              done
            }
            case §self in
            pidof)
              single= omit=, out=
              while getopts so: o; do
                case §o in s) single=1 ;; o) omit=§omit§OPTARG, ;; *) exit 1 ;; esac
              done
              shift §((OPTIND - 1))
              while IFS='|' read -r pid uid user comm argv0 args exe ino state; do
                for n in "§@"; do
                  base=§{n##*/} hit=
                  first=§{args%% *}
                  if [ "§base" = "§n" ] && [ §{#base} -le 14 ] && [ "§comm" = "§base" ]; then hit=1
                  elif [ "§base" != "§n" ] && want=§(file_inode "§n") && [ -n "§want" ]; then
                    [ "§want" != "§ino" ] || [ -z "§exe" ] || hit=1
                  elif [ -n "§argv0" ] && [ "§base" = "§{argv0##*/}" ]; then hit=1
                  elif [ "§base" != "§n" ] && [ "§base" = "§{first##*/}" ]; then hit=1
                  fi
                  [ -n "§hit" ] || continue
                  case §omit in *",§pid,"*) continue ;; esac
                  out="§out§{out:+ }§pid"
                  [ -z "§single" ] || break
                done
              done < "§T"
              [ -n "§out" ] || exit 1
              printf '%s\n' "§out" ;;
            pgrep)
              full= whole= list= newest= oldest= count= invert= users= separator=
              while getopts flxnocvd:u:U: o; do
                case §o in
                  f) full=1 ;; l) list=1 ;; x) whole=x ;; n) newest=1 ;; o) oldest=1 ;; c) count=1 ;; v) invert=1 ;;
                  d) separator=§OPTARG ;; u|U) users=§users§(user_ids "§OPTARG") || exit 1 ;; *) unsupported "§*" ;;
                esac
              done
              shift §((OPTIND - 1))
              [ -z "§invert§separator" ] || unsupported "-v and -d"
              if [ §# -eq 0 ]; then
                [ -n "§users" ] && [ -z "§full§whole" ] || { echo "pgrep: No PATTERN" >&2; exit 1; }
              fi
              found= number=0
              while IFS='|' read -r pid uid user comm argv0 args exe ino state; do
                if [ -n "§users" ]; then case ,§users in *",§uid,"*) ;; *) continue ;; esac; fi
                name=§comm
                [ -z "§full" ] || name=§argv0§{args:+ }§args
                if [ §# -gt 0 ]; then
                  hit=
                  for p in "§@"; do printf '%s\n' "§name" | grep -Eq§whole -e "§p" && hit=1; done
                  [ -n "§hit" ] || continue
                fi
                number=§((number + 1))
                [ -z "§list" ] || pid="§pid §name"
                if [ -n "§newest" ]; then found=§pid
                elif [ -n "§oldest" ]; then found=§{found:-§pid}
                elif [ -z "§count" ]; then printf '%s\n' "§pid"
                fi
              done < "§T"
              [ -z "§count" ] || printf '%s\n' "§number"
              [ -z "§found" ] || printf '%s\n' "§found"
              [ "§number" -gt 0 ] ;;
            ps)
              users= pids= fields= ofields=
              while getopts AefnwZlTaMdo:p:u:U:O:k: o; do
                case §o in
                  A|e|n|w) ;; f) fields=USER=UID,PID,PPID,C,STIME,TTY,TIME,ARGS=CMD ;;
                  o) fields=§{ofields:+§ofields,}§OPTARG; ofields=§fields ;;
                  p) pids=§pids,§OPTARG, ;; u|U) users=§users§(user_ids "§OPTARG") || exit 1 ;;
                  *) unsupported "-§o" ;;
                esac
              done
              shift §((OPTIND - 1))
              for p in "§@"; do pids=§pids,§p,; done
              [ -z "§ofields" ] || fields=§ofields
              [ -n "§fields" ] || fields=USER,PID,PPID,VSIZE,RSS,WCHAN:10,ADDR:10,S,NAME
              fields=§(printf '%s' "§fields" | tr , ' ')
              show() { # one line: the header for "head", else the process that was read
                text=
                for f in §fields; do
                  case §f in *=*) title=§{f#*=} titled=1 ;; *) title= titled= ;; esac
                  f=§{f%%=*}
                  size=§{f#*:}
                  [ "§size" != "§f" ] || size=
                  f=§(printf '%s' "§{f%%:*}" | tr a-z A-Z)
                  case §f in
                    PID) v=§pid w=5 ;; PPID) v=1 w=5 ;; UID) v=§uid w=5 ;; RUID) v=§uid w=4 ;; GID) v=§uid w=8 ;;
                    USER|UNAME) v=§user w=-12 ;; RUSER) v=§user w=-8 ;;
                    NAME) v=§{argv0##*/} w=-27 ;; COMM) v=§{exe##*/} w=-27 ;; COMMAND) v=§exe w=-27 ;;
                    CMDLINE) v=§argv0§{args:+ }§args w=-27 ;; ARGS) v=§{argv0##*/}§{args:+ }§args w=-27 ;;
                    CMD) v=§comm w=-15 ;; S) v=S w=-1 ;; C) v=0 w=1 ;; STIME) v=00:00 w=5 ;; TTY) v='?' w=-8 ;;
                    TIME) v=00:00:00 w=8 ;; VSZ|VSIZE) v=10000 w=7 ;; RSS) v=1000 w=6 ;; WCHAN) v=0 w=-6 ;; ADDR) v=0 w=12 ;;
                    *) unsupported "-o §f" ;;
                  esac
                  case §f in
                    COMM|COMMAND) v=§{v:-§pid} ;; # what toybox shows for a kernel thread
                    NAME|CMDLINE|ARGS|CMD) v=§{v:-"[§comm]"} ;;
                  esac
                  if [ "§1" = head ]; then
                    case §f in UNAME) f=USER ;; VSIZE) f=VSZ ;; esac
                    v=§f
                    [ -z "§titled" ] || v=§title
                  fi
                  if [ -n "§size" ]; then case §w in -*) w=-§size ;; *) w=§size ;; esac; fi
                  text="§text§(printf "%§{w}s" "§v"; echo .)"
                  text="§{text%.} "
                  last=§w
                done
                text=§{text% }
                if [ "§1" != head ]; then case §last in -*) text=§{text%"§{text##*[! ]}"} ;; esac; fi
                printf '%s\n' "§text"
              }
              show head
              while IFS='|' read -r pid uid user comm argv0 args exe ino state; do
                if [ -n "§users§pids" ]; then
                  case ,§users in *",§uid,"*) ;; *) case §pids in *",§pid,"*) ;; *) continue ;; esac ;; esac
                fi # without -A it is the processes of the caller's terminal: the daemon has none, as all of these
                show
              done < "§T" ;;
            readlink)
              canonical= newline='\n' quiet=
              while getopts efmnq o; do
                case §o in e|f|m) canonical=1 ;; n) newline= ;; q) quiet=1 ;; *) exit 1 ;; esac
              done
              shift §((OPTIND - 1))
              if find_process "§1" && [ "§rest" = exe ] && [ -n "§exe" ]; then link=§exe
              elif [ -n "§canonical" ] && [ -n "§(file_inode "§1")" ]; then link=§1
              else exit 1
              fi
              [ -n "§quiet" ] || printf "%s§newline" "§link" ;;
            stat)
              format= follow=
              while getopts c:fLt o; do
                case §o in c) format=§OPTARG ;; L) follow=1 ;; *) unsupported "-§o" ;; esac
              done
              shift §((OPTIND - 1))
              [ -n "§format" ] || unsupported "no -c"
              status=0
              for f in "§@"; do
                i=§(file_inode "§f") u=0 name=root
                if [ -z "§i" ]; then
                  if ! find_process "§f"; then echo "stat: '§f': No such file or directory" >&2; status=1; continue; fi
                  i=9§pid u=§uid name=§user
                  if [ "§rest" = exe ] && [ -n "§follow" ]; then i=§ino u=0 name=root; fi
                fi
                text=§(printf '%s' "§format" | sed -e "s/%u/§u/g" -e "s/%U/§name/g" -e "s/%i/§i/g" -e "s/%[dD]/5/g" -e "s#%n#§f#g")
                case §text in *%*) unsupported "-c §format" ;; esac
                printf '%s\n' "§text"
              done
              exit §status ;;
            esac
        """.trimIndent() + "\n"
    }
}

internal fun withBothKeystores(body: InjectionBench.() -> Unit) {
    for (interceptor in listOf(Keystore2Interceptor, KeystoreInterceptor)) {
        val bench = InjectionBench(interceptor)
        try {
            bench.body()
        } finally {
            bench.close()
        }
    }
}

internal fun InjectionBench.assertInjected(what: String, pid: Int, result: InjectionResult) {
    val where = "$name, $what: $result"
    assertEquals(where, 0, result.exit)
    assertNotNull(where, result.injected)
    assertEquals("$name, $what: the process that was taken", "$pid", result.injected!![0])
    assertEquals(where, "libTrickyStoreOSS.so", result.injected[1].substringAfterLast('/'))
    assertEquals(where, "entry", result.injected[2])
}

internal fun InjectionBench.assertNoneFound(what: String, result: InjectionResult) {
    val where = "$name, $what: $result"
    assertNull("$where: injected", result.injected)
    assertNotNull("$where: did not end", result.exit)
    assertNotEquals(where, 0, result.exit)
    assertTrue("$where: nothing is said", result.output.isNotEmpty())
}
