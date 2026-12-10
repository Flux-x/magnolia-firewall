#pragma once
// Process execution helper.
//
// Design goals (see audit item 26):
//  - no shell, ever
//  - only an explicit set of absolute-path binaries may be executed
//  - inherited descriptors are close-on-exec
//  - a hung child cannot wedge the caller (bounded wait, then SIGKILL)
//  - stdout/stderr are captured separately and drained concurrently so a
//    child writing more than a pipe buffer cannot deadlock us on stdin writes
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstdint>
#include <cstdlib>
#include <cstring>
#include <string>
#include <utility>
#include <vector>

extern char** environ;

namespace femboifw {

namespace proc_detail {

// Trusted directories an allowlisted binary may live in.
inline bool is_trusted_dir(const std::string& dir) {
    static const char* kDirs[] = {
        "/usr/sbin", "/usr/bin", "/sbin", "/bin",
        "/usr/local/sbin", "/usr/local/bin",
    };
    for (const char* d : kDirs) {
        if (dir == d) return true;
    }
    return false;
}

// Allowlisted executable basenames.
inline bool is_allowed_name(const std::string& base) {
    static const char* kAllowed[] = {
        "nft", "ip", "bpftool", "systemctl",
        "femboi-firewall", "femboi-firewall-xdp",
    };
    for (const char* a : kAllowed) {
        if (base == a) return true;
    }
    return false;
}

// Resolve argv[0] to an absolute, trusted path. Rejects things like
// "/tmp/nft" and bare names that resolve outside the trusted directories.
inline std::string resolve_binary(const std::string& arg0) {
    std::string candidate;
    if (arg0.find('/') != std::string::npos) {
        candidate = arg0;
    } else {
        static const char* kDirs[] = {
            "/usr/sbin", "/usr/bin", "/sbin", "/bin",
            "/usr/local/sbin", "/usr/local/bin",
        };
        for (const char* d : kDirs) {
            const std::string p = std::string(d) + "/" + arg0;
            if (access(p.c_str(), X_OK) == 0) {
                candidate = p;
                break;
            }
        }
        if (candidate.empty()) return {};
    }

    char resolved[4096];
    if (realpath(candidate.c_str(), resolved) == nullptr) return {};

    const std::string full = resolved;
    const size_t slash = full.find_last_of('/');
    const std::string dir = slash == std::string::npos ? std::string() : full.substr(0, slash);
    const std::string base = slash == std::string::npos ? full : full.substr(slash + 1);
    if (!is_allowed_name(base) || !is_trusted_dir(dir)) return {};
    return full;
}

// Minimal, predictable environment for spawned tools.
inline char** minimal_env() {
    static char* kEnv[] = {
        const_cast<char*>("PATH=/usr/sbin:/usr/bin:/sbin:/bin"),
        const_cast<char*>("LC_ALL=C"),
        nullptr,
    };
    return kEnv;
}

inline uint64_t mono_ms() {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000ull + (uint64_t)ts.tv_nsec / 1000000ull;
}

} // namespace proc_detail

// Check allowlisted executable name (kept for callers that only need the
// cheap name test; run_argv enforces the full path check).
inline bool is_allowed_binary(const std::string& arg0) {
    const size_t slash = arg0.find_last_of('/');
    const std::string base = slash == std::string::npos ? arg0 : arg0.substr(slash + 1);
    return proc_detail::is_allowed_name(base);
}

/**
 * @brief Executes an external binary safely without invoking an intermediate shell.
 *
 * This function handles subprocess execution with security guarantees:
 * - Binary paths are strictly checked against a compile-time allowlist.
 * - All pipes are created with O_CLOEXEC to prevent descriptor leaks into children.
 * - posix_spawn is utilized instead of traditional fork/exec to avoid memory footprint spikes.
 * - Standard input is streamed to the child, and standard output/error are captured up to 4 MiB.
 * - A deadline watchdog guarantees that hanging processes are terminated (SIGTERM followed by SIGKILL).
 *
 * @param argv Command vector where argv[0] is the binary name or path.
 * @param out Optional pointer to receive captured standard output.
 * @param err Optional pointer to receive captured standard error or failure message.
 * @param stdin_data Optional payload to pass into the child process standard input.
 * @param timeout_ms Execution deadline in milliseconds; <= 0 disables timeout enforcement.
 * @return true if the process exited with code 0, false otherwise.
 */
inline bool run_argv(const std::vector<std::string>& argv,
                     std::string* out, std::string* err,
                     const std::string& stdin_data = {},
                     int timeout_ms = 10000) {
    auto fail = [&](const std::string& message) {
        if (err) *err = message;
        return false;
    };
    if (argv.empty()) return fail("empty argv");
    const auto exe = proc_detail::resolve_binary(argv[0]);
    if (exe.empty()) return fail("refusing to execute non-allowlisted binary: " + argv[0]);

    struct Fds {
        int in[2] = {-1, -1}, out[2] = {-1, -1}, err[2] = {-1, -1};
        static void close_one(int& fd) {
            if (fd >= 0) ::close(fd);
            fd = -1;
        }
        ~Fds() {
            for (int* pair : {in, out, err}) {
                for (int i = 0; i < 2; ++i) close_one(pair[i]);
            }
        }
    } fds;

    // A socketpair provides a stream to stdin while allowing the parent to
    // use MSG_NOSIGNAL if the executable closes stdin before we finish.
    if (::socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds.in) != 0 ||
        ::pipe2(fds.out, O_CLOEXEC) != 0 || ::pipe2(fds.err, O_CLOEXEC) != 0) {
        return fail(std::string("create command streams: ") + strerror(errno));
    }
    for (int* pair : {fds.in, fds.out, fds.err}) {
        for (int i = 0; i < 2; ++i) {
            if (pair[i] > STDERR_FILENO) continue;
            const int replacement = ::fcntl(pair[i], F_DUPFD_CLOEXEC, STDERR_FILENO + 1);
            if (replacement < 0) return fail(std::string("duplicate stream fd: ") + strerror(errno));
            Fds::close_one(pair[i]);
            pair[i] = replacement;
        }
    }
    // Only the parent endpoints are nonblocking; child tools get ordinary
    // blocking stdin/stdout/stderr semantics.
    for (const int fd : {fds.in[1], fds.out[0], fds.err[0]}) {
        const int flags = ::fcntl(fd, F_GETFL);
        if (flags < 0 || ::fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) {
            return fail(std::string("set command stream nonblocking: ") + strerror(errno));
        }
    }

    std::vector<char*> cargv;
    cargv.reserve(argv.size() + 1);
    cargv.push_back(const_cast<char*>(exe.c_str()));
    for (size_t i = 1; i < argv.size(); ++i) cargv.push_back(const_cast<char*>(argv[i].c_str()));
    cargv.push_back(nullptr);

    posix_spawn_file_actions_t actions;
    int code = posix_spawn_file_actions_init(&actions);
    if (code != 0) return fail(std::string("initialize command spawn: ") + strerror(code));
    if (code == 0) code = posix_spawn_file_actions_adddup2(&actions, fds.in[0], STDIN_FILENO);
    if (code == 0) code = posix_spawn_file_actions_adddup2(&actions, fds.out[1], STDOUT_FILENO);
    if (code == 0) code = posix_spawn_file_actions_adddup2(&actions, fds.err[1], STDERR_FILENO);

    pid_t pid = 0;
    if (code == 0) code = posix_spawn(&pid, exe.c_str(), &actions, nullptr,
                                      cargv.data(), proc_detail::minimal_env());
    posix_spawn_file_actions_destroy(&actions);
    if (code != 0) return fail("spawn " + exe + ": " + strerror(code));

    Fds::close_one(fds.in[0]);
    Fds::close_one(fds.out[1]);
    Fds::close_one(fds.err[1]);
    const uint64_t deadline = timeout_ms > 0 ? proc_detail::mono_ms() + (uint64_t)timeout_ms : 0;
    size_t off = 0;
    std::string captured, captured_err;
    int status = 0;
    bool reaped = false;
    bool truncated = false;
    bool io_failed = false;
    bool timed_out = false;

    auto drain = [&](int& fd, std::string& data) {
        constexpr size_t kMaxCapture = 4u * 1024 * 1024;
        char buf[8192];
        // Limit work per cycle, so an endlessly busy stream cannot stop us
        // from handling the other descriptor or enforcing the deadline.
        for (int i = 0; i < 8; ++i) {
            const ssize_t len = ::read(fd, buf, sizeof(buf));
            if (len > 0) {
                const size_t size = static_cast<size_t>(len);
                const size_t take = std::min(size, kMaxCapture - data.size());
                data.append(buf, take);
                if (take != size) truncated = true;
            } else if (len == 0) {
                Fds::close_one(fd);
                break;
            } else if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            } else if (errno != EINTR) {
                io_failed = true;
                Fds::close_one(fd);
                break;
            }
        }
    };

    for (;;) {
        if (!reaped) {
            const pid_t result = ::waitpid(pid, &status, WNOHANG);
            if (result == pid) reaped = true;
            else if (result < 0 && errno != EINTR) return fail("could not wait for command");
        }
        if (off == stdin_data.size() || reaped) Fds::close_one(fds.in[1]);
        if (reaped && fds.out[0] < 0 && fds.err[0] < 0) break;

        const uint64_t now = proc_detail::mono_ms();
        if (deadline && now >= deadline) {
            timed_out = true;
            break;
        }
        const int wait_ms = deadline ? static_cast<int>(std::min<uint64_t>(100, deadline - now)) : 100;
        struct pollfd pollfds[] = {
            {fds.in[1], POLLOUT, 0}, {fds.out[0], POLLIN, 0}, {fds.err[0], POLLIN, 0},
        };
        const int pr = ::poll(pollfds, 3, wait_ms);
        if (pr < 0) {
            if (errno == EINTR) continue;
            io_failed = true;
            break;
        }
        if (pr == 0) continue;

        if (pollfds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            if (off != stdin_data.size()) io_failed = true;
            Fds::close_one(fds.in[1]);
        } else if (pollfds[0].revents & POLLOUT) {
            const ssize_t len = ::send(fds.in[1], stdin_data.data() + off, stdin_data.size() - off,
                                       MSG_NOSIGNAL | MSG_DONTWAIT);
            if (len > 0) off += static_cast<size_t>(len);
            else if (len == 0 || (errno != EINTR && errno != EAGAIN && errno != EWOULDBLOCK)) {
                io_failed = true;
                Fds::close_one(fds.in[1]);
            }
        }
        for (int i = 1; i < 3; ++i) {
            int& fd = i == 1 ? fds.out[0] : fds.err[0];
            if (pollfds[i].revents & POLLNVAL) {
                io_failed = true;
                Fds::close_one(fd);
            } else if (pollfds[i].revents & (POLLIN | POLLHUP | POLLERR)) {
                drain(fd, i == 1 ? captured : captured_err);
            }
        }
    }

    if (!reaped) {
        Fds::close_one(fds.in[1]);
        Fds::close_one(fds.out[0]);
        Fds::close_one(fds.err[0]);
        ::kill(pid, SIGTERM);
        for (int i = 0; i < 20; ++i) {
            const pid_t result = ::waitpid(pid, &status, WNOHANG);
            if (result == pid || (result < 0 && errno == ECHILD)) {
                reaped = true;
                break;
            }
            struct timespec pause{0, 50 * 1000 * 1000};
            ::nanosleep(&pause, nullptr);
        }
        if (!reaped) {
            ::kill(pid, SIGKILL);
            while (::waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
        }
    }
    if (timed_out) return fail("command timed out");
    if (truncated) return fail("command output exceeds capture limit");
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0 && !io_failed && off == stdin_data.size()) {
        if (out) *out = std::move(captured);
        return true;
    }
    if (!captured_err.empty()) return fail(captured_err);
    if (io_failed || off != stdin_data.size()) return fail("command I/O failed");
    if (!captured.empty()) return fail(captured);
    if (WIFEXITED(status)) return fail("command exited with status " + std::to_string(WEXITSTATUS(status)));
    return fail("command terminated before completion");
}

} // namespace femboifw
