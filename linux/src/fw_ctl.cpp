// Magnolia Firewall daemon control socket (see fw_ctl.hpp).
#include "fw_ctl.hpp"
#include "fw.hpp"

#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <unistd.h>

#include <cctype>
#include <chrono>
#include <cerrno>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <ctime>
#include <map>
#include <sstream>
#include <vector>

namespace femboifw {

namespace {

// Escape a string for inclusion in a JSON double-quoted value.
std::string JsonEscape(const std::string& in) {
    std::string out;
    out.reserve(in.size() + 8);
    for (unsigned char c : in) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20) {
                    char buf[8];
                    snprintf(buf, sizeof(buf), "\\u%04x", c);
                    out += buf;
                } else {
                    out += (char)c;
                }
        }
    }
    return out;
}

std::string ErrJson(const std::string& msg) {
    return "{\"ok\":false,\"error\":\"" + JsonEscape(msg) + "\"}";
}

// Parse "<verb> <rest>" returning the verb and the exact remainder string.
void SplitVerb(const std::string& line, std::string* verb, std::string* rest) {
    size_t i = 0;
    while (i < line.size() && isspace((unsigned char)line[i])) i++;
    const size_t start = i;
    while (i < line.size() && !isspace((unsigned char)line[i])) i++;
    *verb = line.substr(start, i - start);
    while (i < line.size() && isspace((unsigned char)line[i])) i++;
    *rest = line.substr(i);
}

// Parse a ttl token: "permanent" -> 0, otherwise a positive integer (0 on error).
bool ParseTtl(const std::string& tok, long long* out) {
    if (tok == "permanent") { *out = 0; return true; }
    char* end = nullptr;
    long long v = strtoll(tok.c_str(), &end, 10);
    if (end == tok.c_str() || *end != '\0' || v < 0) return false;
    *out = v;
    return true;
}

using IoClock = std::chrono::steady_clock;
using Deadline = IoClock::time_point;
constexpr auto kSocketIoTimeout = std::chrono::seconds(2);
constexpr auto kClientReplyTimeout = std::chrono::seconds(30);
constexpr size_t kMaxRequestBytes = 8192;
constexpr size_t kMaxReplyBytes = 65536;

bool WaitSocket(int fd, short events, Deadline by) {
    for (;;) {
        const auto remaining = by - IoClock::now();
        if (remaining <= IoClock::duration::zero()) return false;
        const auto ms = std::chrono::ceil<std::chrono::milliseconds>(remaining);
        struct pollfd pfd{fd, events, 0};
        const int pr = ::poll(&pfd, 1, static_cast<int>(ms.count()));
        if (pr < 0 && errno == EINTR) continue;
        // A hangup can still have pending data. Let recv report EOF.
        return pr > 0 && (pfd.revents & (events | POLLHUP | POLLERR)) != 0;
    }
}

enum class LineResult { Complete, Incomplete, TooLong };

LineResult ReadSocketLine(int fd, std::string& line, size_t max_bytes, Deadline by) {
    char chunk[512];
    while (WaitSocket(fd, POLLIN, by)) {
        const ssize_t n = ::recv(fd, chunk, sizeof(chunk), MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) break;

        const auto* nl = static_cast<const char*>(std::memchr(chunk, '\n', static_cast<size_t>(n)));
        const size_t count = nl ? static_cast<size_t>(nl - chunk) : static_cast<size_t>(n);
        if (count > max_bytes - line.size()) return LineResult::TooLong;
        line.append(chunk, count);
        if (nl) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            return LineResult::Complete;
        }
    }
    return LineResult::Incomplete;
}

bool SendSocketMessage(int fd, const std::string& message, Deadline by) {
    size_t off = 0;
    while (off < message.size() && WaitSocket(fd, POLLOUT, by)) {
        const ssize_t n = ::send(fd, message.data() + off, message.size() - off,
                                 MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0) break;
        off += static_cast<size_t>(n);
    }
    return off == message.size();
}

// Monotonic clock in nanoseconds (drives the rate limiters).
uint64_t MonoNs() {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return 0;
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

bool PeerHasGroup(int fd, gid_t gid) {
#ifdef SO_PEERGROUPS
    // Unlike /proc/<pid>/status, the kernel supplies the groups captured at
    // connect time; there is no separate process lookup or PID lifetime race.
    gid_t groups[64];
    socklen_t len = sizeof(groups);
    if (::getsockopt(fd, SOL_SOCKET, SO_PEERGROUPS, groups, &len) == 0) {
        for (size_t i = 0; i < len / sizeof(gid_t); ++i) {
            if (groups[i] == gid) return true;
        }
    } else if (errno == ERANGE && len > sizeof(groups) && len % sizeof(gid_t) == 0 &&
               len <= 65536 * sizeof(gid_t)) {
        std::vector<gid_t> all(len / sizeof(gid_t));
        if (::getsockopt(fd, SOL_SOCKET, SO_PEERGROUPS, all.data(), &len) == 0) {
            for (size_t i = 0; i < len / sizeof(gid_t); ++i) {
                if (all[i] == gid) return true;
            }
        }
    }
#else
    (void)fd;
    (void)gid;
#endif
    return false;
}

// Authorization decision for a peer, given the resolved femboi group.
bool PeerAllowed(int fd, const struct ucred& cred, gid_t femboi_gid, bool have_group) {
    if (cred.uid == 0 || cred.uid == ::geteuid()) return true;
    if (!have_group) return false;
    return cred.gid == femboi_gid || PeerHasGroup(fd, femboi_gid);
}

bool ConfigureDefaultControlDir(gid_t gid) {
    // This is the only directory whose ownership this daemon may change.
    const int fd = ::open("/run/femboi", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;

    struct stat st{};
    const bool safe = ::fstat(fd, &st) == 0 && S_ISDIR(st.st_mode) &&
                      st.st_uid == 0 && (st.st_mode & 0022) == 0;
    const bool ok = safe && ::fchown(fd, static_cast<uid_t>(-1), gid) == 0 &&
                    ::fchmod(fd, 0750) == 0;
    ::close(fd);
    return ok;
}

} // namespace

std::string HandleCtlLine(const std::string& line, const CtlHandlers& h) {
    std::string verb, rest;
    SplitVerb(line, &verb, &rest);

    if (verb.empty()) return ErrJson("empty request");

    if (verb == "status") {
        if (!h.status) return ErrJson("status unavailable");
        return h.status();
    }
    if (verb == "stats") {
        if (!h.stats) return ErrJson("stats unavailable");
        return h.stats();
    }
    if (verb == "list") {
        if (!h.list) return ErrJson("list unavailable");
        return h.list();
    }
    if (verb == "ban") {
        if (!h.ban) return ErrJson("ban unavailable");
        std::string ip;
        std::string reason;
        long long ttl = -1;  // omitted uses daemon default; explicit permanent is zero
        // rest = "<ip> [ttl] [reason...]"
        std::string tmp = rest;
        size_t i = 0;
        while (i < tmp.size() && isspace((unsigned char)tmp[i])) i++;
        size_t start = i;
        while (i < tmp.size() && !isspace((unsigned char)tmp[i])) i++;
        ip = tmp.substr(start, i - start);
        if (ip.empty()) return ErrJson("ban needs an address");
        while (i < tmp.size() && isspace((unsigned char)tmp[i])) i++;
        // Optional numeric/permanent ttl only if the next token is one.
        if (i < tmp.size()) {
            size_t ts = i;
            while (i < tmp.size() && !isspace((unsigned char)tmp[i])) i++;
            const std::string tok = tmp.substr(ts, i - ts);
            long long parsed = 0;
            if (ParseTtl(tok, &parsed)) {
                ttl = parsed;
                while (i < tmp.size() && isspace((unsigned char)tmp[i])) i++;
                reason = tmp.substr(i);
            } else {
                reason = tmp.substr(ts);
            }
        }
        if (reason.empty()) reason = "manual";
        return h.ban(ip, ttl, reason);
    }
    if (verb == "unban") {
        if (!h.unban) return ErrJson("unban unavailable");
        std::string ip;
        size_t i = 0;
        while (i < rest.size() && isspace((unsigned char)rest[i])) i++;
        size_t start = i;
        while (i < rest.size() && !isspace((unsigned char)rest[i])) i++;
        ip = rest.substr(start, i - start);
        if (ip.empty()) return ErrJson("unban needs an address");
        return h.unban(ip);
    }
    if (verb == "set") {
        if (!h.set) return ErrJson("set unavailable");
        std::string key, value;
        size_t i = 0;
        while (i < rest.size() && isspace((unsigned char)rest[i])) i++;
        size_t start = i;
        while (i < rest.size() && !isspace((unsigned char)rest[i])) i++;
        key = rest.substr(start, i - start);
        while (i < rest.size() && isspace((unsigned char)rest[i])) i++;
        value = rest.substr(i);
        if (key.empty()) return ErrJson("set needs a key");
        if (value.empty()) return ErrJson("set needs a value");
        return h.set(key, value);
    }
    return ErrJson("unknown verb: " + verb);
}

std::string CtlClientCall(const std::string& sock_path, const std::string& request) {
    if (request.size() > kMaxRequestBytes || request.find_first_of("\r\n") != std::string::npos) {
        return {};
    }

    struct sockaddr_un addr{};
    addr.sun_family = AF_UNIX;
    if (sock_path.size() >= sizeof(addr.sun_path)) return {};
    memcpy(addr.sun_path, sock_path.c_str(), sock_path.size());

    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (fd < 0) return {};
    const auto deadline = IoClock::now() + kSocketIoTimeout;
    if (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        int error = 0;
        socklen_t len = sizeof(error);
        if (errno != EINPROGRESS || !WaitSocket(fd, POLLOUT, deadline) ||
            ::getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) != 0 || error != 0) {
            ::close(fd);
            return {};
        }
    }

    if (!SendSocketMessage(fd, request + "\n", deadline)) {
        ::close(fd);
        return {};
    }

    std::string resp;
    const auto result = ReadSocketLine(fd, resp, kMaxReplyBytes, IoClock::now() + kClientReplyTimeout);
    ::close(fd);
    if (result != LineResult::Complete) {
        return {};
    }
    return resp;
}

void CtlRateLimiter::Configure(double rate, double burst_tokens) {
    rate_per_sec = rate > 0.0 ? rate : 1.0;
    burst = burst_tokens > 0.0 ? burst_tokens : 1.0;
    tokens = burst;
    last_ns = 0;
}

bool CtlRateLimiter::Allow(uint64_t now_ns) {
    if (last_ns == 0) last_ns = now_ns;
    const int64_t delta = (int64_t)(now_ns - last_ns);
    if (delta > 0) {
        tokens += (double)delta / 1e9 * rate_per_sec;
        if (tokens > burst) tokens = burst;
        last_ns = now_ns;
    }
    if (tokens >= 1.0) {
        tokens -= 1.0;
        return true;
    }
    return false;
}

void RunCtlServer(const std::string& sock_path, const CtlHandlers& handlers,
                  std::atomic<bool>& stop) {
    const size_t slash = sock_path.find_last_of('/');
    if (slash != std::string::npos && slash > 0) {
        const std::string dir = sock_path.substr(0, slash);
        ::mkdir(dir.c_str(), 0750);
    }

    ::unlink(sock_path.c_str());

    const int sfd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (sfd < 0) {
        Logf(0, "ctl: socket() failed: %s", strerror(errno));
        return;
    }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    if (sock_path.size() >= sizeof(addr.sun_path)) {
        Logf(0, "ctl: socket path too long: %s", sock_path.c_str());
        ::close(sfd);
        return;
    }
    memcpy(addr.sun_path, sock_path.c_str(), sock_path.size());
    addr.sun_path[sock_path.size()] = '\0';

    // 0077 umask so the socket is not world-accessible between bind and chmod.
    const mode_t old_umask = ::umask(0077);
    const int brc = ::bind(sfd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr));
    ::umask(old_umask);
    if (brc != 0) {
        Logf(0, "ctl: bind %s failed: %s", sock_path.c_str(), strerror(errno));
        ::close(sfd);
        return;
    }
    ::chmod(sock_path.c_str(), 0660);
    // Group ownership lets an unprivileged GUI member of `femboi` connect while
    // keeping the socket off-world. Absent the group the socket stays root:root.
    gid_t femboi_gid = 0;
    bool have_group = false;
    if (struct group* g = ::getgrnam("femboi")) {
        femboi_gid = g->gr_gid;
        if (sock_path == kCtlSockPath && !ConfigureDefaultControlDir(femboi_gid)) {
            Logf(1, "ctl: could not safely set the group on /run/femboi; keeping root-only access");
        } else if (::chown(sock_path.c_str(), ::geteuid(), femboi_gid) != 0) {
            Logf(3, "ctl: chown %s to gid %u failed: %s", sock_path.c_str(), static_cast<unsigned>(femboi_gid), strerror(errno));
        } else {
            have_group = true;
        }
    }

    if (::listen(sfd, 16) != 0) {
        Logf(0, "ctl: listen failed: %s", strerror(errno));
        ::close(sfd);
        ::unlink(sock_path.c_str());
        return;
    }

    Logf(2, "ctl: control socket listening at %s", sock_path.c_str());

    // Global + per-uid token buckets bound the request rate so a runaway or
    // hostile local client cannot spin the daemon.
    CtlRateLimiter global_rl;
    global_rl.Configure(100.0, 100.0);
    std::map<uid_t, CtlRateLimiter> per_uid;

    while (!stop.load(std::memory_order_relaxed)) {
        struct pollfd pfd;
        pfd.fd = sfd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        const int pr = ::poll(&pfd, 1, 500);
        if (pr < 0) {
            if (errno == EINTR) continue;
            Logf(1, "ctl: poll failed: %s", strerror(errno));
            break;
        }
        if (pr == 0) continue;
        if (!(pfd.revents & POLLIN)) continue;

        const int cfd = ::accept4(sfd, nullptr, nullptr, SOCK_CLOEXEC | SOCK_NONBLOCK);
        if (cfd < 0) {
            if (errno == EINTR || errno == ECONNABORTED || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            Logf(1, "ctl: accept failed: %s", strerror(errno));
            continue;
        }

        // Authorize via kernel-provided peer credentials (unspoofable).
        struct ucred cred;
        socklen_t clen = sizeof(cred);
        if (::getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0) {
            Logf(1, "ctl: cannot read peer creds: %s", strerror(errno));
            ::close(cfd);
            continue;
        }
        if (!PeerAllowed(cfd, cred, femboi_gid, have_group)) {
            Logf(1, "ctl: refusing request from uid %u gid %u",
                 (unsigned)cred.uid, (unsigned)cred.gid);
            const std::string deny = ErrJson("permission denied") + "\n";
            (void)::send(cfd, deny.data(), deny.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
            ::close(cfd);
            continue;
        }

        const uint64_t now = MonoNs();
        // Keep the UID cache bounded even on hosts that churn service accounts.
        // Expire only idle entries; an active exhausted UID retains its bucket.
        auto peer = per_uid.find(cred.uid);
        if (peer == per_uid.end() && per_uid.size() >= 1024) {
            constexpr uint64_t idle_ns = 60000000000ull;
            for (auto it = per_uid.begin(); it != per_uid.end();) {
                if (now > it->second.last_ns && now - it->second.last_ns >= idle_ns) {
                    it = per_uid.erase(it);
                } else {
                    ++it;
                }
            }
        }
        if (peer == per_uid.end() && per_uid.size() < 1024) {
            peer = per_uid.try_emplace(cred.uid).first;
            peer->second.Configure(20.0, 40.0);
        }
        if (!global_rl.Allow(now) || peer == per_uid.end() || !peer->second.Allow(now)) {
            Logf(1, "ctl: rate-limited uid=%u", (unsigned)cred.uid);
            const std::string deny = ErrJson("rate limited") + "\n";
            (void)::send(cfd, deny.data(), deny.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
            ::close(cfd);
            continue;
        }

        std::string line;
        const auto result = ReadSocketLine(cfd, line, kMaxRequestBytes,
                                           IoClock::now() + kSocketIoTimeout);
        std::string resp;
        if (result == LineResult::Complete) {
            // Escape controls so the audit log remains one event per line.
            const auto audit_line = JsonEscape(line.substr(0, 200));
            Logf(2, "ctl: uid=%u pid=%u cmd=%.200s", (unsigned)cred.uid,
                 (unsigned)cred.pid, audit_line.c_str());
            resp = HandleCtlLine(line, handlers);
        } else {
            resp = ErrJson(result == LineResult::TooLong ? "request too long"
                                                         : "incomplete request");
        }
        resp.push_back('\n');
        (void)SendSocketMessage(cfd, resp, IoClock::now() + kSocketIoTimeout);
        ::close(cfd);
    }

    ::close(sfd);
    ::unlink(sock_path.c_str());
    Logf(2, "ctl: control socket stopped");
}

} // namespace femboifw
