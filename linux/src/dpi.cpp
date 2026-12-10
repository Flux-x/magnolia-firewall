// Magnolia Firewall DPI inspection
#include "fw.hpp"
#include "fw_l7_http.hpp"
#include "fw_portable.hpp"

#ifdef HAVE_NFQUEUE

#include <arpa/inet.h>
#include <linux/netfilter.h>
#include <libnetfilter_queue/libnetfilter_queue.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include <atomic>
#include <algorithm>
#include <cerrno>
#include <cstring>
#include <unordered_map>
#include <sys/stat.h>

namespace femboifw {

namespace {

struct DpiContext {
    // Immutable snapshot for this thread's lifetime (see RunDpiLoop).
    const Config* cfg = nullptr;
    Counters* counters = nullptr;
    std::atomic<uint64_t>* drops = nullptr;
    struct DropLog { int64_t since = 0; uint64_t suppressed = 0; };
    std::unordered_map<std::string, DropLog> recent_drops;
};

void flush_drop_logs(DpiContext& ctx, int64_t now, bool all = false) {
    for (auto it = ctx.recent_drops.begin(); it != ctx.recent_drops.end();) {
        if (all || now - it->second.since >= 60) {
            if (it->second.suppressed) {
                Logf(1, "DPI drop summary %s: %llu repeated drops",
                     it->first.c_str(), (unsigned long long)it->second.suppressed);
            }
            it = ctx.recent_drops.erase(it);
        } else {
            ++it;
        }
    }
}

int set_packet_verdict(struct nfq_q_handle* qh, uint32_t id, uint32_t verdict) {
    const int rc = nfq_set_verdict(qh, id, verdict, 0, nullptr);
    if (rc < 0) {
        Logf(1, "DPI: nfq_set_verdict(%u) failed: %s", id, strerror(errno));
    }
    return rc;
}

// Read big endian 16-bit integer
uint16_t read_be16(const unsigned char* p) { return (uint16_t)((p[0] << 8) | p[1]); }

// Inspect single packet payload
bool inspect(const DpiContext& ctx, const unsigned char* pkt, unsigned len,
             uint16_t* out_sport, uint16_t* out_dport, uint8_t* out_proto,
             uint32_t* out_src_nbo, std::string* out_reason) {
    if (len < 20) return false;

    const struct iphdr* ip = reinterpret_cast<const struct iphdr*>(pkt);
    const unsigned ihl = ip->ihl * 4u;
    if (ip->version != 4 || ihl < 20 || len < ihl + 8) return false;

    *out_src_nbo = ip->saddr;
    *out_proto = ip->protocol;
    const unsigned char* l4 = pkt + ihl;
    const unsigned l4len = len - ihl;

    if (ip->protocol == IPPROTO_TCP) {
        if (l4len < 20) return false;
        const struct tcphdr* tcp = reinterpret_cast<const struct tcphdr*>(l4);
        *out_sport = read_be16(l4 + 0);
        *out_dport = read_be16(l4 + 2);
        const unsigned thl = tcp->doff * 4u;
        if (thl < 20 || l4len <= thl) return false;

        const unsigned char* payload = l4 + thl;
        const unsigned plen = l4len - thl;

        const uint16_t dport = *out_dport;
        for (const auto& slot : ctx.cfg->ports) {
            if (!slot.enabled || slot.type != kPortWeb || slot.port != dport) continue;

            const L7Result r = (dport == 443 || dport == 8443 || dport == 9443)
                                   ? l7_inspect_tls(payload, plen)
                                   : l7_inspect_http(payload, plen);
            switch (r) {
                case L7_SCANNER_PROBE:
                    *out_reason = "http-scanner-probe";
                    return true;
                case L7_EXPLOIT_PAYLOAD:
                    *out_reason = "http-exploit-payload";
                    return true;
                case L7_TLS_INVALID:
                    *out_reason = "plaintext-on-tls-port";
                    return true;
                case L7_SLOWLORIS_FRAGMENT:
                    if (plen > 0 && plen < 4) {
                        *out_reason = "slowloris-fragment";
                        return true;
                    }
                    return false;
                default:
                    return false;
            }
        }
        return false;
    }

    if (ip->protocol == IPPROTO_UDP) {
        if (l4len < 8) return false;
        *out_sport = read_be16(l4 + 0);
        *out_dport = read_be16(l4 + 2);
        const unsigned char* payload = l4 + 8;
        const unsigned plen = l4len - 8;
        if (plen == 0) return false;

        const uint16_t dport = *out_dport;
        if (std::find(ctx.cfg->dpi_source_ports.begin(), ctx.cfg->dpi_source_ports.end(), dport) ==
            ctx.cfg->dpi_source_ports.end()) return false;
        for (const auto& slot : ctx.cfg->ports) {
            if (!slot.enabled || slot.type != kPortGame || slot.port != dport) continue;

            const PacketType t = classify_packet_type(payload, plen);
            if (t == PKT_EXPLOIT) {
                *out_reason = "srcds-exploit";
                return true;
            }
            if (t == PKT_INVALID) {
                *out_reason = "srcds-malformed";
                return true;
            }
        }
        return false;
    }

    return false;
}

// Queue callback handler
int queue_cb(struct nfq_q_handle* qh, struct nfgenmsg* /*nfmsg*/,
             struct nfq_data* nfa, void* data) {
    auto* ctx = static_cast<DpiContext*>(data);

    struct nfqnl_msg_packet_hdr* ph = nfq_get_msg_packet_hdr(nfa);
    const uint32_t id = ph ? ntohl(ph->packet_id) : 0;

    unsigned char* payload = nullptr;
    const int len = nfq_get_payload(nfa, &payload);
    if (len <= 0 || !payload) {
        return set_packet_verdict(qh, id, NF_ACCEPT);
    }

    uint16_t sport = 0, dport = 0;
    uint8_t proto = 0;
    uint32_t src_nbo = 0;
    std::string reason;

    bool drop = false;
    try {
        drop = inspect(*ctx, payload, (unsigned)len, &sport, &dport, &proto,
                       &src_nbo, &reason);
    } catch (...) {
        drop = false;
    }

    if (!drop) {
        ctx->counters->processed.fetch_add(1, std::memory_order_relaxed);
        ctx->counters->passed.fetch_add(1, std::memory_order_relaxed);
        return set_packet_verdict(qh, id, NF_ACCEPT);
    }

    ctx->counters->processed.fetch_add(1, std::memory_order_relaxed);
    if (reason.rfind("srcds", 0) == 0) {
        ctx->counters->blocked_exploit.fetch_add(1, std::memory_order_relaxed);
    } else {
        ctx->counters->blocked_tcp_payload.fetch_add(1, std::memory_order_relaxed);
    }
    ctx->drops->fetch_add(1, std::memory_order_relaxed);

    const std::string src_ip = FormatIp(src_nbo);
    const std::string log_key = src_ip + ":" + std::to_string(sport) + ":" +
                                std::to_string(dport) + ":" +
                                std::to_string(proto) + ":" + reason;
    if (ctx->recent_drops.size() >= 4096) flush_drop_logs(*ctx, NowEpoch(), true);
    auto& entry = ctx->recent_drops[log_key];
    const int64_t now = NowEpoch();
    if (entry.since == 0 || now - entry.since >= 60) {
        if (entry.suppressed) {
            Logf(1, "DPI drop summary %s: %llu repeated drops",
                 log_key.c_str(), (unsigned long long)entry.suppressed);
        }
        Logf(1, "DPI drop %s:%u -> :%u proto=%u (%s)",
             src_ip.c_str(), sport, dport, proto, reason.c_str());
        FILE* fp = std::fopen("/var/log/femboi-drops.log", "a");
        if (fp) {
            std::fprintf(fp, "%s  DPI:%s\n", src_ip.c_str(), reason.c_str());
            std::fclose(fp);
        }
        entry.since = now;
        entry.suppressed = 0;
    } else {
        ++entry.suppressed;
    }

    return set_packet_verdict(qh, id, NF_DROP);
}

} // namespace

// Report whether nfqueue DPI is usable at runtime.
// This symbol must exist in BOTH build modes: the daemon links it
// unconditionally, and defining it only in the stub branch caused a link
// error whenever the build was configured --with-dpi (HAVE_NFQUEUE).
bool DpiAvailable() {
    // nfnetlink_queue must be registered in the kernel and the queue sysctl
    // tree present; without it nfq_create_queue fails at runtime.
    return access("/proc/net/netfilter/nfnetlink_queue", F_OK) == 0 ||
           access("/proc/sys/net/netfilter", F_OK) == 0;
}

// Run nfqueue packet loop with a bounded, interruptible wait.
void RunDpiLoop(std::shared_ptr<const Config> cfg, Counters& counters,
                std::atomic<uint64_t>& drops, std::atomic<bool>& stop,
                std::atomic<bool>& ready, uint16_t queue_num) {
    if (!cfg) return;
    struct nfq_handle* h = nfq_open();
    if (!h) {
        Logf(0, "DPI: nfq_open failed (need root) — DPI disabled");
        return;
    }
    // NOTE: nfq_unbind_pf/nfq_bind_pf are legacy and were removed here. They
    // mutate global AF_INET handler state shared with other nfqueue consumers
    // (e.g. fail2ban), which could break those users on load.

    DpiContext ctx;
    ctx.cfg = cfg.get();
    ctx.counters = &counters;
    ctx.drops = &drops;

    struct nfq_q_handle* qh = nfq_create_queue(h, queue_num, &queue_cb, &ctx);
    if (!qh) {
        Logf(0, "DPI: cannot create queue %u — DPI disabled", queue_num);
        nfq_close(h);
        return;
    }
    if (nfq_set_mode(qh, NFQNL_COPY_PACKET, 0xffff) < 0) {
        Logf(0, "DPI: cannot set packet copy mode: %s", strerror(errno));
        nfq_destroy_queue(qh);
        nfq_close(h);
        return;
    }
    if (nfq_set_queue_maxlen(qh, 4096) < 0) {
        Logf(1, "DPI: cannot set queue max length: %s", strerror(errno));
    }
#ifdef NFQA_CFG_F_FAIL_OPEN
    // FAIL_OPEN: if userspace cannot keep up, the kernel accepts packets
    // instead of dropping them, preventing a self-inflicted DoS when the
    // queue overflows. The nft `bypass` keyword only covers the "no listener"
    // case, not a saturated queue.
    if (nfq_set_queue_flags(qh, NFQA_CFG_F_FAIL_OPEN, NFQA_CFG_F_FAIL_OPEN) < 0) {
        Logf(1, "DPI: cannot enable fail-open queue behavior: %s", strerror(errno));
    }
#endif

    Logf(2, "DPI: listening on nfqueue %u", queue_num);

    const int fd = nfq_fd(h);
    if (fd < 0) {
        Logf(0, "DPI: nfq_fd failed");
        nfq_destroy_queue(qh);
        nfq_close(h);
        return;
    }

    // Netlink socket receive buffering is independent of the kernel NFQUEUE
    // packet limit. Raise it so bursts have room to wait for the drain loop.
    const int requested_rcvbuf = 4 * 1024 * 1024;
    if (setsockopt(fd, SOL_SOCKET, SO_RCVBUF, &requested_rcvbuf,
                   sizeof(requested_rcvbuf)) < 0) {
        Logf(1, "DPI: cannot raise netlink receive buffer: %s", strerror(errno));
    } else {
        int actual_rcvbuf = 0;
        socklen_t actual_len = sizeof(actual_rcvbuf);
        if (getsockopt(fd, SOL_SOCKET, SO_RCVBUF, &actual_rcvbuf, &actual_len) == 0) {
            Logf(2, "DPI: netlink receive buffer is %d bytes", actual_rcvbuf);
        } else {
            Logf(1, "DPI: cannot read netlink receive buffer size: %s", strerror(errno));
        }
    }

    std::vector<unsigned char> buf(0xffff + 0x100);
    ready.store(true);

    // Poll with a timeout so SIGTERM/SIGHUP can be observed promptly; a plain
    // blocking recv() would stall join() indefinitely when the queue is idle.
    while (!stop.load(std::memory_order_relaxed)) {
        struct pollfd pfd;
        pfd.fd = fd;
        pfd.events = POLLIN;
        pfd.revents = 0;
        const int pr = poll(&pfd, 1, 500);
        if (pr < 0) {
            if (errno == EINTR) continue;
            Logf(1, "DPI: poll failed: %s", strerror(errno));
            break;
        }
        if (pr == 0) {
            flush_drop_logs(ctx, NowEpoch());
            continue;  // timeout: re-check the stop flag
        }
        if (pfd.revents & POLLNVAL) {
            Logf(0, "DPI: poll reported an invalid netlink socket");
            break;
        }
        if (!(pfd.revents & (POLLIN | POLLERR | POLLHUP))) continue;

        // Drain all currently queued datagrams. A single recv per poll wakeup
        // can leave the socket backed up under sustained traffic.
        while (!stop.load(std::memory_order_relaxed)) {
            const ssize_t n = recv(fd, buf.data(), buf.size(), MSG_DONTWAIT);
            if (n < 0) {
                if (errno == EINTR) continue;
                if (errno == EAGAIN || errno == EWOULDBLOCK) break;
                if (errno == ENOBUFS) {
                    Logf(1, "DPI: nfqueue overrun (ENOBUFS) — kernel dropped packets");
                    break;
                }
                Logf(1, "DPI: recv failed: %s", strerror(errno));
                break;
            }
            if (n == 0) break;
            if (nfq_handle_packet(h, reinterpret_cast<char*>(buf.data()), (int)n) < 0) {
                Logf(1, "DPI: nfq_handle_packet failed: %s", strerror(errno));
            }
        }
    }

    ready.store(false);
    flush_drop_logs(ctx, NowEpoch(), true);
    nfq_destroy_queue(qh);
    nfq_close(h);
    Logf(2, "DPI: stopped");
}

} // namespace femboifw

#else // !HAVE_NFQUEUE

namespace femboifw {

// Return false when compiled without nfqueue
bool DpiAvailable() { return false; }

// Stub function when nfqueue unavailable
void RunDpiLoop(std::shared_ptr<const Config>, Counters&, std::atomic<uint64_t>&,
                std::atomic<bool>&, std::atomic<bool>&, uint16_t) {
    Logf(1, "DPI requested but this build has no nfqueue support.");
}

} // namespace femboifw

#endif // HAVE_NFQUEUE
