// Magnolia Firewall daemon and CLI
#include "fw.hpp"
#include "fw_portable.hpp"
#include "fw_ctl.hpp"
#include "proc.hpp"
#include "../xdp/xdp_maps.hpp"

#include <sys/types.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <climits>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <thread>

namespace femboifw {
namespace {

constexpr const char* kDefaultConfig = "/etc/femboi/firewall.conf";
constexpr const char* kDefaultLog = "/var/log/femboi-firewall.log";

std::atomic<bool> g_stop{false};
std::atomic<bool> g_reload{false};

// Defined later; used by CmdDoctor and the daemon/apply paths.
bool LoadGeoVerified(const Config& cfg, GeoDb& geo, std::string* err);

// Handle process control signals
void on_signal(int sig) {
    if (sig == SIGHUP) {
        g_reload.store(true, std::memory_order_relaxed);
    } else {
        g_stop.store(true, std::memory_order_relaxed);
    }
}

// Register signal handlers
void InstallSignals() {
    struct sigaction sa{};
    sa.sa_handler = on_signal;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(SIGTERM, &sa, nullptr);
    sigaction(SIGINT, &sa, nullptr);
    sigaction(SIGHUP, &sa, nullptr);
    signal(SIGPIPE, SIG_IGN);
}

// Load geo-blocking rules file
void LoadGeoRules(const std::string& path, std::map<std::string, CountryRule>& out) {
    std::ifstream in(path);
    if (!in) {
        Logf(2, "geo rules: %s not present", path.c_str());
        return;
    }

    std::string line;
    CountryRule cur;
    bool have = false;

    auto flush = [&]() {
        if (have && cur.code.size() == 2) out[cur.code] = cur;
        cur = CountryRule{};
        have = false;
    };

    while (std::getline(in, line)) {
        size_t b = line.find_first_not_of(" \t\r\n");
        if (b == std::string::npos) continue;
        std::string t = line.substr(b);
        if (t[0] == '{') { flush(); have = true; continue; }
        if (t[0] == '}') { flush(); continue; }
        if (!have) continue;

        size_t colon = t.find(':');
        if (colon == std::string::npos) continue;
        std::string k = t.substr(0, colon);
        std::string v = t.substr(colon + 1);
        auto strip = [](std::string& s) {
            size_t p1 = s.find_first_not_of(" \t\r\n\",");
            size_t p2 = s.find_last_not_of(" \t\r\n\",");
            s = (p1 == std::string::npos) ? "" : s.substr(p1, p2 - p1 + 1);
        };
        strip(k); strip(v);

        if (k == "code") cur.code = v;
        else if (k == "name") cur.name = v;
        else if (k == "action") cur.action = atoi(v.c_str());
        else if (k == "max_pps") cur.max_pps = (uint32_t)strtoul(v.c_str(), nullptr, 10);
        else if (k == "max_conns") cur.max_connections = (uint32_t)strtoul(v.c_str(), nullptr, 10);
        else if (k == "block_udp") cur.block_udp = (v == "true" || v == "1");
    }
    flush();
}

// Build list of rate-limited ranges
std::vector<std::pair<uint32_t, uint32_t>>
BuildGeoRateRanges(const GeoDb& db, const std::map<std::string, CountryRule>& rules) {
    std::vector<std::pair<uint32_t, uint32_t>> out;
    if (rules.empty() || !db.loaded()) return out;

    for (const auto& r : db.ranges()) {
        auto it = rules.find(std::string(r.cc, 2));
        if (it == rules.end()) continue;
        if (it->second.action == kGeoRateLimit || it->second.action == kGeoUnderAttack) {
            out.emplace_back(r.start_ip, r.end_ip);
        }
    }

    std::sort(out.begin(), out.end());
    std::vector<std::pair<uint32_t, uint32_t>> merged;
    for (const auto& r : out) {
        if (!merged.empty() && r.first <= merged.back().second) {
            if (r.second > merged.back().second) merged.back().second = r.second;
            continue;
        }
        merged.push_back(r);
    }
    return merged;
}

// Build list of blocked country ranges
std::vector<std::pair<uint32_t, uint32_t>>
BuildGeoBlockRanges(const GeoDb& db, const std::map<std::string, CountryRule>& rules) {
    std::vector<std::pair<uint32_t, uint32_t>> out;
    if (rules.empty() || !db.loaded()) return out;

    for (const auto& r : db.ranges()) {
        auto it = rules.find(std::string(r.cc, 2));
        if (it == rules.end()) continue;
        if (it->second.action != kGeoBlock) continue;
        out.emplace_back(r.start_ip, r.end_ip);
    }

    std::sort(out.begin(), out.end());
    std::vector<std::pair<uint32_t, uint32_t>> merged;
    for (const auto& r : out) {
        if (!merged.empty() && r.first <= merged.back().second) {
            if (r.second > merged.back().second) merged.back().second = r.second;
            continue;
        }
        merged.push_back(r);
    }
    return merged;
}

// Print command-line usage information
void Usage() {
    std::cout <<
        "Magnolia Firewall — Linux DDoS mitigation engine\n"
        "\n"
        "Usage: femboi-firewall <command> [options]\n"
        "\n"
        "Commands:\n"
        "  daemon [-c FILE]     Run enforcement daemon\n"
        "  apply  [-c FILE]     Install nftables ruleset\n"
        "  status [-c FILE]     Print firewall status JSON\n"
        "  ports  [-c FILE]     Print configured ports\n"
        "  ruleset [--no-reset] Print generated nftables script (dry-run with nft -c)\n"
        "  list                 List active bans\n"
        "  ban <ip> [secs]      Ban IP address\n"
        "  unban <ip>           Lift ban on IP address\n"
        "  control <request...> Talk to the running daemon control socket\n"
        "  geo <CC> <action>    Update country rule\n"
        "  set <key> <value>    Update protection setting\n"
        "  hwid                 Print machine HWID\n"
        "  doctor               Check system dependencies\n"
        "  nft-flush            Remove nftables table\n"
        "\n"
        "Options:\n"
        "  -c, --config FILE    Config path (default " << kDefaultConfig << ")\n"
        "  -v, --verbose        Verbose DEBUG logging\n"
        "  -q, --quiet          Quiet WARN logging\n"
        "  -h, --help           Show help message\n";
}

// Diagnose system configuration and prerequisites
int CmdDoctor() {
    int problems = 0;
    std::cout << "Magnolia Firewall doctor\n-----------------------\n";

    if (Nft::Available()) {
        std::string out, err;
        Nft::Run({"--version"}, &out, &err);
        std::cout << "[ok]   nftables:     " << (out.empty() ? err : out.substr(0, 60));
        if (out.empty() || out.back() != '\n') {
            std::cout << "\n";
        }
    } else {
        std::cout << "[FAIL] nft not found (install nftables)\n";
        problems++;
    }

    if (geteuid() == 0) {
        std::cout << "[ok]   root:         CAP_NET_ADMIN available\n";
    } else {
        std::cout << "[FAIL] not root (requires CAP_NET_ADMIN)\n";
        problems++;
    }

    std::cout << "[ok]   machine name: " << MachineName() << "\n";
    std::cout << "[ok]   hwid:         " << MachineHwid() << "\n";

    Config cfg;
    cfg.ApplyDefaults();
    std::string err;
    if (cfg.Load(kDefaultConfig, &err)) {
        std::cout << "[ok]   config:       " << kDefaultConfig << "\n";
    } else {
        std::cout << "[warn] config:       " << err << " (using defaults)\n";
    }

    GeoDb geo;
    if (LoadGeoVerified(cfg, geo, &err)) {
        std::cout << "[ok]   geoip:        " << geo.size() << " ranges\n";
    } else {
        std::cout << "[warn] geoip:        " << err << "\n";
    }

    std::cout << "-----------------------\n";
    if (problems == 0) {
        std::cout << "All dependencies verified.\n";
    } else {
        std::cout << problems << " problem(s) found.\n";
    }
    return problems == 0 ? 0 : 1;
}

// Count banned elements in the kernel set.
// Uses `nft -j` (JSON) rather than scraping the human-readable set dump: the
// text form wraps the first element onto the `elements = {` line, so a naive
// line scan undercounts by one and miscounts multi-element rows.
struct NftBanRow {
    std::string ip;
    std::string remaining;
};

// Minimal scan of `nft -j` output for set element objects. Each element is a
// `{"elem":{"val":"<ip>","expires":<secs>,...}}` entry.
std::vector<NftBanRow> ParseBanJson(const std::string& json) {
    std::vector<NftBanRow> rows;
    size_t pos = 0;
    while ((pos = json.find("\"elem\"", pos)) != std::string::npos) {
        size_t obj = json.find('{', pos);
        if (obj == std::string::npos) break;
        size_t val = json.find("\"val\"", obj);
        if (val == std::string::npos) break;
        size_t q1 = json.find('"', val + 5);
        size_t q2 = q1 == std::string::npos ? std::string::npos : json.find('"', q1 + 1);
        if (q1 == std::string::npos || q2 == std::string::npos) break;
        NftBanRow row;
        row.ip = json.substr(q1 + 1, q2 - q1 - 1);
        row.remaining = "permanent";
        const size_t exp = json.find("\"expires\"", q2);
        const size_t next = json.find("\"elem\"", q2);
        if (exp != std::string::npos && (next == std::string::npos || exp < next)) {
            size_t colon = json.find(':', exp);
            if (colon != std::string::npos) {
                size_t s = colon + 1;
                while (s < json.size() && (json[s] == ' ' || json[s] == '\t')) s++;
                size_t e = s;
                while (e < json.size() && isdigit((unsigned char)json[e])) e++;
                if (e > s) row.remaining = json.substr(s, e - s) + "s";
            }
        }
        rows.push_back(std::move(row));
        pos = q2 + 1;
    }
    return rows;
}

std::vector<NftBanRow> ListBansJson() {
    std::string out, err;
    if (!Nft::Run({"list", "set", Nft::kFamily, Nft::kTable, "banned", "-j"}, &out, &err)) {
        // Fallback for nft builds without -j support.
        if (!Nft::Run({"list", "set", Nft::kFamily, Nft::kTable, "banned"}, &out, &err)) {
            return {};
        }
    }
    return ParseBanJson(out);
}

size_t CountBannedElements() {
    return ListBansJson().size();
}

// Print status in JSON format
int CmdStatus(const Config& cfg, const BanTable& bans, bool engine_up) {
    const int64_t now = NowEpoch();
    std::string err;
    Nft nft;
    const std::string ruleset = nft.Dump(&err);
    const size_t live_bans = ruleset.empty() ? 0 : CountBannedElements();
    (void)bans;

    std::cout << "{\n";
    std::cout << "  \"engine\": \"" << (engine_up ? "running" : "stopped") << "\",\n";
    std::cout << "  \"enabled\": " << (cfg.enabled ? "true" : "false") << ",\n";
    std::cout << "  \"platform\": \"linux\",\n";
    std::cout << "  \"model\": \"nftables\",\n";
    std::cout << "  \"hwid\": \"" << MachineHwid() << "\",\n";
    std::cout << "  \"machine_name\": \"" << MachineName() << "\",\n";
    std::cout << "  \"nft_table_present\": " << (!ruleset.empty() ? "true" : "false") << ",\n";
    std::cout << "  \"active_bans\": " << live_bans << ",\n";

    std::cout << "  \"ports\": [";
    bool first = true;
    for (const auto& p : cfg.ports) {
        if (!p.enabled || p.port == 0) continue;
        if (!first) std::cout << ", ";
        first = false;
        std::cout << "{\"port\": " << p.port
                  << ", \"proto\": \"" << port_proto_name(p.proto)
                  << "\", \"type\": \"" << port_type_name(p.type)
                  << "\", \"rate_limit\": " << p.rate_limit << "}";
    }
    std::cout << "],\n";
    std::cout << "  \"time\": " << now << "\n";
    std::cout << "}\n";
    return 0;
}

// Print configured port rules
int CmdPorts(const Config& cfg) {
    std::cout << "port   proto  type    rate%  speed(Mbps)  protected\n";
    std::cout << "--------------------------------------------------------\n";
    for (const auto& p : cfg.ports) {
        if (p.port == 0) continue;
        if (!p.enabled) continue;
        const bool prot = p.type != kPortSystem;
        char line[160];
        snprintf(line, sizeof(line), "%-6u %-6s %-7s %-6u %-12u %s",
                 p.port, port_proto_name(p.proto), port_type_name(p.type),
                 p.rate_limit, p.speed_mbps, prot ? "yes" : "no (management)");
        std::cout << line << "\n";
    }
    return 0;
}

// List active IP bans (JSON-backed, see ListBansJson).
int CmdList(const Config& cfg) {
    (void)cfg;
    std::string err;
    Nft nft;
    if (nft.Dump(&err).empty()) {
        if (err.find("No such file") != std::string::npos ||
            err.find("does not exist") != std::string::npos) {
            std::cout << "Firewall table not installed.\n";
            return 1;
        }
        std::cerr << "error: " << err << "\n";
        return 1;
    }

    const auto rows = ListBansJson();
    std::cout << "ip                remaining   \n";
    std::cout << "---------------------------------\n";
    for (const auto& r : rows) {
        char line[128];
        snprintf(line, sizeof(line), "%-17s %s", r.ip.c_str(), r.remaining.c_str());
        std::cout << line << "\n";
    }
    if (rows.empty()) std::cout << "(no active bans)\n";
    else std::cout << "---------------------------------\n" << rows.size() << " active ban(s)\n";
    return 0;
}

struct EngineState {
    // Immutable snapshot swapped atomically on reload. Background threads that
    // need the config take their own copy of this shared_ptr, so a reload can
    // never free the object while they are reading it.
    std::shared_ptr<const Config> cfg;
    std::shared_ptr<const Config> ConfigSnapshot() const { return std::atomic_load(&cfg); }
    void PublishConfig(std::shared_ptr<const Config> next) { std::atomic_store(&cfg, std::move(next)); }
    std::mutex policy_mu;
    std::atomic<bool> dpi_ready{false};
    std::atomic<bool> last_reload_ok{true};
    GeoDb geo;
    AsnFilter asn;
    BanTable bans;
    Counters counters;
    std::atomic<uint64_t> dpi_drops{0};
    std::mutex feed_mu;
    std::vector<BlockEvent> feed;
    std::atomic<bool> running{false};

    void NoteBlock(const std::string& ip, uint16_t port, const std::string& type,
                   const std::string& reason) {
        if (ip.empty() || ip == "0.0.0.0" || ip == "-") return;
        std::lock_guard<std::mutex> lk(feed_mu);
        if (feed.size() >= 512) feed.erase(feed.begin(), feed.begin() + 128);
        BlockEvent e;
        e.ip = ip;
        e.port = port;
        e.type = type;
        e.reason = reason;
        e.at = NowEpoch();
        feed.push_back(e);
    }

    std::vector<BlockEvent> DrainFeed(size_t max_n) {
        std::lock_guard<std::mutex> lk(feed_mu);
        std::vector<BlockEvent> out;
        const size_t n = std::min(max_n, feed.size());
        out.assign(feed.begin(), feed.begin() + (long)n);
        feed.erase(feed.begin(), feed.begin() + (long)n);
        return out;
    }
};

// Escape a string for a JSON double-quoted value (control-socket responses).
std::string EscapeJson(const std::string& in) {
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

std::string CtlErr(const std::string& m) {
    return "{\"ok\":false,\"error\":\"" + EscapeJson(m) + "\"}";
}

// Parse and validate a single config key/value from the CLI or the control
// socket. Shared so the two cannot drift. Unknown keys or bad values return
// false without mutating `cfg`.
bool ApplySetting(Config& cfg, const std::string& key, const std::string& value) {
    auto pb = [&](bool* o) {
        if (value == "1" || value == "on" || value == "true" || value == "yes") { *o = true; return true; }
        if (value == "0" || value == "off" || value == "false" || value == "no") { *o = false; return true; }
        return false;
    };
    auto pu = [&](uint32_t* o) {
        if (value.empty()) return false;
        for (char c : value) {
            if (!isdigit((unsigned char)c)) return false;
        }
        *o = (uint32_t)strtoul(value.c_str(), nullptr, 10);
        return true;
    };

    if (key == "enabled") return pb(&cfg.enabled);
    if (key == "datacenter_filter") return pb(&cfg.datacenter_filter);
    if (key == "geo_enabled") return pb(&cfg.geo_enabled);
    if (key == "auto_ban") return pb(&cfg.auto_ban);
    if (key == "dpi_enabled") return pb(&cfg.dpi_enabled);
    if (key == "xdp_enabled") return pb(&cfg.xdp_enabled);
    if (key == "ipv6_enabled") return pb(&cfg.ipv6_enabled);
    if (key == "per_ip_pps") return pu(&cfg.per_ip_pps);
    if (key == "rate_burst") return pu(&cfg.rate_burst);
    if (key == "egress_udp_pps") return pu(&cfg.egress_udp_pps);
    if (key == "ban_seconds") return pu(&cfg.ban_seconds);
    return false;
}

// Load the GeoIP dataset through a supply-chain guard: if a sibling
// `<geoip>.sha256` file is present, the dataset must match it byte-for-byte or
// it is refused. This stops a tampered or partially-downloaded dataset from
// silently changing which countries are blocked.
bool LoadGeoVerified(const Config& cfg, GeoDb& geo, std::string* err) {
    const std::string sum_path = cfg.geoip_path + ".sha256";
    std::ifstream in(sum_path);
    if (in) {
        std::string want;
        in >> want;
        const std::string got = Sha256File(cfg.geoip_path);
        if (!want.empty() && got != want) {
            if (err) *err = "geoip checksum mismatch (refusing dataset): " + sum_path;
            Logf(0, "geoip: checksum mismatch, refusing to load %s", cfg.geoip_path.c_str());
            return false;
        }
    }
    return geo.Load(cfg.geoip_path, err);
}

/**
 * @brief Constructs the control socket endpoint handlers for the daemon.
 *
 * This factory function initializes dispatch callbacks for IPC control requests
 * received over the local UNIX domain socket (/run/femboi/ctl.sock).
 * Handlers are exposed for querying operational status, collecting real-time
 * network telemetry and traffic counters, inspecting the active IP ban table,
 * executing manual ban and unban actions across both nftables and XDP maps,
 * and dynamically modifying runtime configuration parameters.
 *
 * @param st Reference to the engine state tracking active filters, bans, and metrics.
 * @param config_path Filesystem path to the persistent configuration file.
 * @return CtlHandlers Configured callback map ready for the IPC listener thread.
 */
CtlHandlers BuildCtlHandlers(EngineState& st, std::string config_path) {
    CtlHandlers h;

    // -------------------------------------------------------------------------
    // 1. Status Handler: Reports overall engine health, state, and feature flags
    // -------------------------------------------------------------------------
    h.status = [&st]() {
        // Read active configuration snapshot safely.
        auto cfg = st.ConfigSnapshot();
        std::ostringstream s;
        s << "{\"ok\":true"
          << ",\"engine\":\"" << (st.running.load() ? "running" : "stopped") << "\""
          << ",\"enabled\":" << ((cfg && cfg->enabled) ? "true" : "false")
          << ",\"active_bans\":" << st.bans.size()
          << ",\"xdp_enabled\":" << ((cfg && cfg->xdp_enabled) ? "true" : "false")
          << ",\"dpi_enabled\":" << ((cfg && cfg->dpi_enabled) ? "true" : "false")
          << ",\"dpi_ready\":" << (st.dpi_ready.load() ? "true" : "false")
          << ",\"last_reload_ok\":" << (st.last_reload_ok.load() ? "true" : "false")
          << ",\"ipv6_enabled\":" << ((cfg && cfg->ipv6_enabled) ? "true" : "false")
          << ",\"machine\":\"" << EscapeJson(MachineName()) << "\""
          << ",\"hwid\":\"" << EscapeJson(MachineHwid()) << "\""
          << "}";
        return s.str();
    };

    // -------------------------------------------------------------------------
    // 2. Stats Handler: Gathers traffic metrics, drop counters, and XDP telemetry
    // -------------------------------------------------------------------------
    h.stats = [&st]() {
        struct fw_stats xs;
        memset(&xs, 0, sizeof(xs));
        bool have_xdp = false;
        // Query XDP map counters if the kernel BPF datapath is active.
        auto cfg = st.ConfigSnapshot();
        if (cfg && cfg->xdp_enabled) {
            XdpMaps m;
            if (m.Open(cfg->xdp_pin_dir, nullptr)) have_xdp = m.ReadStats(&xs);
        }
        std::ostringstream s;
        s << "{\"ok\":true"
          << ",\"processed\":" << st.counters.processed.load()
          << ",\"passed\":" << st.counters.passed.load()
          << ",\"blocked\":" << st.counters.total_blocked()
          << ",\"dpi_drops\":" << st.dpi_drops.load();
        if (have_xdp) {
            s << ",\"xdp\":{\"pass\":" << xs.pass
              << ",\"bytes\":" << xs.bytes
              << ",\"drop_blacklist\":" << xs.drop_blacklist
              << ",\"drop_pps\":" << xs.drop_pps
              << ",\"drop_syn\":" << xs.drop_syn
              << ",\"drop_udp\":" << xs.drop_udp
              << ",\"drop_icmp\":" << xs.drop_icmp
              << ",\"drop_malformed\":" << xs.drop_malformed
              << ",\"auto_bans\":" << xs.auto_bans << "}";
        } else {
            s << ",\"xdp\":null";
        }
        s << "}";
        return s.str();
    };

    // -------------------------------------------------------------------------
    // 3. List Handler: Formats snapshot of currently banned IP addresses as JSON
    // -------------------------------------------------------------------------
    h.list = [&st]() {
        const int64_t now = NowEpoch();
        const auto rows = st.bans.Snapshot(now, 100000);
        std::ostringstream s;
        s << "{\"ok\":true,\"bans\":[";
        bool first = true;
        for (const auto& e : rows) {
            if (!first) s << ",";
            first = false;
            const long long remain = e.expires_at == 0 ? 0 : (e.expires_at - now);
            s << "{\"ip\":\"" << EscapeJson(e.ip_str) << "\""
              << ",\"port\":" << e.port
              << ",\"permanent\":" << (e.expires_at == 0 ? "true" : "false")
              << ",\"expires_in\":" << remain
              << ",\"count\":" << e.count
              << ",\"manual\":" << (e.manual ? "true" : "false")
              << ",\"reason\":\"" << EscapeJson(e.reason) << "\"}";
        }
        s << "]}";
        return s.str();
    };

    // -------------------------------------------------------------------------
    // 4. Ban Handler: Manually blacklists an IP in memory, nftables and XDP maps
    // -------------------------------------------------------------------------
    h.ban = [&st](const std::string& ip, long long ttl, const std::string& reason) -> std::string {
        uint32_t nip = 0;
        // Verify valid IPv4 representation.
        if (!ParseIp(ip, &nip)) return CtlErr("invalid IPv4 address");
        // Refuse to ban critical networking targets (localhost, multicast).
        if (is_local_or_loopback_ipv4(nip) || (ntohl(nip) & 0xF0000000u) == 0xE0000000u)
            return CtlErr("refusing to ban local/loopback/multicast address");
        std::lock_guard<std::mutex> policy_lock(st.policy_mu);
        const auto cfg = st.ConfigSnapshot();
        if (!cfg || !cfg->enabled) return CtlErr("firewall disabled");
        if (ttl > static_cast<long long>(UINT32_MAX)) return CtlErr("ttl out of range");
        const uint32_t eff = ttl > 0 ? std::max<uint32_t>(60, static_cast<uint32_t>(ttl))
                                     : (ttl < 0 ? cfg->ban_seconds : 0);
        Nft nft;
        std::string err;
        if (!nft.AddBan(nip, eff, &err)) return CtlErr("nftables ban failed: " + err);
        st.bans.Add(nip, 0, reason, static_cast<int64_t>(eff), 1, true);
        if (cfg->xdp_enabled) {
            XdpMaps m;
            if (!m.Open(cfg->xdp_pin_dir, &err) || !m.BlockIp(nip, eff, FW_BAN_MANUAL, &err))
                return CtlErr("nftables ban applied; XDP update failed: " + err);
        }
        std::ostringstream s;
        s << "{\"ok\":true,\"ip\":\"" << EscapeJson(ip) << "\",\"ttl\":" << eff << "}";
        return s.str();
    };

    // -------------------------------------------------------------------------
    // 5. Unban Handler: Clears an IP from memory, nftables rules and XDP tables
    // -------------------------------------------------------------------------
    h.unban = [&st](const std::string& ip) -> std::string {
        uint32_t nip = 0;
        if (!ParseIp(ip, &nip)) return CtlErr("invalid IPv4 address");
        std::lock_guard<std::mutex> policy_lock(st.policy_mu);
        const auto cfg = st.ConfigSnapshot();
        Nft nft;
        std::string err;
        if (!nft.DelBan(nip, &err)) return CtlErr("nftables unban failed: " + err);
        if (cfg && cfg->xdp_enabled) {
            XdpMaps m;
            if (!m.Open(cfg->xdp_pin_dir, &err) || !m.UnblockIp(nip, &err))
                return CtlErr("nftables unban applied; XDP update failed: " + err);
        }
        st.bans.Remove(nip);
        return std::string("{\"ok\":true,\"ip\":\"") + EscapeJson(ip) + "\"}";
    };

    // -------------------------------------------------------------------------
    // 6. Set Handler: Mutates a configuration parameter and notifies the daemon
    // -------------------------------------------------------------------------
    h.set = [&st, config_path](const std::string& key, const std::string& value) -> std::string {
        std::lock_guard<std::mutex> policy_lock(st.policy_mu);
        auto active = st.ConfigSnapshot();
        if (!active) return CtlErr("no active config");
        Config copy = *active;
        std::string load_error;
        if (!copy.Load(config_path, &load_error)) return CtlErr("cannot read config: " + load_error);
        // Parse and validate configuration assignment.
        if (!ApplySetting(copy, key, value)) return CtlErr("unknown setting or bad value: " + key);
        std::string err;
        // Write atomically to persistent disk file.
        if (!copy.Save(config_path, &err)) return CtlErr("save failed: " + err);
        // Signal the main engine loop to reload config without restarting service.
        g_reload.store(true, std::memory_order_relaxed);
        return std::string("{\"ok\":true,\"pending_reload\":true,\"key\":\"") + EscapeJson(key) +
               "\",\"value\":\"" + EscapeJson(value) + "\"}";
    };

    return h;
}

// Translate the daemon config into the XDP `fw_config` block and mirror the
// nftables ban set into the XDP blacklist.
//
// Contract (fixes split-brain): userspace is additive only here. Entries that
// exist in XDP but not in the nft set are XDP's own auto-bans and MUST NOT be
// deleted from here, otherwise every reload wipes live datapath bans. Explicit
// removal happens in `unban`/`nft-flush`, which clear both tiers.
bool SyncXdp(const Config& cfg, const std::set<uint32_t>& bans, const Config* previous) {
    XdpMaps xdp;
    std::string err;
    if (!xdp.Open(cfg.xdp_pin_dir, &err)) {
        if (cfg.xdp_enabled) Logf(1, "XDP unavailable; nftables remains active: %s", err.c_str());
        // Missing optional XDP on boot is allowed. Losing access to maps
        // during a transition from an active XDP config is not.
        return !previous || !previous->xdp_enabled;
    }

    // Config -> fw_cfg mapping. syn/udp/icmp limits are derived from the single
    // per-IP budget (there is no separate config surface for them yet).
    struct fw_config c;
    memset(&c, 0, sizeof(c));
    c.enabled = (cfg.enabled && cfg.xdp_enabled) ? 1u : 0u;
    c.pps_limit = cfg.per_ip_pps;
    c.syn_limit = cfg.per_ip_pps / 4u;
    c.udp_limit = cfg.per_ip_pps;
    c.icmp_limit = 20u;
    c.window_ns = 1000000000ull;
    c.ban_time_ns = (uint64_t)(cfg.ban_seconds ? cfg.ban_seconds : 3600) * 1000000000ull;
    c.flags = FW_FLAG_ICMP_ENABLED;
    if (cfg.auto_ban) c.flags |= FW_FLAG_AUTO_BAN;
    // Mirror the nftables IPv6 default-deny at the datapath tier.
    if (!cfg.ipv6_enabled) c.flags |= FW_FLAG_IPV6_DENY;
    if (previous) {
        for (const auto& old : previous->ports) {
            if (!old.port) continue;
            const auto used = std::any_of(cfg.ports.begin(), cfg.ports.end(),
                [&](const auto& p) { return p.port == old.port; });
            if (!used && (!xdp.SetPortClass(old.port, FW_PORT_UNPROTECTED) ||
                          !xdp.SetPortLimit(old.port, 0))) return false;
        }
    }

    for (const auto& p : cfg.ports) {
        if (p.port == 0) continue;
        uint8_t cls = FW_PORT_UNPROTECTED;
        if (p.enabled) {
            if (p.type == kPortSystem) cls = FW_PORT_SYSTEM;
            else if (p.type == kPortWeb) cls = FW_PORT_WEB;
            else cls = FW_PORT_GAME;
        }
        if (!xdp.SetPortClass(p.port, cls)) return false;
    }

    // Per-port PPS budgets, derived from the same rule the nftables tier uses
    // (rate_limit is a percentage of the per-IP budget).
    for (const auto& p : cfg.ports) {
        if (p.port == 0) continue;
        uint32_t limit = 0;
        if (p.enabled && p.type != kPortSystem) {
            limit = cfg.per_ip_pps;
            if (p.rate_limit > 0 && p.rate_limit != 100) {
                limit = (uint32_t)((uint64_t)cfg.per_ip_pps * p.rate_limit / 100);
            }
            if (limit < 10) limit = 10;
        }
        if (!xdp.SetPortLimit(p.port, limit)) return false;
    }

    std::set<uint32_t> present;
    for (const auto& row : xdp.ListBlocked(200000)) present.insert(row.ip_nbo);

    size_t added = 0;
    const uint32_t ttl = cfg.ban_seconds ? cfg.ban_seconds : 3600;
    for (uint32_t ip : bans) {
        if (present.count(ip)) continue;
        if (!xdp.BlockIp(ip, ttl, FW_BAN_MANUAL)) return false;
        ++added;
    }

    if (added) {
        Logf(3, "xdp mirror: +%zu (nft set %zu)", added, bans.size());
    }
    return xdp.SetConfig(c);
}

// Emit the hardening sysctls to /etc/sysctl.d/90-femboi.conf instead of
// writing /proc/sys on every apply. Writing runtime values clobbered
// operator-chosen tuning (rp_filter=1 breaks WireGuard/Tailscale/Docker
// asymmetric routing) with no way to revert. The file is idempotent and is
// picked up by systemd-sysctl; operators can override or remove it.
void WriteSysctlDropIn() {
    const char* kPath = "/etc/sysctl.d/90-femboi.conf";
    const std::string body =
        "# Installed by Magnolia Firewall. Remove or edit to opt out.\n"
        "net.ipv4.tcp_syncookies = 1\n"
        "net.ipv4.tcp_rfc1337 = 1\n"
        "net.ipv4.tcp_max_syn_backlog = 8192\n"
        "net.core.somaxconn = 8192\n"
        "net.core.netdev_max_backlog = 16384\n"
        "net.ipv4.icmp_echo_ignore_broadcasts = 1\n"
        "net.ipv4.icmp_ignore_bogus_error_responses = 1\n"
        "net.ipv4.icmp_ratelimit = 100\n"
        "net.ipv4.icmp_ratemask = 6168\n"
        "net.ipv4.tcp_fin_timeout = 15\n"
        "net.ipv4.conf.all.accept_redirects = 0\n"
        "net.ipv4.conf.all.send_redirects = 0\n"
        // Keep the conntrack table from filling under UDP/SYN floods.
        "net.netfilter.nf_conntrack_max = 262144\n"
        "net.netfilter.nf_conntrack_tcp_timeout_syn_recv = 30\n"
        // NOTE: rp_filter is intentionally NOT set here.
        ;

    std::ifstream existing(kPath);
    std::stringstream cur;
    cur << existing.rdbuf();
    if (cur.str() == body) return;

    std::ofstream out(kPath, std::ios::trunc);
    if (!out) {
        Logf(1, "cannot write %s (sysctl hardening skipped)", kPath);
        return;
    }
    out << body;
    if (!out) Logf(1, "sysctl drop-in write failed: %s", kPath);
}

// Apply the sysctl drop-in at most once per daemon run before rules install.
void EnsureSysctlDropIn() {
    static std::once_flag once;
    std::call_once(once, WriteSysctlDropIn);
}

// Apply configuration and rulesets to kernel
bool ApplyAll(EngineState& st, const Config& cfg, const GeoDb& geo,
              const AsnFilter& asn, const Config* previous = nullptr) {
    EnsureSysctlDropIn();
    std::string err;
    Nft nft;
    const auto now = NowEpoch();
    const auto durable = st.bans.Snapshot(now, BanTable::kMaxEntries);
    const auto active = st.bans.ActiveSet(now);
    std::map<std::string, CountryRule> geo_rules;
    if (cfg.enabled && cfg.geo_enabled && geo.loaded()) LoadGeoRules(cfg.rules_path, geo_rules);
    if (!nft.ApplyPolicy(cfg, durable, BuildGeoBlockRanges(geo, geo_rules),
                         BuildGeoRateRanges(geo, geo_rules),
                         cfg.datacenter_filter ? asn.ranges() :
                             std::vector<std::pair<uint32_t, uint32_t>>{}, &err)) {
        Logf(0, "cannot apply nftables policy: %s", err.c_str());
        return false;
    }

    if (!SyncXdp(cfg, active, previous)) {
        Logf(0, "cannot apply XDP policy");
        return false;
    }
    Logf(2, "engine applied: %zu bans, %zu geo ranges, %zu datacenter ranges",
         active.size(), geo.size(), asn.range_count());
    return true;
}

// Periodically clean expired bans
void MaintenanceThread(EngineState& st) {
    while (!g_stop.load()) {
        for (int i = 0; i < 5 && !g_stop.load(); ++i) {
            std::this_thread::sleep_for(std::chrono::seconds(1));
        }
        if (g_stop.load()) break;

        std::lock_guard<std::mutex> policy_lock(st.policy_mu);
        const int64_t now = NowEpoch();
        const size_t before = st.bans.size();
        st.bans.Sweep(now);
        if (st.bans.size() != before) {
            // The kernel expires its elements independently; don't flush
            // kernel-only bans when sweeping the durable userspace ledger.
            Logf(3, "swept expired bans (%zu -> %zu)", before, st.bans.size());
        }
    }
}

// --- DPI worker lifecycle ---------------------------------------------------
// Owns the nfqueue thread and its own stop flag, so it can be torn down and
// restarted on reload without signalling the global shutdown flag. Each worker
// holds a shared_ptr to the exact config snapshot it was started with.
struct DpiHandle {
    std::thread thread;
    std::shared_ptr<std::atomic<bool>> stop;
    bool running = false;
};

void DpiStop(DpiHandle& h) {
    if (!h.running) return;
    if (h.stop) h.stop->store(true, std::memory_order_relaxed);
    if (h.thread.joinable()) h.thread.join();
    h.running = false;
}

void DpiStart(DpiHandle& h, const std::shared_ptr<const Config>& cfg,
              Counters& counters, std::atomic<uint64_t>& drops, std::atomic<bool>& ready) {
    DpiStop(h);
    ready.store(false);
    if (!cfg || !cfg->enabled || !cfg->dpi_enabled) return;
    if (!DpiAvailable()) {
        Logf(1, "DPI requested but unavailable (nfqueue missing or not compiled)");
        return;
    }
    h.stop = std::make_shared<std::atomic<bool>>(false);
    const uint16_t queue = cfg->dpi_queue;
    h.thread = std::thread(RunDpiLoop, cfg, std::ref(counters), std::ref(drops),
                           std::ref(*h.stop), std::ref(ready), queue);
    h.running = true;
    Logf(2, "DPI enabled on nfqueue %u", queue);
}

// --- Userspace handshake-gated auto-ban worker ------------------------------
struct ConntrackHandle {
    std::thread thread;
    std::shared_ptr<std::atomic<bool>> stop;
    bool running = false;
};

void ConntrackStop(ConntrackHandle& h) {
    if (!h.running) return;
    if (h.stop) h.stop->store(true, std::memory_order_relaxed);
    if (h.thread.joinable()) h.thread.join();
    h.running = false;
}

void ConntrackStart(ConntrackHandle& h, const std::shared_ptr<const Config>& cfg,
                    EngineState& st) {
    ConntrackStop(h);
    if (!cfg || !cfg->enabled || !cfg->auto_ban) return;
    if (!ConntrackAvailable()) return;

    h.stop = std::make_shared<std::atomic<bool>>(false);
    // The callback runs on the conntrack thread; it records the ban in the
    // durable store and applies it to both enforcement tiers.
    BanCallback cb = [&st](uint32_t ip, const std::string& reason) -> bool {
        std::lock_guard<std::mutex> policy_lock(st.policy_mu);
        auto current = st.ConfigSnapshot();
        if (!current || !current->enabled || !current->auto_ban) return false;
        const uint32_t ttl = current->ban_seconds;
        Nft nft;
        std::string err;
        if (!nft.AddBan(ip, ttl, &err)) {
            Logf(1, "automatic ban failed: %s", err.c_str());
            return false;
        }
        st.bans.Add(ip, 0, reason, (int64_t)ttl, 1, false);
        if (current->xdp_enabled) {
            XdpMaps xdp;
            if (!xdp.Open(current->xdp_pin_dir, &err) ||
                !xdp.BlockIp(ip, ttl, FW_BAN_PPS, &err)) {
                Logf(1, "automatic ban applied in nftables only: %s", err.c_str());
            }
        }
        return true;
    };
    h.thread = std::thread(RunConntrackLoop, cfg, cb, std::ref(*h.stop));
    h.running = true;
}

// Run main daemon loop
int CmdDaemon(Config& cfg, const std::string& config_path) {
    if (geteuid() != 0) {
        Logf(0, "daemon requires root");
        return 1;
    }
    if (!Nft::Available()) {
        Logf(0, "nft not found (install nftables)");
        return 1;
    }

    EngineState st;
    st.PublishConfig(std::make_shared<Config>(cfg));
    st.asn.Init();
    // Durable ban store: userspace is the source of truth, restored on start.
    st.bans.SetStorePath(cfg.state_dir + "/bans.db");
    st.bans.Restore();

    std::string err;
    if (!LoadGeoVerified(*st.ConfigSnapshot(), st.geo, &err)) {
        Logf(1, "geoip unavailable (%s)", err.c_str());
    }

    InstallSignals();

    if (!st.ConfigSnapshot()->enabled) {
        // Stay resident and respond to SIGHUP so `set enabled 1` (which triggers
        // a reload) actually takes effect without a manual restart.
        Logf(1, "config disabled; waiting for reload");
        while (!g_stop.load()) {
            std::this_thread::sleep_for(std::chrono::milliseconds(500));
            if (g_reload.exchange(false)) {
                auto fresh = std::make_shared<Config>(*st.ConfigSnapshot());
                std::string e2;
                if (fresh->Load(config_path, &e2)) {
                    st.PublishConfig(fresh);
                    if (st.ConfigSnapshot()->enabled) {
                        Logf(2, "enabled via reload");
                        break;
                    }
                } else {
                    Logf(1, "reload failed: %s", e2.c_str());
                }
            }
        }
        if (g_stop.load()) return 0;
    }

    if (!ApplyAll(st, *st.ConfigSnapshot(), st.geo, st.asn)) {
        return 1;
    }
    st.running.store(true);

    Logf(2, "running in standalone open-source mode");

    std::cout << "Magnolia Firewall running in standalone mode. hwid=" << MachineHwid()
              << " ports=" << st.ConfigSnapshot()->ports.size() << std::endl;

    std::vector<std::thread> workers;
    workers.emplace_back(MaintenanceThread, std::ref(st));

    DpiHandle dpi;
    DpiStart(dpi, st.ConfigSnapshot(), st.counters, st.dpi_drops, st.dpi_ready);
    ConntrackHandle ct;
    ConntrackStart(ct, st.ConfigSnapshot(), st);

    // Local admin control socket (no TCP). Runs until g_stop is set, then the
    // worker join below reaps it.
    workers.emplace_back(RunCtlServer, std::string(kCtlSockPath),
                         BuildCtlHandlers(st, config_path), std::ref(g_stop));

    while (!g_stop.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(500));
        if (g_reload.exchange(false)) {
            Logf(2, "SIGHUP received, reloading config");
            const auto previous = st.ConfigSnapshot();
            auto fresh = std::make_shared<Config>(*previous);
            std::string e2;
            if (!fresh->Load(config_path, &e2)) {
                st.last_reload_ok.store(false);
                Logf(1, "reload failed: %s", e2.c_str());
                continue;
            }
            GeoDb geo;
            AsnFilter asn;
            asn.Init();
            if (!LoadGeoVerified(*fresh, geo, &e2) && fresh->geo_enabled) {
                st.last_reload_ok.store(false);
                Logf(1, "reload retained prior policy; GeoIP unavailable: %s", e2.c_str());
                continue;
            }
            {
                std::lock_guard<std::mutex> policy_lock(st.policy_mu);
                if (!ApplyAll(st, *fresh, geo, asn, previous.get())) {
                    const bool restored = ApplyAll(st, *previous, st.geo, st.asn, fresh.get());
                    st.last_reload_ok.store(false);
                    if (!restored) st.running.store(false);
                    Logf(restored ? 1 : 0, "reload failed; prior policy %s",
                         restored ? "restored" : "could not be completely restored");
                    continue;
                }
                st.geo = std::move(geo);
                st.asn = std::move(asn);
                st.PublishConfig(fresh);
                st.last_reload_ok.store(true);
                st.running.store(fresh->enabled);
            }
            DpiStart(dpi, fresh, st.counters, st.dpi_drops, st.dpi_ready);
            ConntrackStart(ct, fresh, st);
        }
    }

    Logf(2, "shutting down");
    g_stop.store(true);
    DpiStop(dpi);
    ConntrackStop(ct);
    for (auto& t : workers) {
        if (t.joinable()) t.join();
    }
    st.running.store(false);

    // Shutdown policy: leave the installed ruleset in place so protection is
    // continuous across `systemctl restart` and daemon crashes. The ruleset is
    // intentionally torn down only by an explicit `nft-flush` or `systemctl stop`
    // ExecStopPost. This avoids the restart/reload protection gap.
    Logf(2, "clean exit (ruleset retained)");
    return 0;
}

} // namespace

// Update configuration setting from CLI
int CmdSet(Config& cfg, const std::string& config_path,
           const std::string& key, const std::string& value) {
    if (!ApplySetting(cfg, key, value)) {
        std::cerr << "error: unknown setting or bad value: " << key << "=" << value << "\n";
        return 2;
    }

    std::string err;
    if (!cfg.Save(config_path, &err)) {
        std::cerr << "error: could not write " << config_path << ": " << err << "\n";
        return 1;
    }
    std::cout << key << "=" << value << "\n";

    std::string out, e;
    if (run_argv({"systemctl", "reload", "femboi-firewall"}, &out, &e)) {
        std::cout << "reloaded\n";
    } else {
        std::cout << "saved\n";
    }
    return 0;
}

// Validate that path contains only safe alphanumeric/path characters and no directory traversal
bool IsSafeConfigPath(const std::string& path) {
    if (path.empty() || path.size() > 4096) return false;
    if (path.find('\0') != std::string::npos || path.find("..") != std::string::npos) return false;
    for (char c : path) {
        // Backslash is rejected: this is Linux-only, and allowing it lets path
        // separators on non-POSIX tooling slip through validation.
        if (!std::isalnum(static_cast<unsigned char>(c)) &&
            c != '/' && c != '.' && c != '-' && c != '_') {
            return false;
        }
    }
    return true;
}

/**
 * @brief Ban an IP address manually with optional duration and reason.
 * @param cfg Active firewall configuration.
 * @param rest Command-line arguments [ip, duration, reason].
 * @return 0 on success, non-zero error code on failure.
 */
int CmdBan(const Config& cfg, const std::vector<std::string>& rest) {
    if (rest.empty()) {
        std::cerr << "usage: femboi-firewall ban <ip> [secs]\n";
        return 2;
    }
    uint32_t ip = 0;
    if (!ParseIp(rest[0], &ip)) {
        std::cerr << "error: invalid IPv4 address: " << rest[0] << "\n";
        return 2;
    }
    // Refuse to blackhole loopback, link-local, multicast or the host's own
    // routable addresses: a fat-fingered ban must not lock the operator out.
    if (is_local_or_loopback_ipv4(ip) || (ntohl(ip) & 0xF0000000u) == 0xE0000000u) {
        std::cerr << "error: refusing to ban local/loopback/multicast address "
                  << FormatIp(ip) << "\n";
        return 2;
    }

    // `ban <ip> permanent` is the only way to request a permanent ban; a bare
    // zero or a negative duration is rejected rather than silently meaning
    // "permanent".
    int64_t ttl = cfg.ban_seconds;
    if (rest.size() > 1) {
        if (rest[1] == "permanent") {
            ttl = 0;
        } else {
            char* end = nullptr;
            ttl = strtoll(rest[1].c_str(), &end, 10);
            if (end == rest[1].c_str() || ttl <= 0) {
                std::cerr << "error: duration must be a positive number of seconds "
                             "(or `permanent`)\n";
                return 2;
            }
        }
    }
    const std::string reason = rest.size() > 2 ? rest[2] : "manual";

    // Record in the durable store first: it is the source of truth the daemon
    // reconciles against, so a CLI ban survives a reload or restart.
    BanTable store;
    store.SetStorePath(cfg.state_dir + "/bans.db");
    store.Restore();
    store.Add(ip, 0, reason, ttl, 1, true);

    Nft nft;
    std::string e2;
    if (!nft.AddBan(ip, ttl > 0 ? (uint32_t)ttl : 0, &e2)) {
        std::cerr << "error: nft: " << e2 << "\n";
        return 1;
    }
    std::cout << "banned " << FormatIp(ip)
              << (ttl > 0 ? " for " + std::to_string(ttl) + "s" : " permanently")
              << " (" << reason << ")\n";
    return 0;
}

/**
 * @brief Unban an IP address manually.
 * @param rest Command-line arguments [ip].
 * @return 0 on success, non-zero error code on failure.
 */
int CmdUnban(const Config& cfg, const std::vector<std::string>& rest) {
    if (rest.empty()) {
        std::cerr << "usage: femboi-firewall unban <ip>\n";
        return 2;
    }
    uint32_t ip = 0;
    if (!ParseIp(rest[0], &ip)) {
        std::cerr << "error: invalid IPv4 address: " << rest[0] << "\n";
        return 2;
    }
    // Remove from the durable store so the daemon does not re-apply the ban.
    BanTable store;
    store.SetStorePath(cfg.state_dir + "/bans.db");
    store.Restore();
    store.Remove(ip);

    Nft nft;
    std::string e2;
    nft.DelBan(ip, &e2);
    // Clear both enforcement tiers so a manual unban is immediate and durable.
    XdpMaps xdp;
    if (xdp.Open(kXdpPinDir, nullptr)) {
        xdp.UnblockIp(ip, nullptr);
    }
    std::cout << "unbanned " << FormatIp(ip) << "\n";
    return 0;
}

/**
 * @brief Update or delete geo-blocking rules for a country code.
 * @param cfg Active firewall configuration.
 * @param rest Command-line arguments [CC, action, max_pps, max_conns].
 * @return 0 on success, non-zero error code on failure.
 */
int CmdGeo(const Config& cfg, const std::vector<std::string>& rest) {
    if (rest.size() < 2) {
        std::cerr << "usage: femboi-firewall geo <CC> <allow|block|rate|attack> [max_pps] [max_conns]\n";
        return 2;
    }
    std::string cc = rest[0];
    for (auto& c : cc) c = (char)toupper((unsigned char)c);
    if (cc.size() != 2) {
        std::cerr << "error: country code must be 2 letters\n";
        return 2;
    }
    int action = kGeoAllow;
    bool is_remove = false;
    const std::string& a = rest[1];
    if (a == "block") action = kGeoBlock;
    else if (a == "rate") action = kGeoRateLimit;
    else if (a == "attack") action = kGeoUnderAttack;
    else if (a == "remove" || a == "delete") is_remove = true;
    else if (a != "allow") {
        std::cerr << "error: invalid geo action\n";
        return 2;
    }

    std::map<std::string, CountryRule> rules;
    LoadGeoRules(cfg.rules_path, rules);
    if (is_remove) {
        rules.erase(cc);
    } else {
        CountryRule r;
        r.code = cc;
        auto prev = rules.find(cc);
        r.name = prev != rules.end() ? prev->second.name : cc;
        r.action = action;
        r.max_pps = rest.size() > 2 ? (uint32_t)strtoul(rest[2].c_str(), nullptr, 10) : 0;
        r.max_connections = rest.size() > 3 ? (uint32_t)strtoul(rest[3].c_str(), nullptr, 10) : 0;
        rules[cc] = r;
    }

    mkdir(cfg.state_dir.c_str(), 0700);
    std::ofstream out(cfg.rules_path, std::ios::trunc);
    if (!out) {
        std::cerr << "error: cannot write " << cfg.rules_path << "\n";
        return 1;
    }
    out << "[\n";
    bool first = true;
    for (const auto& kv : rules) {
        if (!first) out << ",\n";
        first = false;
        out << "  {\n"
            << "    \"code\": \"" << kv.second.code << "\",\n"
            << "    \"name\": \"" << (kv.second.name.empty() ? kv.second.code : kv.second.name) << "\",\n"
            << "    \"action\": " << kv.second.action << ",\n"
            << "    \"max_pps\": " << kv.second.max_pps << ",\n"
            << "    \"max_conns\": " << kv.second.max_connections << ",\n"
            << "    \"block_udp\": " << (kv.second.block_udp ? "true" : "false") << "\n"
            << "  }";
    }
    out << "\n]\n";
    out.close();

    std::cout << cc << " -> " << a << "\n";
    return 0;
}

/**
 * @brief Dispatch administrative commands requiring elevated root privileges.
 * @param command Subcommand name (list, ban, unban, geo).
 * @param cfg Active firewall configuration.
 * @param rest Remaining command-line arguments.
 * @return 0 on success, non-zero error code on failure.
 */
int CmdAdmin(const std::string& command, const Config& cfg, const std::vector<std::string>& rest) {
    if (geteuid() != 0) {
        std::cerr << "error: command needs root\n";
        return 1;
    }
    if (command == "list") return CmdList(cfg);
    if (command == "ban") return CmdBan(cfg, rest);
    if (command == "unban") return CmdUnban(cfg, rest);
    if (command == "geo") return CmdGeo(cfg, rest);
    return 2;
}

// Dispatch core operational commands
int CmdDispatch(const std::string& command, Config& cfg, const std::string& config_path, const std::vector<std::string>& rest) {
    if (command == "apply") {
        EngineState st;
        st.PublishConfig(std::make_shared<Config>(cfg));
        st.asn.Init();
        LoadGeoVerified(cfg, st.geo, nullptr);
        return ApplyAll(st, *st.ConfigSnapshot(), st.geo, st.asn) ? 0 : 1;
    }
    if (command == "status") {
        // Report the real enforcement state: the table is present iff a ruleset
        // is installed, which is what "engine running" means here.
        Nft probe;
        std::string perr;
        const bool up = cfg.enabled && !probe.Dump(&perr).empty();
        return CmdStatus(cfg, BanTable{}, up);
    }
    if (command == "ports") {
        return CmdPorts(cfg);
    }
    if (command == "ruleset") {
        // Print the generated nftables script so it can be validated with
        // `nft -c -f -` (dry-run) in CI or by an operator before applying.
        // --no-reset omits the add/delete preamble for validation, since
        // `delete table` of a not-yet-existing table is not a syntax error but
        // is awkward to dry-run on a clean host.
        const bool no_reset = !rest.empty() && rest[0] == "--no-reset";
        Nft nft;
        std::cout << nft.BuildScript(cfg, !no_reset);
        return 0;
    }
    if (command == "set") {
        if (rest.size() < 2) {
            std::cerr << "usage: femboi-firewall set <key> <value>\n";
            return 2;
        }
        if (geteuid() != 0) {
            std::cerr << "error: set needs root\n";
            return 1;
        }
        return CmdSet(cfg, config_path, rest[0], rest[1]);
    }
    if (command == "daemon") {
        return CmdDaemon(cfg, config_path);
    }
    if (command == "control") {
        std::string req;
        for (size_t i = 0; i < rest.size(); ++i) {
            if (i) req += " ";
            req += rest[i];
        }
        const std::string resp = CtlClientCall(kCtlSockPath, req);
        if (resp.empty()) {
            std::cerr << "error: daemon control socket unavailable (" << kCtlSockPath << ")\n";
            return 1;
        }
        std::cout << resp << "\n";
        return 0;
    }
    if (command == "list" || command == "ban" || command == "unban" || command == "geo") {
        return CmdAdmin(command, cfg, rest);
    }

    std::cerr << "unknown command: " << command << "\n\n";
    Usage();
    return 2;
}

} // namespace femboifw

// Program main entrypoint
int main(int argc, char** argv) {
    using namespace femboifw;

    std::string config_path = kDefaultConfig;
    std::string command;
    std::vector<std::string> rest;

    int i = 1;
    while (i < argc) {
        const std::string a = argv[i];
        if (a == "-h" || a == "--help") {
            Usage();
            return 0;
        } else if (a == "-c" || a == "--config") {
            if (i + 1 >= argc) {
                std::cerr << "error: " << a << " needs a path\n";
                return 2;
            }
            config_path = argv[++i];
        } else if (a == "-v" || a == "--verbose") {
            LogSetLevel(3);
        } else if (a == "-q" || a == "--quiet") {
            LogSetLevel(1);
        } else if (command.empty()) {
            command = a;
        } else {
            rest.push_back(a);
        }
        ++i;
    }

    if (command.empty()) {
        Usage();
        return 2;
    }

    if (config_path.empty() || config_path.find("..") != std::string::npos || !IsSafeConfigPath(config_path)) {
        std::cerr << "error: invalid characters or directory traversal in config path\n";
        return 2;
    }

    char resolved_cfg[PATH_MAX];
    if (realpath(config_path.c_str(), resolved_cfg) == nullptr) {
        if (config_path != kDefaultConfig) {
            std::cerr << "error: config file not found or inaccessible: " << config_path << "\n";
            return 2;
        }
    } else {
        config_path = resolved_cfg;
    }

    if (command == "doctor") return CmdDoctor();
    if (command == "hwid") {
        std::cout << MachineHwid() << "\n";
        return 0;
    }
    if (command == "nft-flush") {
        return Nft::FlushAll() ? 0 : 1;
    }

    Config cfg;
    cfg.ApplyDefaults();
    std::string err;
    if (!cfg.Load(config_path, &err)) {
        Logf(1, "config: %s (using defaults)", err.c_str());
    } else {
        LogSetFile(kDefaultLog);
    }

    return CmdDispatch(command, cfg, config_path, rest);
}
