/*
 * Test harness: simulates the Tuoni agent core to exercise the NTP .so.
 * Creates named pipes, feeds config, responds to metadata/data requests.
 */
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <cstdlib>
#include <string>
#include <vector>
#include <thread>
#include <chrono>
#include <atomic>
#include <dlfcn.h>
#include <fcntl.h>
#include <poll.h>
#include <unistd.h>
#include <sys/stat.h>
#include <signal.h>

static std::atomic<bool> g_running{true};
static void sighandler(int) { g_running.store(false); }

static bool write_all(int fd, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    while (len > 0) {
        ssize_t n = write(fd, p, len);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) {
            pollfd pfd = {fd, POLLOUT, 0};
            poll(&pfd, 1, 100);
            continue;
        }
        if (n <= 0) return false;
        p += n; len -= n;
    }
    return true;
}

static bool read_exact(int fd, void *buf, size_t len) {
    uint8_t *p = (uint8_t *)buf;
    while (len > 0 && g_running.load()) {
        pollfd pfd = {fd, POLLIN, 0};
        int r = poll(&pfd, 1, 200);
        if (r == 0) continue;
        if (r < 0 && errno == EINTR) continue;
        if (r < 0) return false;
        ssize_t n = read(fd, p, len);
        if (n < 0 && (errno == EINTR || errno == EAGAIN)) continue;
        if (n <= 0) return false;
        p += n; len -= n;
    }
    return len == 0;
}

static bool send_frame(int fd, const uint8_t *data, uint32_t len) {
    if (!write_all(fd, &len, 4)) return false;
    if (len > 0 && !write_all(fd, data, len)) return false;
    return true;
}

static bool recv_frame(int fd, std::vector<uint8_t> &out) {
    uint32_t len = 0;
    if (!read_exact(fd, &len, 4)) return false;
    if (len > 64*1024*1024) return false;
    out.resize(len);
    if (len > 0 && !read_exact(fd, out.data(), len)) return false;
    return true;
}

static std::vector<uint8_t> make_tlv(uint8_t type, const std::vector<uint8_t> &value) {
    std::vector<uint8_t> out(5 + value.size());
    out[0] = type;
    uint32_t len = (uint32_t)value.size();
    memcpy(out.data() + 1, &len, 4);
    if (!value.empty()) memcpy(out.data() + 5, value.data(), value.size());
    return out;
}

static std::vector<uint8_t> make_parent_tlv(uint8_t type, const std::vector<std::vector<uint8_t>> &children) {
    size_t total = 0;
    for (auto &c : children) total += c.size();
    std::vector<uint8_t> body;
    body.reserve(total);
    for (auto &c : children) body.insert(body.end(), c.begin(), c.end());
    std::vector<uint8_t> out(5 + body.size());
    out[0] = type | 0x80;
    uint32_t len = (uint32_t)body.size();
    memcpy(out.data() + 1, &len, 4);
    memcpy(out.data() + 5, body.data(), body.size());
    return out;
}

static std::vector<uint8_t> make_uint32_tlv(uint8_t type, uint32_t val) {
    std::vector<uint8_t> v(4);
    memcpy(v.data(), &val, 4);
    return make_tlv(type, v);
}

static std::vector<uint8_t> hex_to_bytes(const char *hex) {
    std::vector<uint8_t> out;
    while (*hex) {
        char c1 = *hex++, c2 = *hex++;
        auto nibble = [](char c) -> uint8_t {
            if (c >= '0' && c <= '9') return c - '0';
            if (c >= 'a' && c <= 'f') return c - 'a' + 10;
            if (c >= 'A' && c <= 'F') return c - 'A' + 10;
            return 0;
        };
        out.push_back((nibble(c1) << 4) | nibble(c2));
    }
    return out;
}

static std::vector<uint8_t> build_config(const char *host, int port,
                                          const uint8_t *psk, int psk_len,
                                          int sleep_ms, int sleep_random_ms, int ext_ratio) {
    uint8_t marker[8] = {'N','T','P','C','F','G',0,0};
    std::vector<uint8_t> tlv_content;

    auto append = [&](const std::vector<uint8_t> &t) {
        tlv_content.insert(tlv_content.end(), t.begin(), t.end());
    };

    append(make_tlv(0x01, std::vector<uint8_t>(host, host + strlen(host))));
    append(make_uint32_tlv(0x02, port));
    append(make_tlv(0x03, std::vector<uint8_t>(psk, psk + psk_len)));
    append(make_uint32_tlv(0x04, sleep_ms));
    append(make_uint32_tlv(0x05, sleep_random_ms));
    append(make_uint32_tlv(0x06, ext_ratio));

    std::vector<uint8_t> result;
    result.insert(result.end(), marker, marker + 8);
    result.push_back(0x81);
    uint32_t tlen = (uint32_t)tlv_content.size();
    result.insert(result.end(), (uint8_t*)&tlen, (uint8_t*)&tlen + 4);
    result.insert(result.end(), tlv_content.begin(), tlv_content.end());
    return result;
}

void hex_dump(const char *label, const uint8_t *data, size_t len) {
    printf("  %s (%zu bytes): ", label, len);
    size_t show = len > 64 ? 64 : len;
    for (size_t i = 0; i < show; i++) printf("%02x", data[i]);
    if (len > 64) printf("...");
    printf("\n");
}

int main(int argc, char **argv) {
    signal(SIGINT, sighandler);
    signal(SIGTERM, sighandler);
    signal(SIGPIPE, SIG_IGN);

    printf("=== NTP Linux Agent Test Harness ===\n\n");

    // Fetch the PSK from the server log
    printf("Fetching PSK from server logs...\n");
    FILE *fp = popen("echo 1234 | sudo -S docker logs tuoni-server 2>&1 | grep PSK_HEX | tail -1 | sed 's/.*PSK_HEX=//'", "r");
    char psk_hex[128] = {};
    if (fp) { fgets(psk_hex, sizeof(psk_hex), fp); pclose(fp); }
    // Trim newline
    char *nl = strchr(psk_hex, '\n');
    if (nl) *nl = 0;

    if (strlen(psk_hex) != 64) {
        fprintf(stderr, "Failed to get PSK (got '%s', len=%zu)\n", psk_hex, strlen(psk_hex));
        return 1;
    }

    auto psk = hex_to_bytes(psk_hex);
    printf("PSK: %s\n", psk_hex);

    // Build config
    const char *host = "192.168.241.146";
    int port = 123;
    int sleep_ms = 3000;    // Faster for testing
    int sleep_random_ms = 1000;
    int ext_ratio = 40;

    auto config = build_config(host, port, psk.data(), psk.size(),
                                sleep_ms, sleep_random_ms, ext_ratio);
    printf("Config built (%zu bytes)\n", config.size());

    // Create named pipes
    const char *pipe_r = "/tmp/ntp_test_pipe_r";
    const char *pipe_w = "/tmp/ntp_test_pipe_w";
    unlink(pipe_r);
    unlink(pipe_w);
    if (mkfifo(pipe_r, 0666) != 0 || mkfifo(pipe_w, 0666) != 0) {
        perror("mkfifo");
        return 1;
    }

    // Load the .so
    void *lib = dlopen("./ntp_beacon_linux_x64.so", RTLD_NOW);
    if (!lib) {
        fprintf(stderr, "dlopen: %s\n", dlerror());
        unlink(pipe_r); unlink(pipe_w); return 1;
    }
    typedef void (*run_fn)(char*, char*);
    run_fn agent_run = (run_fn)dlsym(lib, "run");
    if (!agent_run) {
        fprintf(stderr, "dlsym: %s\n", dlerror());
        dlclose(lib); unlink(pipe_r); unlink(pipe_w); return 1;
    }
    printf("Loaded .so, 'run' found\n\n");

    printf("Launching agent thread...\n");
    std::thread agent_thread([&]() {
        agent_run((char*)pipe_r, (char*)pipe_w);
        printf("[Agent] run() returned\n");
    });

    // Core side: open pipes (opposite direction from agent)
    int core_write = open(pipe_r, O_WRONLY);
    int core_read = open(pipe_w, O_RDONLY);
    if (core_write < 0 || core_read < 0) {
        fprintf(stderr, "Failed to open pipes\n");
        g_running.store(false); agent_thread.join();
        dlclose(lib); unlink(pipe_r); unlink(pipe_w); return 1;
    }
    fcntl(core_read, F_SETFL, fcntl(core_read, F_GETFL) | O_NONBLOCK);
    fcntl(core_write, F_SETFL, fcntl(core_write, F_GETFL) | O_NONBLOCK);

    // Agent handshake: reads 0x00
    uint8_t handshake;
    if (!read_exact(core_read, &handshake, 1) || handshake != 0x00) {
        fprintf(stderr, "Handshake failed\n");
        g_running.store(false); agent_thread.join();
        dlclose(lib); unlink(pipe_r); unlink(pipe_w); return 1;
    }
    printf("[Core] Handshake OK (0x%02x)\n", handshake);

    // Send config as TLV frame
    auto config_tlv = make_tlv(0x10, config);
    send_frame(core_write, config_tlv.data(), config_tlv.size());
    printf("[Core] Config sent\n\n");

    printf("[Core] Entering message loop...\n");

    int msg_count = 0;
    int max_cycles = 120;
    bool got_c2_data = false;

    while (g_running.load() && msg_count < max_cycles) {
        std::vector<uint8_t> frame;
        if (!recv_frame(core_read, frame)) {
            if (!g_running.load()) break;
            printf("[Core] recv failed\n");
            break;
        }
        if (frame.empty()) continue;

        uint8_t base_type = frame[0] & 0x7F;

        if (base_type == 0x21) {
            // getMetadata - extract seq_id
            uint32_t seq_id = 0;
            size_t p = 5;
            uint32_t plen = 0;
            if (frame.size() >= 5) memcpy(&plen, frame.data() + 1, 4);
            size_t pend = 5 + plen;
            while (p + 5 <= pend && p + 5 <= frame.size()) {
                uint8_t ct = frame[p++];
                uint32_t cl; memcpy(&cl, frame.data() + p, 4); p += 4;
                if (ct == 0x02 && cl >= 4) memcpy(&seq_id, frame.data() + p, 4);
                p += cl;
            }

            char hostname[64] = {};
            gethostname(hostname, sizeof(hostname));
            const char *user = getenv("USER");
            if (!user) user = "test";
            uint32_t pid = (uint32_t)getpid();

            auto meta = make_parent_tlv(0x30, {
                make_tlv(0x31, std::vector<uint8_t>(hostname, hostname + strlen(hostname))),
                make_tlv(0x32, std::vector<uint8_t>(user, user + strlen(user))),
                make_tlv(0x33, std::vector<uint8_t>{'L','i','n','u','x'}),
                make_tlv(0x34, std::vector<uint8_t>{'x','6','4'}),
                make_uint32_tlv(0x35, pid),
            });

            auto resp = make_parent_tlv(0x21, {
                make_uint32_tlv(0x02, seq_id),
                make_tlv(0x04, meta),
            });
            send_frame(core_write, resp.data(), resp.size());
            msg_count++;
            printf("[Core] Cycle %2d: sent metadata (seq=%u)\n", msg_count, seq_id);

        } else if (base_type == 0x22) {
            // getDataToSend - respond empty
            uint32_t seq_id = 0;
            size_t p = 5;
            uint32_t plen = 0;
            if (frame.size() >= 5) memcpy(&plen, frame.data() + 1, 4);
            size_t pend = 5 + plen;
            while (p + 5 <= pend && p + 5 <= frame.size()) {
                uint8_t ct = frame[p++];
                uint32_t cl; memcpy(&cl, frame.data() + p, 4); p += 4;
                if (ct == 0x02 && cl >= 4) memcpy(&seq_id, frame.data() + p, 4);
                p += cl;
            }
            auto resp = make_parent_tlv(0x22, {
                make_uint32_tlv(0x02, seq_id),
                make_tlv(0x04, {}),
            });
            send_frame(core_write, resp.data(), resp.size());

        } else if (base_type == 0x23) {
            printf("[Core] *** C2 DATA RECEIVED (%zu bytes) ***\n", frame.size());
            hex_dump("C2 data", frame.data(), frame.size());
            got_c2_data = true;

        } else {
            printf("[Core] Unknown msg 0x%02x (%zu bytes)\n", frame[0], frame.size());
        }
    }

    printf("\n=== Test Summary ===\n");
    printf("Cycles completed: %d\n", msg_count);
    printf("C2 data received: %s\n", got_c2_data ? "YES" : "no (expected if no commands queued)");

    // Check server logs for registration
    printf("\nChecking server logs...\n");
    fflush(stdout);
    system("echo 1234 | sudo -S docker logs tuoni-server --tail 30 2>&1 | grep -E 'egist|session|AEAD|key.exchange|heartbeat|DATA' | tail -10");

    printf("\n");

    g_running.store(false);
    ::close(core_read);
    ::close(core_write);
    std::this_thread::sleep_for(std::chrono::seconds(1));

    if (agent_thread.joinable()) agent_thread.detach();
    dlclose(lib);
    unlink(pipe_r);
    unlink(pipe_w);
    printf("Done.\n");
    return 0;
}
