#pragma once

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <random>
#include <unordered_map>

struct IPHeader {
    uint8_t version_ihl;
    uint8_t tos;
    uint16_t total_len;
    uint16_t identification;
    uint16_t flags_fragment;
    uint8_t ttl;
    uint8_t protocol;
    uint16_t checksum;
    uint32_t src_addr;
    uint32_t dst_addr;

    uint8_t version() const;
    uint8_t ihl() const;
    size_t header_len() const;
    size_t payload_len() const;
};

struct ICMPHeader {
    uint8_t type;
    uint8_t code;
    uint16_t checksum;
    uint16_t id;
    uint16_t sequence;
};

struct TCPHeader {
    uint16_t src_port;
    uint16_t dst_port;
    uint32_t seq_num;
    uint32_t ack_num;
    uint8_t data_offset;
    uint8_t flags;
    uint16_t window;
    uint16_t checksum;
    uint16_t urgent_ptr;

    size_t header_len() const {
        return (data_offset >> 4) * 4;
    }

    bool flag_fin() const {
        return (flags & 0x01U) != 0;
    }
    bool flag_syn() const {
        return (flags & 0x02U) != 0;
    }
    bool flag_rst() const {
        return (flags & 0x04U) != 0;
    }
    bool flag_psh() const {
        return (flags & 0x08U) != 0;
    }
    bool flag_ack() const {
        return (flags & 0x10U) != 0;
    }
    bool flag_urg() const {
        return (flags & 0x20U) != 0;
    }
};

static_assert(sizeof(IPHeader) == 20, "IPHeader must be 20 bytes");
static_assert(sizeof(ICMPHeader) == 8, "ICMPHeader must be 8 bytes");
static_assert(sizeof(TCPHeader) == 20, "TCPHeader must be 20 bytes");

struct TCPPseudoHeader {
    uint32_t src_addr;
    uint32_t dst_addr;
    uint8_t reserved;
    uint8_t protocol;
    uint16_t tcp_len;
};

enum class TCPState {
    CLOSED,
    LISTEN,
    SYN_RECEIVED,
    ESTABLISHED,
    LAST_ACK,
};

struct ConnectionKey {
    uint32_t src_ip;
    uint32_t dst_ip;
    uint16_t src_port;
    uint16_t dst_port;

    bool operator==(const ConnectionKey& other) const {
        return src_ip == other.src_ip && dst_ip == other.dst_ip && src_port == other.src_port &&
               dst_port == other.dst_port;
    }
};

struct ConnectionKeyHash {
    size_t operator()(const ConnectionKey& key) const {
        size_t h = std::hash<uint32_t>{}(key.src_ip);
        h ^= std::hash<uint32_t>{}(key.dst_ip) + 0x9e3779b9U + (h << 6) + (h >> 2);
        h ^= std::hash<uint16_t>{}(key.src_port) + 0x9e3779b9U + (h << 6) + (h >> 2);
        h ^= std::hash<uint16_t>{}(key.dst_port) + 0x9e3779b9U + (h << 6) + (h >> 2);
        return h;
    }
};

struct TCPConnection {
    TCPState state = TCPState::LISTEN;
    uint32_t snd_una = 0;
    uint32_t snd_nxt = 0;
    uint32_t snd_wnd = 0;
    uint32_t iss = 0;
    uint32_t rcv_nxt = 0;
    uint32_t rcv_wnd = 65535;
    uint32_t irs = 0;
    ConnectionKey key{};
};

inline std::unordered_map<ConnectionKey, TCPConnection, ConnectionKeyHash> connections;

constexpr uint8_t PROTO_ICMP = 1;
constexpr uint8_t PROTO_TCP = 6;
constexpr uint8_t PROTO_UDP = 17;

constexpr uint8_t ICMP_ECHO_REPLY = 0;
constexpr uint8_t ICMP_ECHO_REQUEST = 8;

constexpr uint8_t TCP_FIN = 0x01;
constexpr uint8_t TCP_SYN = 0x02;
constexpr uint8_t TCP_RST = 0x04;
constexpr uint8_t TCP_PSH = 0x08;
constexpr uint8_t TCP_ACK = 0x10;

inline uint32_t generate_isn() {
    const auto now = std::chrono::steady_clock::now().time_since_epoch().count();
    static std::mt19937 rng(static_cast<uint32_t>(now));
    return rng();
}

void handle_ip_packet(int fd, const uint8_t* data, size_t len);
uint16_t compute_checksum(const void* data, size_t len);
void build_ip_header(uint8_t* buffer, uint16_t payload_len, uint8_t protocol, uint32_t src_ip,
                     uint32_t dst_ip);

void handle_icmp(int fd, const IPHeader* ip, const uint8_t* payload, size_t payload_len);
uint16_t tcp_checksum(const IPHeader* ip, const uint8_t* tcp_data, size_t tcp_len);
void handle_tcp(int fd, const IPHeader* ip, const uint8_t* payload, size_t payload_len);
void handle_syn(int fd, const IPHeader* ip, const TCPHeader* tcp, const ConnectionKey& key);
void handle_fin(int fd, const IPHeader* ip, const TCPHeader* tcp, size_t data_len,
                TCPConnection& conn);
void handle_established(int fd, const IPHeader* ip, const TCPHeader* tcp, const uint8_t* data,
                        size_t data_len, TCPConnection& conn);
void process_tcp_state(int fd, const IPHeader* ip, const TCPHeader* tcp, const uint8_t* payload,
                       size_t payload_len, TCPConnection& conn);
void send_tcp_packet(int fd, uint32_t src_ip, uint32_t dst_ip, uint16_t src_port, uint16_t dst_port,
                     uint32_t seq, uint32_t ack, uint8_t flags, uint16_t window,
                     const uint8_t* data, size_t data_len);
void send_rst(int fd, const IPHeader* ip, const TCPHeader* tcp, size_t data_len);

bool seq_before(uint32_t lhs, uint32_t rhs);
bool seq_after(uint32_t lhs, uint32_t rhs);
